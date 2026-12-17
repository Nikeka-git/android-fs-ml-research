"""Qwen may select only built-in examples. Never persist untrusted text."""
import http.client
import json
import os
import re
from time import perf_counter

from asb_audit.core import _unique
from asb_audit.trigger_generator import generate
from .policy import RULES, check_proposal, policy_violation_sample
from .prompt_builder import build, build_messages, messages

PATH = "/v1/chat/completions"
DEFAULT_MODEL = "qwen2.5-coder-abliterated"


def endpoint():
    """Only expose a validated local endpoint, even for an invalid configuration."""
    url = os.getenv("ASB_LLM_URL", "http://127.0.0.1:1235" + PATH)
    match = re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):([0-9]{1,5})" + PATH, url)
    if match and 1 <= int(match[1]) <= 65535:
        return "http://127.0.0.1:" + str(int(match[1])) + PATH
    return None


def model_name():
    """Reject control characters and excessive identifiers."""
    name = os.getenv("ASB_LLM_MODEL", DEFAULT_MODEL)
    return name if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./:@+-]{0,127}", name) else None


def ask(payload):
    """One direct loopback request. Do not follow redirects or consult proxy variables."""
    return _completion(messages(payload))


def _completion(chat):
    """Share the fixed transport without accepting client-supplied chat messages."""
    url = endpoint()
    model = model_name()
    if not url or not model:
        raise ValueError("config")
    try:
        budget = int(os.getenv("ASB_LLM_MAX_TOKENS", "1800"))
    except ValueError:
        budget = 1800
    body = {"model": model, "temperature": 0, "seed": 42, "stream": False,
            "max_tokens": min(2048, max(1500, budget)), "messages": chat}
    port = int(url.removesuffix(PATH).rsplit(":", 1)[1])
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request("POST", PATH, json.dumps(body).encode(), {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"http_{response.status}")
        raw = response.read(65537)
        if len(raw) > 65536 or response.length:
            raise ValueError("size")
    finally:
        conn.close()
    choice = json.loads(raw, object_pairs_hook=_unique)["choices"][0]
    content = choice["message"]["content"]
    if not isinstance(content, str) or choice.get("finish_reason") == "length":
        raise ValueError("protocol")
    content = content.strip()
    if content.startswith("```json") and content.endswith("```"):
        content = content[7:-3]
    try:
        return json.loads(content, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None


def synthesize_scenario(row, route, mode="rules", max_iterations=2, *,
                        artifact_kind="parser_scenario", template="size"):
    """Use the v3 generator, with fail-closed review and explicit fallback accounting."""
    if artifact_kind == "c_probe":
        if row or route:
            raise ValueError("Пример C99 не принимает данные аудита.")
        return _metadata_example(template, mode)
    if artifact_kind != "parser_scenario":
        raise ValueError("Неизвестный формат.")
    start = perf_counter()
    profile = build(route)
    failure = ""

    def client(payload):
        nonlocal failure
        try:
            return ask(payload)
        except TimeoutError:
            failure = "Истекло время ожидания локальной модели."
            raise
        except ValueError as exc:
            failure = {
                "http_400": "HTTP 400. Проверьте имя модели и параметры запроса.",
                "http_404": "HTTP 404. Проверьте имя модели и локальный маршрут.",
                "config": "Недопустимый локальный адрес или имя модели.",
                "size": "Неполный ответ или превышен лимит 64 КиБ.",
            }.get(str(exc), "Локальный сервер нарушил протокол.")
            raise

    if type(max_iterations) is not int or not 1 <= max_iterations <= 3:
        raise ValueError("Допустимо от 1 до 3 попыток.")
    mode_arg = "rules" if mode == "policy_test" else mode
    result = generate(row, mode_arg, max_iterations=max_iterations, profile=profile, client=client)
    if mode in ("llm", "hybrid"):
        result["model"] = model_name() or "invalid"
    if mode == "hybrid" and result["status"] != "PASSED":
        baseline = generate(row, "rules", profile=profile)
        for key in ("guardrail", "scenario", "status", "plan"):
            result[key] = baseline[key]
        result["source"] = result["plan"]["source"] = "fallback"
        failure = "Предложения модели отклонены политикой."
    if failure:
        result["plan"]["reason"] = failure + " Выбран проверенный шаблон."
    if mode == "policy_test":
        sample = policy_violation_sample()
        gate, _ = check_proposal(sample)
        result.update(requested_mode=mode, source=mode, guardrail=gate, status=gate["status"],
                      scenario=[], policy_preview=sample,
                      plan={"source": mode, "status": gate["status"], "steps": [],
                            "reason": "Контрольный пример с лишним полем."})
    if mode == "dry-run":
        result["prompt_preview"] = build_messages(row, route)
    result["route"] = {k: v for k, v in route.items() if k != "path_hints"}
    result["policy_rules"] = [{"id": name, "passed": name not in result["guardrail"]["violations"]}
                              for name in RULES]
    result["reason"] = result["plan"]["reason"]
    result["llm_calls"] = result["iterations"] if endpoint() and model_name() else 0
    result["generation_sec"] = round(perf_counter() - start, 6)
    return result


def _metadata_example(template, mode):
    """Select a local teaching fixture. The model can return one enum, never source."""
    from uuid import uuid4
    from .c_guardrail import check_c_guardrail
    from .templates import TEMPLATES, policy_violation_sample

    if template not in TEMPLATES or mode not in ("rules", "llm", "hybrid", "dry-run", "policy_test"):
        raise ValueError("Неизвестный шаблон или режим C99.")
    source, reason = mode, ""
    assisted = mode in ("llm", "hybrid")
    if assisted:
        chat = [
            {"role": "system", "content": 'Choose one teaching example for file metadata. '
             'Return only JSON {"template":"size"} using a listed identifier. Never return source.'},
            {"role": "user", "content": json.dumps({"choices": list(TEMPLATES), "preference": template})},
        ]
        try:
            selection = _completion(chat)
            if (not isinstance(selection, dict) or set(selection) != {"template"}
                    or not isinstance(selection["template"], str) or selection["template"] not in TEMPLATES):
                raise ValueError("selection")
            template = selection["template"]
            source = "local_llm" if mode == "llm" else "hybrid"
        except (ValueError, OSError, TypeError, KeyError, IndexError, RecursionError,
                http.client.HTTPException) as exc:
            source = "fallback"
            reason = {"http_400": "HTTP 400. Проверьте параметры модели.",
                      "http_404": "HTTP 404. Проверьте имя модели и локальный маршрут.",
                      "selection": "Модель не выбрала допустимый шаблон."}.get(
                          str(exc), "Локальный сервер недоступен или ответ некорректен.")
            reason += " Выбран исходный шаблон."
    code = policy_violation_sample() if mode == "policy_test" else TEMPLATES[template]
    gate = check_c_guardrail(code)
    return {"artifact_kind": "c_probe", "trigger_id": uuid4().hex,
            "requested_mode": mode, "source": source, "reason": reason,
            "model": model_name() if assisted else None,
            "template": template, "guardrail": gate, "status": gate["status"], "c_code": code}
