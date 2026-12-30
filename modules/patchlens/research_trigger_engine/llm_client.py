"""Local loopback Qwen client for parser scenarios and Defensive-Only C99 probes."""
import http.client
import json
import os
import re
from time import perf_counter
from uuid import uuid4

from asb_audit.core import _unique
from asb_audit.trigger_generator import generate

from .policy import RULES, check_proposal
from .policy import policy_violation_sample as json_violation_sample
from .prompt_builder import build, build_c_probe_messages, build_messages, messages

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
    """One direct loopback request returning parsed JSON. No proxies or redirects."""
    return _completion(messages(payload))


def _completion_raw(chat) -> str:
    """Direct loopback HTTP POST returning choices[0].message.content as string."""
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
    return content


def _completion(chat):
    """Parse JSON completion for parser_scenario mode."""
    content = _completion_raw(chat).strip()
    if content.startswith("```json") and content.endswith("```"):
        content = content[7:-3]
    try:
        return json.loads(content, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None


def _http_error_reason(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "Истекло время ожидания локальной модели."
    return {
        "http_400": "HTTP 400. Проверьте имя модели и параметры запроса.",
        "http_404": "HTTP 404. Проверьте имя модели и локальный маршрут.",
        "config": "Недопустимый локальный адрес или имя модели.",
        "size": "Неполный ответ или превышен лимит 64 КиБ.",
    }.get(str(exc), "Локальный сервер недоступен или нарушен протокол.")


def synthesize_scenario(row, route, mode="rules", max_iterations=2, *,
                        artifact_kind="parser_scenario", template="ext4_journal_metadata_probe"):
    """Dispatch parser_scenario (v3.1) or Defensive-Only C99 c_probe synthesis."""
    if artifact_kind == "c_probe":
        return _synthesize_c_probe(row, route, template, mode, max_iterations)
    if artifact_kind != "parser_scenario":
        raise ValueError("Неизвестный формат.")
    start = perf_counter()
    profile = build(route)
    failure = ""

    def client(payload):
        nonlocal failure
        try:
            return ask(payload)
        except (TimeoutError, ValueError, OSError, http.client.HTTPException) as exc:
            failure = _http_error_reason(exc)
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
        sample = json_violation_sample()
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


def require_probe_eligibility(*sources):
    """A marked card must explicitly permit generation. Unmarked demo rows stay compatible."""
    for data in sources:
        if not isinstance(data, dict):
            continue
        flags = ("verified", "generation_eligible")
        if any(key in data for key in flags):
            missing = [key for key in flags if data.get(key) is not True]
            if missing:
                reason = "C99 generation denied: expected boolean true for " + ", ".join(missing)
                raise ValueError(reason)


def _synthesize_c_probe(row, route, template, mode, max_iterations):
    """Synthesize a read-only C99 diagnostic probe via local Qwen + C-Guardrail."""
    require_probe_eligibility(row, route, (row or {}).get("metadata"), (row or {}).get("meta"))
    from .c_guardrail import check_c_guardrail
    from .code_extractor import extract_c_code
    from .templates import TEMPLATES, VOLD_METADATA_ONLY, policy_violation_sample, resolve_template_name

    if type(max_iterations) is not int or not 1 <= max_iterations <= 3:
        raise ValueError("Допустимо от 1 до 3 попыток.")
    if mode not in ("rules", "llm", "hybrid", "dry-run", "policy_test"):
        raise ValueError("Неизвестный режим C99.")

    start = perf_counter()
    resolved = resolve_template_name(template, route)
    # A manually selected fixture has no CVE route. Preserve the standalone demo.
    metadata_only = (resolved == "vold_mount_policy_probe" and route is not None
                     and route.get("race_capable") is not True)
    baseline_code = VOLD_METADATA_ONLY if metadata_only else TEMPLATES[resolved]

    if mode == "policy_test":
        sample = policy_violation_sample()
        gate = check_c_guardrail(sample)
        return {
            "artifact_kind": "c_probe",
            "trigger_id": uuid4().hex,
            "cve_id": (row or {}).get("cve"),
            "trigger_class": resolved,
            "requested_mode": mode,
            "source": mode,
            "reason": "Контрольный пример нарушения C-Guardrail (только превью, без сохранения).",
            "model": None,
            "template": resolved,
            "iterations": 0,
            "attempts": [],
            "guardrail": gate,
            "status": gate["status"],
            "c_code": sample,
            "generation_sec": round(perf_counter() - start, 6),
        }

    if mode in ("rules", "dry-run"):
        gate = check_c_guardrail(baseline_code)
        out = {
            "artifact_kind": "c_probe",
            "trigger_id": uuid4().hex,
            "cve_id": (row or {}).get("cve"),
            "trigger_class": resolved,
            "requested_mode": mode,
            "source": mode,
            "reason": "",
            "model": None,
            "template": resolved,
            "iterations": 0,
            "attempts": [],
            "guardrail": gate,
            "status": gate["status"],
            "c_code": baseline_code,
            "generation_sec": round(perf_counter() - start, 6),
        }
        if mode == "dry-run":
            out["prompt_preview"] = build_c_probe_messages(row, route, resolved)
        return out

    # Modes: "llm" and "hybrid" -> real C99 synthesis through local Qwen + C-Guardrail retries
    attempts = []
    guardrail_errors = []
    source = "local_llm" if mode == "llm" else "hybrid"
    reason = ""
    code = None
    gate = None

    for _ in range(max_iterations):
        chat = build_c_probe_messages(row, route, resolved, guardrail_errors)
        try:
            raw_reply = _completion_raw(chat)
        except (ValueError, OSError, TypeError, KeyError, IndexError, RecursionError,
                http.client.HTTPException) as exc:
            source = "fallback"
            reason = _http_error_reason(exc) + " Выбран проверенный шаблон."
            # Invalid configuration fails before any loopback request.
            if endpoint() and model_name():
                attempts.append({"status": "UNAVAILABLE"})
            code = baseline_code
            gate = check_c_guardrail(code)
            break

        extracted = extract_c_code(raw_reply)
        if not extracted:
            guardrail_errors = ["EXTRACTION_FAILED"]
            attempts.append({"status": "BLOCKED_BY_POLICY", "violations": ["EXTRACTION_FAILED"]})
            gate = check_c_guardrail("")
            gate["violations"] = ["EXTRACTION_FAILED"]
            continue

        gate = check_c_guardrail(extracted, template_name=resolved, allow_process_example=False)
        attempts.append({
            "status": gate["status"],
            "violations": list(gate["violations"]),
            "sha256": gate["sha256"],
        })
        if gate["status"] == "PASSED":
            code = extracted
            break
        guardrail_errors = list(gate["violations"])

    if code is None:
        if mode == "hybrid":
            source = "fallback"
            reason = "Синтезированный C99-код отклонён C-Guardrail. Выбран проверенный шаблон."
            code = baseline_code
            gate = check_c_guardrail(code)
        else:
            reason = "Ответ модели отклонён C-Guardrail после исчерпания попыток."

    return {
        "artifact_kind": "c_probe",
        "trigger_id": uuid4().hex,
        "cve_id": (row or {}).get("cve"),
        "trigger_class": resolved,
        "requested_mode": mode,
        "source": source,
        "reason": reason,
        "model": model_name() or "invalid",
        "template": resolved,
        "iterations": len(attempts),
        "attempts": attempts,
        "guardrail": gate,
        "status": gate["status"],
        "c_code": code,
        "generation_sec": round(perf_counter() - start, 6),
    }
