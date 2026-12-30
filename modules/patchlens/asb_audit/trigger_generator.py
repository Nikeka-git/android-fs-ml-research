"""Plan bounded diagnostic scenarios for the built-in parser test suite."""
import http.client
import os
import time
from uuid import uuid4
from .guardrail import guardrail, CASES
from .plans import _request, _plan
from .ml import SEED


def generate(row, mode="rules", prompt="", max_iterations=2, *, profile=None, client=None):
    """Retry only JSON schema errors. Never send raw annotations, replies or logs."""
    if mode not in ("rules","dry-run","llm","hybrid") or not 1<=max_iterations<=3:
        raise ValueError("Проверьте режим или число попыток.")
    start = time.perf_counter()
    remote = mode in ("llm","hybrid")
    model = os.getenv("ASB_LLM_MODEL","qwen2.5-coder-7b-instruct-abliterated") if remote else "rules"
    source = "dry-run" if mode=="dry-run" else "rules"
    tagged = bool(row["filesystems"])
    baseline = {"checks":["history"],"cases":["marker","clean","partial"] if tagged else ["clean","empty"]}
    if profile:
        baseline = profile["baseline"]
    proposal = baseline
    reason = ""
    attempts = []
    hypothesis = ("Парсер отличает сигнал из учебного журнала от чистой записи."
                  if tagged else "Парсер различает завершённую и неполную запись.")
    if profile:
        hypothesis = profile["hypothesis"]
    if remote:
        if profile:
            payload = profile["request"].copy()
        else:
            payload = {"component":row["component"], "has_tag":tagged,
                       "document_topic":row["fs_relevance"]["label"],"priority":row["tier"]}
        if prompt:
            payload["review_preference"] = "regression" if "регресс" in prompt.lower() else "history"
        for _ in range(max_iterations):
            try:
                proposal = client(payload) if client else _request(payload,proposal_only=True,scenario=True)
            except (OSError,http.client.HTTPException,ValueError,TypeError,KeyError,IndexError,RecursionError):
                source = "fallback"
                reason = "Локальная модель недоступна или нарушен протокол. Взят шаблон."
                attempts.append({"status":"UNAVAILABLE"})
                proposal = baseline
                break
            source = "hybrid" if mode=="hybrid" else "local_llm"
            check = guardrail(proposal,scenario=True)
            attempts.append({k:check[k] for k in ("status","violations","sha256")})
            if check["status"]=="PASSED":
                if mode=="hybrid":
                    proposal = {k:list(dict.fromkeys(baseline[k]+proposal[k])) for k in baseline}
                break
            payload["schema_errors"] = check["violations"]
    gate = guardrail(proposal,scenario=True)
    good = gate["status"]=="PASSED"
    if good:
        plan = _plan(row,source,proposal["checks"],reason)
    else:
        plan = {"steps":[],"status":gate["status"],"source":source,
                "reason":"Ответ отклонён. Разрешены только известные коды тестов."}
    return {"trigger_id":uuid4().hex,"cve_id":row["cve"],"kind":"parser_scenario",
            "model":model,"requested_mode":mode,"source":source,"guardrail":gate,
            "temperature":0 if remote else None,"seed":SEED if remote else None,
            "iterations":len(attempts),"attempts":attempts,"hypothesis":hypothesis,
            "scenario":[{"case":c,"expected":CASES[c]} for c in proposal["cases"]] if good else [],
            "status":gate["status"],"plan":plan,"generation_sec":round(time.perf_counter()-start,6)}
