"""Typed, local API for non-executable review plans."""
import json
from typing import Literal
from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")


class Meta(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audit_id: str = Field(pattern=r"^[a-f0-9]{32}$")


class Plan(Payload):
    meta: Meta | None = None
    audit_id: str | None = Field(default=None,pattern=r"^[a-f0-9]{32}$")
    max_iterations: int = Field(default=2,ge=1,le=3,strict=True)
    mode: Literal["rules", "llm", "hybrid", "dry-run"] = "dry-run"


class Evidence(Payload):
    trigger_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    sandbox_mode: Literal["mock", "cuttlefish", "cuttlefish_stub", "log_import"] = "mock"
    fixture: Literal["signal","clean","patched","ambiguous","error","kfence","bug","ext4","f2fs","erofs"] = "signal"
    log: str = Field(default="", max_length=65536)


def call(fn, *args):
    """Return useful errors without exposing local paths."""
    try:
        return fn(*args)
    except (KeyError, FileNotFoundError) as exc:
        raise HTTPException(404, "Запись не найдена. Повторите аудит.") from exc
    except (json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        raise HTTPException(503, "Не удалось прочитать локальный артефакт.") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(503, "Локальное хранилище недоступно.") from exc


def read_metrics(store, *, recent=False):
    """Keep storage failures distinct from invalid request parameters."""
    try:
        with store.lock:
            summary = store.metrics()
            if recent:
                fields = ("timestamp", "event", "cve_id", "verdict", "guardrail_status", "run_id")
                summary["recent"] = [
                    {key: event[key] for key in fields if key in event}
                    for event in reversed(store.events()[-6:])
                ]
            return summary
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise HTTPException(503, "Метрики недоступны. Проверьте локальный журнал и данные.") from exc


def mount(app, store):
    """Install same-origin JSON endpoints. FastAPI validates before dispatch."""
    @app.middleware("http")
    async def protect(request: Request, call_next):
        from fastapi.responses import JSONResponse
        def reject(message, status):
            return JSONResponse({"detail": message}, status, headers={"Cache-Control": "no-store"})

        path = request.url.path
        if path.startswith("/research/") and not any(
            getattr(route, "path", "") == "/research/trigger" for route in app.routes
        ):
            return reject("Research Contour выключен. Запустите сервер с PATCHLENS_RESEARCH=1.", 404)
        if request.method == "POST" and path in ("/trigger","/verify","/research/trigger","/research/verify"):
            origin = request.headers.get("origin")
            if origin and origin != "http://" + request.headers.get("host",""):
                return reject("Неверный Origin", 403)
            if request.headers.get("content-type","").split(";")[0].lower() != "application/json":
                return reject("Ожидается JSON", 415)
            n = request.headers.get("content-length","")
            if not n.isascii() or not n.isdigit() or len(n)>7 or int(n)>420000:
                return reject("Недопустимый объём запроса", 413)
        response = await call_next(request)
        if response.status_code == 400 and response.headers.get("content-type", "").startswith("text/plain"):
            return reject("Недопустимый Host.", 400)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/trigger")
    def trigger(p: Plan):
        if bool(p.meta)==bool(p.audit_id):
            raise HTTPException(422,"Укажите один audit_id.")
        return call(store.create, p.audit_id or p.meta.audit_id, p.cve_id, p.mode, "", p.max_iterations)

    @app.get("/ml/status")
    def ml_status():
        from fs_ml.fs_ml import status
        return status()

    @app.post("/verify")
    def verify(p: Evidence):
        return call(store.check, p.cve_id, p.trigger_id, p.sandbox_mode, p.fixture, p.log)

    @app.get("/runs/{run_id}")
    def detail(run_id: str):
        return call(store.run_detail, run_id)

    @app.get("/metrics")
    def metrics():
        return read_metrics(store, recent=True)
