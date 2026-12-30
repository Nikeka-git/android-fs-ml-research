"""Интерфейс FastAPI без внешних ресурсов и хранения загруженных файлов."""
from datetime import date
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .core import _unique, MAX_BYTES, analyze, iso, read_file
from .reports import markdown
from .routes import mount
from .workflow import Store
import json
import os

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
BASE = Path(__file__).resolve().parent
store = Store()
mount(app, store)
research = None
if os.getenv("PATCHLENS_RESEARCH") == "1":
    from research_trigger_engine.routes import mount_research
    research = mount_research(app, store.root/"research")


@app.get("/", response_class=HTMLResponse)
def index():
    """Отдать локальный UI."""
    return HTMLResponse((BASE / "index.html").read_text(encoding="utf-8"), headers={
        "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        "Referrer-Policy": "no-referrer"})


@app.get("/demo")
def demo():
    """Вернуть маленький синтетический набор."""
    from fastapi.responses import Response
    try:
        data = read_file(BASE.parent / "data" / "demo.json")
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "Не удалось прочитать демонстрационный набор.") from exc
    return Response(data, media_type="application/json")


@app.post("/audit")
async def audit(request: Request, component: Annotated[list[str] | None, Query()] = None,
                as_of: str | None = None, demo_hints: bool = False, ml: bool = True, llm_top: int = Query(default=0, ge=0, le=10)):
    """Принять тело JSON напрямую, не доверяя имени файла и заголовку размера."""
    if request.headers.get("content-type", "").split(";")[0].lower() != "application/json":
        raise HTTPException(415, "Передайте application/json.")
    origin = request.headers.get("origin")
    if origin and origin != "http://" + request.headers.get("host", ""):
        raise HTTPException(403, "Допускаются запросы с локальной страницы.")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "Файл больше 5 МиБ.")
        raw.extend(chunk)

    def process():
        hints, links = None, None
        source = bytes(raw)
        try:
            obj = json.loads(source.decode("utf-8-sig"),object_pairs_hook=_unique)
        except (RecursionError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("Нужен JSON в кодировке UTF-8.") from exc
        if isinstance(obj,dict) and "asb" in obj:
            if set(obj)-{"asb","context","fs_map"}:
                raise ValueError("Допустимы только asb, context и fs_map.")
            hints = obj.get("context",{})
            if not isinstance(hints,dict):
                raise ValueError("Контекст должен быть объектом.")
            if "fs_map" in obj:
                links = json.dumps(obj["fs_map"]).encode()
            source = json.dumps(obj["asb"]).encode()
        elif demo_hints:
            demo_file = BASE.parent/"data/demo.json"
            if obj == json.loads(demo_file.read_bytes()):
                hints = json.loads((BASE.parent/"data/context.demo.json").read_bytes())
        report = analyze(source, iso(as_of) if as_of is not None else date.today(),
                         component, links_raw=links, hints=hints, enabled=ml)
        try:
            store.prepare(report, bytes(raw), llm_top)
            if research is not None:
                from research_trigger_engine.llm_client import endpoint
                research.bind(report)
                report["research_endpoint"] = endpoint()
        except (KeyError, ValueError, TypeError, RecursionError) as exc:
            raise HTTPException(503, "Проверьте журнал аудита и локальные данные исследования.") from exc
        return {"report": report, "markdown": markdown(report)}

    try:
        return await run_in_threadpool(process)
    except OSError as exc:
        raise HTTPException(503, "Данные или хранилище аудита недоступны.") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
