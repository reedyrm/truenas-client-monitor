import base64
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import collector, config, db, diagnostics, exposure
from .lookups import lookups

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger().addHandler(diagnostics.recent_log)

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
Direction = Literal["inbound", "outbound"]
Hours = Query(24, gt=0, le=24 * 90)


@asynccontextmanager
async def lifespan(_app):
    db.init()
    collector.start()
    yield


# FastAPI's built-in OpenTelemetry support is switched off completely, so no setting or environment
# variable (such as FASTAPI_OTEL_AUTO_CONFIGURE) can make the app export traces, metrics or logs.
TELEMETRY_OFF = {"tracing": False, "metrics": False, "logs": False, "operation_spans": False, "auto_configure": False}

app = FastAPI(title="TrueNAS Client Monitor", lifespan=lifespan, docs_url=None, redoc_url=None,
              telemetry=TELEMETRY_OFF)


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if config.DASHBOARD_PASSWORD and request.url.path != "/healthz":
        header = request.headers.get("authorization", "")
        ok = False
        if header.lower().startswith("basic "):
            try:
                user, _, password = base64.b64decode(header[6:]).decode().partition(":")
                ok = secrets.compare_digest(user, config.DASHBOARD_USER) & secrets.compare_digest(
                    password, config.DASHBOARD_PASSWORD
                )
            except Exception:
                ok = False
        if not ok:
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="TrueNAS Client Monitor"'})
    return await call_next(request)


@app.middleware("http")
async def revalidate_pages(request: Request, call_next):
    """Makes browsers check for a newer page, script or stylesheet on every load. Without this they can keep
    using an old app.css or app.js for days after the app is updated, which breaks the layout. An unchanged
    file costs only a quick check (the reply is "304 Not Modified")."""
    response = await call_next(request)
    path = request.url.path
    if path in ("/", "/diagnostics") or path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


ASSET_REF = re.compile(r'(/static/[\w.-]+\.(?:css|js))"')


def page(name):
    """Serves an HTML page with the app version on its script and stylesheet links (app.css?v=...), so a
    browser fetches fresh copies right after an update instead of mixing new pages with old cached files."""
    with open(os.path.join(STATIC_DIR, name), encoding="utf-8") as f:
        html = f.read()
    version = quote(config.APP_VERSION, safe="")
    return HTMLResponse(ASSET_REF.sub(lambda m: f'{m.group(1)}?v={version}"', html))


@app.get("/")
def index():
    return page("index.html")


@app.get("/diagnostics")
def diagnostics_page():
    return page("diagnostics.html")


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/api/status")
def status():
    return {**collector.state.snapshot(), "version": config.APP_VERSION}


@app.get("/api/diagnostics")
def diagnostics_report(redact: bool = False):
    data = diagnostics.report()
    return diagnostics.redact(data) if redact else data


@app.get("/api/summary")
def summary(hours: float = Hours, direction: Direction = "inbound"):
    return db.summary(hours, direction)


@app.get("/api/peers")
def peers(hours: float = Hours, direction: Direction = "inbound"):
    result = [lookups.enrich(p) for p in db.peers(hours, direction)]
    if direction == "inbound":
        return exposure.flag_peers(result)
    for p in result:
        p["internet"] = False  # the outbound view lists remote hosts the NAS connected to, not clients
    return result


@app.get("/api/exposure")
def exposure_report(hours: float = Hours):
    return exposure.report(hours)


@app.get("/api/datasets")
def datasets(hours: float = Hours, peer: str | None = None):
    if peer:
        return db.peer_datasets(hours, peer)
    return db.datasets(hours)


@app.get("/api/services")
def services(hours: float = Hours, direction: Direction = "inbound", peer: str | None = None):
    return db.services(hours, direction, peer)


@app.get("/api/timeseries")
def timeseries(hours: float = Hours, direction: Direction = "inbound", peer: str | None = None):
    return db.timeseries(hours, direction, peer)


class AliasBody(BaseModel):
    alias: str = Field("", max_length=80)


@app.put("/api/peers/{ip}/alias")
def set_alias(ip: str, body: AliasBody):
    if len(ip) > 64:
        raise HTTPException(400, "invalid ip")
    db.set_alias(ip, body.alias.strip())
    return {"ok": True}
