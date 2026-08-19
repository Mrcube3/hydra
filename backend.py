#!/usr/bin/env python3
"""HydraGuard FastAPI backend.

GET /api/data  -> {stats, findings, graph:{nodes,edges}} (live first, fallback auto)
GET /          -> the single-file D3 dashboard

The backend computes a weighted risk score per person and exposes one JSON
payload. It tries the live HydraDB node first; if that is unreachable it serves
the identical payload from the pure-Python CSV analyzer, so judging never sees
an empty dashboard.
"""

import os
import time

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from analysis import finalize
import fallback

FORCE_FALLBACK = os.environ.get("HYDRAGUARD_FORCE_FALLBACK") == "1"
HERE = os.path.dirname(os.path.abspath(__file__))

app = FastAPI(title="HydraGuard", version="1.0.0")

_CACHE = {"payload": None, "ts": 0, "ttl": 15}
_LAST_SOURCE = "unknown"


def _compute():
    global _LAST_SOURCE
    if not FORCE_FALLBACK:
        try:
            import hydradb_client
            raw = hydradb_client.analyze_live()
            payload = finalize(raw, "live")
            _LAST_SOURCE = "live"
            return payload
        except Exception as exc:  # node unreachable / query error
            print(f"[hydraguard] live analysis failed ({exc}); using fallback")
    raw = fallback.analyze()
    payload = finalize(raw, "fallback")
    _LAST_SOURCE = payload["source"]
    return payload


def get_payload():
    now = time.time()
    if _CACHE["payload"] and now - _CACHE["ts"] < _CACHE["ttl"]:
        return _CACHE["payload"]
    payload = _compute()
    _CACHE["payload"] = payload
    _CACHE["ts"] = now
    return payload


@app.get("/api/data")
def api_data():
    return JSONResponse(content=get_payload())


@app.get("/api/health")
def api_health():
    return {"source": _LAST_SOURCE, "ok": True}


@app.get("/", response_class=HTMLResponse)
def index():
    with open(os.path.join(HERE, "dashboard.html"), "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")
