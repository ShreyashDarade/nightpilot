"""``POST /v1/action-callbacks/{token}``: the response bridge's signed confirmation (see action_bridge for the protocol). No user login: the single-use token in
the path plus the HMAC signature are the credentials. Hidden failures: bad token, bad signature and unknown action all answer the same 401."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from triagepilot_api.core.errors import request_id_of
from triagepilot_api.core.rate_limit import limit_ip
from triagepilot_api.response import action_callbacks

MAX_CALLBACK_BYTES = 16 * 1024

router = APIRouter(tags=["actions"])


@router.post("/action-callbacks/{token}", dependencies=[Depends(limit_ip("callback"))])
async def action_callback(token: str, request: Request) -> JSONResponse:
    raw = await request.body()
    rid = request_id_of(request)
    if len(raw) > MAX_CALLBACK_BYTES:
        return JSONResponse({"error": {"code": "PAYLOAD_TOO_LARGE", "message": "callback body too large", "details": []}, "meta": {"request_id": rid}}, status_code=413)
    status, payload = await run_in_threadpool(
        action_callbacks.process, token, raw, request.headers.get("x-tp-timestamp"), request.headers.get("x-tp-signature"),
        source_ip=request.client.host if request.client else None, correlation_id=rid)
    payload.setdefault("meta", {"request_id": rid})
    return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store", "X-Request-ID": rid})
