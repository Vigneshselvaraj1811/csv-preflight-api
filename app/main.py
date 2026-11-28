import asyncio
import base64
import hmac
import json
import os
import re
from email.message import Message

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from .preflight import MAX_BYTES, MAX_ROWS, analyse_csv, compare_schemas

MAX_SCHEMA_BYTES = 256 * 1024
MAX_JSON_BYTES = (MAX_BYTES // 3) * 4 + MAX_SCHEMA_BYTES + 16 * 1024
analysis_semaphore = asyncio.Semaphore(4)


def env_bool(value):
    return str(value or "").strip().lower() in {"1", "true", "yes", "y"}


disable_docs = env_bool(os.getenv("DISABLE_DOCS"))
app = FastAPI(
    title="CSV Import Preflight API",
    version="0.1.0",
    docs_url=None if disable_docs else "/docs",
    redoc_url=None if disable_docs else "/redoc",
    openapi_url=None if disable_docs else "/openapi.json",
)

PREFLIGHT_OPENAPI = {
    "parameters": [
        {"in": "query", "name": "delimiter", "schema": {"type": "string", "maxLength": 1}},
        {"in": "query", "name": "has_header", "schema": {"type": "boolean"}},
        {"in": "query", "name": "max_rows", "schema": {"type": "integer", "minimum": 1, "maximum": MAX_ROWS}},
    ],
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "csv": {"type": "string"},
                        "csv_base64": {"type": "string"},
                        "options": {
                            "type": "object",
                            "properties": {
                                "delimiter": {"type": "string", "maxLength": 1},
                                "has_header": {"type": "boolean"},
                                "max_rows": {"type": "integer", "minimum": 1, "maximum": MAX_ROWS},
                            },
                        },
                        "schema": {"type": "object"},
                    },
                    "oneOf": [{"required": ["csv"]}, {"required": ["csv_base64"]}],
                }
            },
            "text/csv": {"schema": {"type": "string"}},
            "text/plain": {"schema": {"type": "string"}},
        },
    },
}

COMPARE_OPENAPI = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "required": ["source", "target"],
                    "properties": {"source": {"type": "object"}, "target": {"type": "object"}},
                }
            }
        },
    }
}


def verify_proxy_secret(x_rapidapi_proxy_secret: str | None = Header(default=None, alias="X-RapidAPI-Proxy-Secret")):
    expected = os.getenv("RAPIDAPI_PROXY_SECRET")
    if not expected:
        raise HTTPException(status_code=503, detail="proxy secret not configured")
    provided = (x_rapidapi_proxy_secret or "").encode("latin-1", "replace")
    if not hmac.compare_digest(provided, expected.encode("utf-8")):
        raise HTTPException(status_code=403, detail="invalid proxy secret")


def parse_bool(value, default=True):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "y"}:
        return True
    if text in {"0", "false", "no", "n"}:
        return False
    raise ValueError("has_header must be a boolean")


def parse_int(value, default, minimum, maximum):
    if value is None:
        return default
    try:
        parsed = int(str(value))
    except (TypeError, ValueError):
        raise ValueError("max_rows must be an integer")
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"max_rows must be between {minimum} and {maximum}")
    return parsed


def media_type(request):
    return request.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def require_json(request):
    if media_type(request) != "application/json":
        raise HTTPException(status_code=415, detail="content-type must be application/json")


def allowed_text_charset(request):
    header = request.headers.get("content-type", "")
    if not header:
        return True
    message = Message()
    message["content-type"] = header
    charset = (message.get_param("charset") or "utf-8").lower()
    return charset in {"utf-8", "utf8", "us-ascii", "ascii", "cp1252", "windows-1252", "latin-1", "iso-8859-1"}


async def read_limited_body(request, limit):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            declared = int(content_length)
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid content-length")
        if declared > limit:
            raise HTTPException(status_code=413, detail="request too large")

    chunks = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(status_code=413, detail="request too large")
        chunks.append(chunk)
    return b"".join(chunks)


async def read_json_limited(request, limit):
    raw = await read_limited_body(request, limit)
    try:
        return await run_in_threadpool(json.loads, raw)
    except Exception:
        raise HTTPException(status_code=400, detail="invalid json body")


def schema_size(schema):
    if schema is None:
        return 0
    try:
        return len(json.dumps(schema, ensure_ascii=False).encode("utf-8"))
    except (RecursionError, TypeError, ValueError):
        raise HTTPException(status_code=400, detail="schema must be JSON serializable")


async def read_payload(request):
    content_type = media_type(request)

    if content_type == "application/json":
        payload = await read_json_limited(request, MAX_JSON_BYTES)
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="json body must be an object")
        if "csv" in payload and "csv_base64" in payload:
            raise HTTPException(status_code=400, detail="provide csv or csv_base64, not both")

        if "csv_base64" in payload:
            if not isinstance(payload["csv_base64"], str):
                raise HTTPException(status_code=400, detail="csv_base64 must be a string")
            compact = re.sub(r"\s+", "", payload["csv_base64"])
            try:
                data = await run_in_threadpool(base64.b64decode, compact, validate=True)
            except Exception:
                raise HTTPException(status_code=400, detail="csv_base64 is invalid")
        elif "csv" in payload:
            if not isinstance(payload["csv"], str):
                raise HTTPException(status_code=400, detail="csv must be a string")
            try:
                data = payload["csv"].encode("utf-8")
            except UnicodeEncodeError:
                raise HTTPException(status_code=400, detail="csv must be valid UTF-8 text")
        else:
            raise HTTPException(status_code=400, detail="provide csv or csv_base64")

        if len(data) > MAX_BYTES:
            raise HTTPException(status_code=413, detail="request too large")

        options = payload.get("options") or {}
        if not isinstance(options, dict):
            raise HTTPException(status_code=400, detail="options must be an object")
        schema = payload.get("schema")
        if await run_in_threadpool(schema_size, schema) > MAX_SCHEMA_BYTES:
            raise HTTPException(status_code=413, detail="schema too large")
        return data, options, schema

    if content_type in {"", "text/csv", "text/plain"}:
        if not allowed_text_charset(request):
            raise HTTPException(status_code=415, detail="unsupported text charset")
        data = await read_limited_body(request, MAX_BYTES)
        return data, dict(request.query_params), None

    raise HTTPException(status_code=415, detail="content-type must be application/json, text/csv, or text/plain")


@app.get("/health", summary="Service health")
async def health():
    return {"status": "ok", "service": "csv-preflight-api", "version": "0.1.0"}


@app.post("/v1/preflight", summary="Validate CSV before import", dependencies=[Depends(verify_proxy_secret)], openapi_extra=PREFLIGHT_OPENAPI)
async def preflight(request: Request):
    data, options, schema = await read_payload(request)
    try:
        async with analysis_semaphore:
            result = await run_in_threadpool(
                analyse_csv,
                data,
                delimiter=options.get("delimiter"),
                has_header=parse_bool(options.get("has_header"), True),
                max_rows=parse_int(options.get("max_rows"), MAX_ROWS, 1, MAX_ROWS),
                schema=schema,
            )
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return result


@app.post("/v1/schema/compare", summary="Compare two CSV schemas", dependencies=[Depends(verify_proxy_secret)], openapi_extra=COMPARE_OPENAPI)
async def compare(request: Request):
    require_json(request)
    payload = await read_json_limited(request, MAX_SCHEMA_BYTES)
    if not isinstance(payload, dict) or "source" not in payload or "target" not in payload:
        raise HTTPException(status_code=400, detail="provide source and target schemas")
    try:
        async with analysis_semaphore:
            return await run_in_threadpool(compare_schemas, payload["source"], payload["target"])
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
