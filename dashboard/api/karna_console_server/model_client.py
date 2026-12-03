"""Bounded Karna assistant runtime across configured AI providers."""
from __future__ import annotations

import json
import uuid

import httpx
from fastapi import HTTPException

from karna_console_core import egress
from karna_console_core.prompts import SYSTEM_PROMPT

MAX_OUTPUT_BYTES = 262_144
MAX_PROVIDER_EVENT_BYTES = 1_048_576










def request_headers(profile: dict, api_key: str | None) -> dict[str, str]:
    headers = {"accept": "application/json"}
    if api_key:
        if profile["provider"] == "anthropic":
            headers.update({"x-api-key": api_key, "anthropic-version": "2023-06-01"})
        else:
            headers["authorization"] = f"Bearer {api_key}"
    bill_to = (profile.get("options") or {}).get("bill_to")
    if profile["provider"] == "huggingface" and bill_to:
        headers["X-HF-Bill-To"] = bill_to
    return headers


def endpoint_for(profile: dict) -> str:
    suffix = "/messages" if profile["provider"] == "anthropic" else "/chat/completions"
    return profile["base_url"].rstrip("/") + suffix



async def _bounded_lines(response: httpx.Response, limit: int):
    """Lines of a streamed response, refusing one that grows past `limit` bytes
    before its newline arrives (aiter_lines would buffer it without bound)."""
    buf = b""
    async for part in response.aiter_bytes():
        buf += part
        while (nl := buf.find(b"\n")) >= 0:
            line, buf = buf[:nl], buf[nl + 1:]
            yield line.rstrip(b"\r").decode("utf-8", "replace")
        if len(buf) > limit:
            raise HTTPException(status_code=502, detail="The provider emitted an oversized stream event.")
    if buf:
        yield buf.decode("utf-8", "replace")

async def complete(profile: dict, api_key: str | None, messages: list[dict]) -> str:
    chunks = []
    async for chunk in stream_complete(profile, api_key, messages):
        chunks.append(chunk)
    return "".join(chunks)


def _event_delta(provider: str, payload: dict) -> str:
    """Extract text from one OpenAI-compatible or Anthropic SSE event."""
    if provider == "anthropic":
        if payload.get("type") != "content_block_delta":
            return ""
        delta = payload.get("delta")
        return delta.get("text", "") if isinstance(delta, dict) and isinstance(delta.get("text"), str) else ""
    try:
        content = payload["choices"][0]["delta"].get("content", "")
    except (KeyError, IndexError, TypeError):
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            item.get("text", "") for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        )
    return ""


def _non_stream_text(provider: str, body: dict) -> str:
    if provider == "anthropic":
        blocks = body.get("content") if isinstance(body, dict) else None
        return "\n".join(
            block.get("text", "") for block in (blocks or [])
            if isinstance(block, dict) and block.get("type") == "text"
        )
    try:
        text = body["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return ""
    return text if isinstance(text, str) else ""


async def stream_complete(profile: dict, api_key: str | None, messages: list[dict]):
    """Yield provider text deltas while retaining non-streaming compatibility."""
    endpoint = endpoint_for(profile)
    headers = {**request_headers(profile, api_key), "content-type": "application/json"}
    if profile["provider"] == "anthropic":
        payload = {
            "model": profile["model"], "system": SYSTEM_PROMPT,
            "messages": messages, "max_tokens": 4096, "temperature": 0.2, "stream": True,
        }
    else:
        payload = {
            "model": profile["model"],
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, *messages],
            "max_tokens": 4096, "temperature": 0.2, "stream": True,
        }
    received = 0
    try:
        timeout = httpx.Timeout(90.0, connect=10.0)
        async with egress.client(timeout=timeout, follow_redirects=False) as client:
            async with client.stream("POST", endpoint, headers=headers, json=payload) as response:
                response.raise_for_status()
                content_type = response.headers.get("content-type", "").lower()
                if "text/event-stream" not in content_type:
                    parts, response_bytes = [], 0
                    async for part in response.aiter_bytes():
                        response_bytes += len(part)
                        if response_bytes > MAX_PROVIDER_EVENT_BYTES:
                            raise HTTPException(status_code=502, detail="The provider response exceeded the assistant response limit.")
                        parts.append(part)
                    raw = b"".join(parts)
                    body = json.loads(raw)
                    text = _non_stream_text(profile["provider"], body)
                    if not text.strip():
                        raise HTTPException(status_code=502, detail="The provider returned an empty assistant response.")
                    if len(text.encode("utf-8")) > MAX_OUTPUT_BYTES:
                        raise HTTPException(status_code=502, detail="The provider response exceeded the assistant output limit.")
                    yield text
                    return
                yielded = False
                async for line in _bounded_lines(response, MAX_PROVIDER_EVENT_BYTES):
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data or data == "[DONE]":
                        continue
                    if len(data.encode("utf-8")) > MAX_PROVIDER_EVENT_BYTES:
                        raise HTTPException(status_code=502, detail="The provider emitted an oversized stream event.")
                    try:
                        chunk = _event_delta(profile["provider"], json.loads(data))
                    except ValueError:
                        continue
                    if not chunk:
                        continue
                    received += len(chunk.encode("utf-8"))
                    if received > MAX_OUTPUT_BYTES:
                        raise HTTPException(status_code=502, detail="The provider response exceeded the assistant output limit.")
                    yielded = True
                    yield chunk
                if not yielded:
                    raise HTTPException(status_code=502, detail="The provider returned an empty assistant response.")
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        detail = "Provider authentication failed." if status in {401, 403} else f"Provider returned HTTP {status}."
        raise HTTPException(status_code=502, detail=detail) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="The model did not respond before the timeout.") from exc
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=502, detail="Provider is unreachable or returned an invalid response.") from exc


# ---- tool-using agent -------------------------------------------------------
# The conversation is kept in a provider-neutral transcript:
#   {"role": "user", "content": str}
#   {"role": "assistant", "content": str, "tool_calls": [{"id", "name", "arguments": dict}]}
#   {"role": "tool", "tool_call_id": str, "name": str, "content": str}
# and converted to the provider's format for each request.





def _openai_messages(system: str, items: list[dict]) -> list[dict]:
    out = [{"role": "system", "content": system}]
    for item in items:
        role = item.get("role")
        if role == "user":
            out.append({"role": "user", "content": item["content"]})
        elif role == "assistant":
            msg = {"role": "assistant", "content": item.get("content") or None}
            if item.get("tool_calls"):
                msg["tool_calls"] = [{"id": c["id"], "type": "function",
                                      "function": {"name": c["name"], "arguments": json.dumps(c.get("arguments") or {})}}
                                     for c in item["tool_calls"]]
            elif not msg["content"]:
                continue
            out.append(msg)
        elif role == "tool":
            out.append({"role": "tool", "tool_call_id": item["tool_call_id"], "content": item["content"]})
    return out


def _anthropic_messages(items: list[dict]) -> list[dict]:
    out: list[dict] = []

    def push(role: str, blocks: list[dict]):
        if not blocks:
            return
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": role, "content": list(blocks)})

    for item in items:
        role = item.get("role")
        if role == "user":
            push("user", [{"type": "text", "text": item["content"]}])
        elif role == "assistant":
            blocks = [{"type": "text", "text": item["content"]}] if item.get("content") else []
            blocks += [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": c.get("arguments") or {}}
                       for c in item.get("tool_calls") or []]
            push("assistant", blocks)
        elif role == "tool":
            push("user", [{"type": "tool_result", "tool_use_id": item["tool_call_id"], "content": item["content"]}])
    return out


class ToolsUnsupported(Exception):
    """The provider refused the request because of the tool definitions."""


def _parse_args(raw) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


async def agent_round(profile: dict, api_key: str | None, system: str, items: list[dict], tools: list[dict]):
    """One model turn. Yields ("delta", text) while streaming, then once
    ("done", {"text": str, "tool_calls": [{"id", "name", "arguments": dict|None}]}).
    `arguments` is None when the model sent JSON that does not parse."""
    endpoint = endpoint_for(profile)
    headers = {**request_headers(profile, api_key), "content-type": "application/json"}
    anthropic = profile["provider"] == "anthropic"
    if anthropic:
        payload = {"model": profile["model"], "system": system, "messages": _anthropic_messages(items),
                   "max_tokens": 4096, "temperature": 0.2, "stream": True,
                   "tools": [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                             for t in tools]}
    else:
        payload = {"model": profile["model"], "messages": _openai_messages(system, items),
                   "max_tokens": 4096, "temperature": 0.2, "stream": True,
                   "tools": [{"type": "function", "function": t} for t in tools]}

    text_parts: list[str] = []
    calls: dict[int, dict] = {}
    received = 0

    def add_text(chunk: str):
        nonlocal received
        received += len(chunk.encode("utf-8"))
        if received > MAX_OUTPUT_BYTES:
            raise HTTPException(status_code=502, detail="The provider response exceeded the assistant output limit.")
        text_parts.append(chunk)

    def openai_calls(raw_calls, fallback_base=0):
        for pos, call in enumerate(raw_calls or []):
            if not isinstance(call, dict):
                continue
            index = call.get("index", fallback_base + pos)
            slot = calls.setdefault(index, {"id": "", "name": "", "args": ""})
            slot["id"] = call.get("id") or slot["id"]
            fn = call.get("function") or {}
            slot["name"] = fn.get("name") or slot["name"]
            args = fn.get("arguments")
            if isinstance(args, dict):
                slot["args"] = args
            elif isinstance(args, str):
                slot["args"] = (slot["args"] if isinstance(slot["args"], str) else "") + args

    try:
        timeout = httpx.Timeout(120.0, connect=10.0)
        async with egress.client(timeout=timeout, follow_redirects=False) as client:
            async with client.stream("POST", endpoint, headers=headers, json=payload) as response:
                if response.status_code in (400, 404, 422) and not received:
                    body = (await response.aread())[:4000].decode("utf-8", "replace").lower()
                    if "tool" in body or "function" in body:
                        raise ToolsUnsupported(body[:300])
                response.raise_for_status()
                content_type = response.headers.get("content-type", "").lower()
                if "text/event-stream" not in content_type:
                    raw = await response.aread()
                    if len(raw) > MAX_PROVIDER_EVENT_BYTES:
                        raise HTTPException(status_code=502, detail="The provider response exceeded the assistant response limit.")
                    body = json.loads(raw)
                    if anthropic:
                        for i, block in enumerate(body.get("content") or []):
                            if block.get("type") == "text" and isinstance(block.get("text"), str):
                                add_text(block["text"])
                            elif block.get("type") == "tool_use":
                                calls[i] = {"id": block.get("id") or "", "name": block.get("name") or "",
                                            "args": block.get("input") or {}}
                    else:
                        message = ((body.get("choices") or [{}])[0] or {}).get("message") or {}
                        if isinstance(message.get("content"), str):
                            add_text(message["content"])
                        openai_calls(message.get("tool_calls"))
                    if text_parts:
                        yield ("delta", "".join(text_parts))
                else:
                    async for line in _bounded_lines(response, MAX_PROVIDER_EVENT_BYTES):
                        if not line.startswith("data:"):
                            continue
                        data = line[5:].strip()
                        if not data or data == "[DONE]":
                            continue
                        try:
                            event = json.loads(data)
                        except ValueError:
                            continue
                        if anthropic:
                            kind = event.get("type")
                            if kind == "content_block_start":
                                block = event.get("content_block") or {}
                                if block.get("type") == "tool_use":
                                    calls[event.get("index", len(calls))] = {
                                        "id": block.get("id") or "", "name": block.get("name") or "", "args": ""}
                            elif kind == "content_block_delta":
                                delta = event.get("delta") or {}
                                if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                                    add_text(delta["text"])
                                    yield ("delta", delta["text"])
                                elif delta.get("type") == "input_json_delta":
                                    slot = calls.get(event.get("index"))
                                    if slot is not None and isinstance(delta.get("partial_json"), str):
                                        slot["args"] += delta["partial_json"]
                        else:
                            try:
                                delta = event["choices"][0].get("delta") or {}
                            except (KeyError, IndexError, TypeError, AttributeError):
                                continue
                            content = delta.get("content")
                            if isinstance(content, str) and content:
                                add_text(content)
                                yield ("delta", content)
                            if delta.get("tool_calls"):
                                openai_calls(delta["tool_calls"], fallback_base=len(calls))
    except ToolsUnsupported:
        raise
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        detail = "Provider authentication failed." if status in {401, 403} else f"Provider returned HTTP {status}."
        raise HTTPException(status_code=502, detail=detail) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=504, detail="The model did not respond before the timeout.") from exc
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Provider is unreachable or returned an invalid response.") from exc

    tool_calls = []
    for _, slot in sorted(calls.items(), key=lambda kv: kv[0]):
        if not slot["name"]:
            continue
        tool_calls.append({"id": slot["id"] or f"call_{uuid.uuid4().hex[:24]}", "name": slot["name"],
                           "arguments": _parse_args(slot["args"])})
    text = "".join(text_parts)
    if not text.strip() and not tool_calls:
        raise HTTPException(status_code=502, detail="The provider returned an empty assistant response.")
    yield ("done", {"text": text, "tool_calls": tool_calls})
