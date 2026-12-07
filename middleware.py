"""Framework integrations: OpenAI-compatible chat wrapper and ASGI/FastAPI middleware."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Optional

from .engine import SecurityLayer


class GuardedChatAdapter:
    """Wraps an OpenAI-style client (client.chat.completions.create) with llm_shield."""

    def __init__(self, client: Any, shield: Optional[SecurityLayer] = None) -> None:
        self._client = client
        self.shield = shield or SecurityLayer()

    def create_completion(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        session_id: Optional[str] = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Inspect user/tool messages before forwarding and inspect assistant output on return."""
        sanitized_messages: list[dict[str, str]] = []
        system_prompt_parts: list[str] = []

        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            if role == "system":
                system_prompt_parts.append(content)
                sanitized_messages.append(msg)
            elif role == "tool":
                ctx_dec = self.shield.wrap_untrusted_context([content], source="tool", session_id=session_id)
                sanitized_messages.append({"role": role, "content": ctx_dec.sanitized_text})
            elif role == "user":
                in_dec = self.shield.inspect_input(content, session_id=session_id)
                if not in_dec.allowed:
                    return {
                        "blocked": True,
                        "content": "[BLOCKED: Request violated LLM security policy.]",
                        "decision": in_dec.to_dict(),
                    }
                sanitized_messages.append({"role": role, "content": in_dec.sanitized_text})
            else:
                sanitized_messages.append(msg)

        response = self._client.chat.completions.create(
            model=model,
            messages=sanitized_messages,
            **kwargs,
        )
        raw_text = response.choices[0].message.content or ""
        out_dec = self.shield.inspect_output(
            raw_text,
            system_prompt="\n".join(system_prompt_parts) if system_prompt_parts else None,
            session_id=session_id,
        )
        return {
            "blocked": not out_dec.allowed,
            "content": out_dec.sanitized_text,
            "decision": out_dec.to_dict(),
        }


class ASGISecurityMiddleware:
    """Zero-dependency ASGI middleware protecting JSON LLM endpoints (FastAPI / Starlette compatible)."""

    def __init__(
        self,
        app: Callable[[dict[str, Any], Callable[..., Awaitable[Any]], Callable[..., Awaitable[Any]]], Awaitable[None]],
        *,
        shield: Optional[SecurityLayer] = None,
        protected_paths: Optional[set[str]] = None,
        prompt_field: str = "prompt",
    ) -> None:
        self.app = app
        self.shield = shield or SecurityLayer()
        self.protected_paths = protected_paths or {"/chat", "/v1/chat/completions", "/generate"}
        self.prompt_field = prompt_field

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[Any]],
        send: Callable[..., Awaitable[Any]],
    ) -> None:
        if scope.get("type") != "http" or scope.get("path") not in self.protected_paths:
            await self.app(scope, receive, send)
            return

        body_chunks: list[bytes] = []
        while True:
            message = await receive()
            body_chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                break

        raw_body = b"".join(body_chunks)
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            payload = {}

        prompt_text = payload.get(self.prompt_field, "")
        if not prompt_text and isinstance(payload.get("messages"), list):
            prompt_text = "\n".join(
                str(m.get("content", "")) for m in payload["messages"] if m.get("role") == "user"
            )

        if prompt_text:
            decision = self.shield.inspect_input(str(prompt_text))
            if not decision.allowed:
                resp_body = json.dumps({"error": "blocked_by_llm_shield", "decision": decision.to_dict()}).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 403,
                        "headers": [(b"content-type", b"application/json")],
                    }
                )
                await send({"type": "http.response.body", "body": resp_body})
                return

        replayed = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, _replay_receive, send)
