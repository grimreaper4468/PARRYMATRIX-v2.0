"""A fake OpenAI-compatible model server (what Ollama / llama-server / LM Studio expose), for tests.

It records every request so tests can inspect exactly what reached the model, and answers with a summary that
cites the references it was given (or with an attempted injection, to check the hub treats output as text).
"""
from __future__ import annotations

import json
import re

import httpx


class FakeModel:
    def __init__(self, models=("llama3.1:8b",), reply: str | None = None):
        self.models = list(models)
        self.reply = reply
        self.requests: list[dict] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"object": "list", "data": [{"id": m, "object": "model"} for m in self.models]})
        if request.url.path.endswith("/chat/completions"):
            body = json.loads(request.content)
            self.requests.append(body)
            user = body["messages"][-1]["content"]
            refs = re.findall(r"^\[((?:N|S)\d+)\]", user, re.M)
            text = self.reply
            if text is None:
                parts = [f"Analyst note {r} describes activity on this host [{r}]." for r in refs[:3]]
                text = " ".join(parts) + " Telemetry covers it [T]."
            return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": text}}],
                                             "usage": {"prompt_tokens": len(user) // 4, "completion_tokens": 60}})
        return httpx.Response(404)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
