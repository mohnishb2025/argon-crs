"""Minimal JSON-over-HTTP transport, injectable so tests never touch the network."""

from __future__ import annotations

import json
import urllib.request
from typing import Protocol


class Transport(Protocol):
    def get_json(self, url: str) -> dict: ...

    def post_json(self, url: str, body: dict) -> dict: ...


class UrllibTransport:
    """Real network transport using only the standard library."""

    def __init__(self, timeout: float = 30.0, user_agent: str = "argon-crs") -> None:
        self.timeout = timeout
        self.user_agent = user_agent

    def _send(self, request: urllib.request.Request) -> dict:
        request.add_header("User-Agent", self.user_agent)
        request.add_header("Accept", "application/json")
        with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 (fixed https URLs)
            return json.loads(response.read().decode("utf-8"))

    def get_json(self, url: str) -> dict:
        return self._send(urllib.request.Request(url, method="GET"))

    def post_json(self, url: str, body: dict) -> dict:
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(url, data=data, method="POST")
        request.add_header("Content-Type", "application/json")
        return self._send(request)


class FakeTransport:
    """Serves recorded responses keyed by (method, url). Unknown routes raise KeyError.

    A route whose value is a list serves its items in order, one per call.
    """

    def __init__(self, routes: dict[tuple[str, str], dict | list[dict]]) -> None:
        self.routes = {key: (list(value) if isinstance(value, list) else value) for key, value in routes.items()}
        self.calls: list[tuple[str, str, dict | None]] = []

    def _serve(self, key: tuple[str, str]) -> dict:
        value = self.routes[key]
        if isinstance(value, list):
            if not value:
                raise KeyError(f"no more recorded responses for {key}")
            return value.pop(0)
        return value

    def get_json(self, url: str) -> dict:
        self.calls.append(("GET", url, None))
        return self._serve(("GET", url))

    def post_json(self, url: str, body: dict) -> dict:
        self.calls.append(("POST", url, body))
        return self._serve(("POST", url))
