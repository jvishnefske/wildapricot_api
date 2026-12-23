"""Test support: a fake HTTPS opener and client factories."""

from __future__ import annotations

import io
import json
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from wildapricot_api import WaApiClient

ACCESS = secrets.token_urlsafe(12)
REFRESH = secrets.token_urlsafe(12)
TOKEN = {"access_token": ACCESS, "expires_in": 1800, "refresh_token": REFRESH}


def new_token(lifetime: int = 1800) -> dict[str, Any]:
    """A token response with a fresh random access token."""
    return {"access_token": secrets.token_urlsafe(12), "expires_in": lifetime}


ACCOUNTS = [{"Id": 4242, "Name": "Test"}]


class FakeResponse(io.BytesIO):
    """A context-manager response with read(), like http.client's."""


@dataclass
class Recorded:
    url: str
    method: str
    headers: dict[str, str]
    body: bytes | None
    timeout: float | None

    def json(self) -> Any:
        return json.loads(self.body or b"null")


@dataclass
class FakeOpener:
    """Returns queued responses in order and records every request."""

    responses: list[Any] = field(default_factory=list)
    requests: list[Recorded] = field(default_factory=list)

    def queue_json(self, payload: Any) -> None:
        self.responses.append(json.dumps(payload).encode())

    def queue_raw(self, body: bytes) -> None:
        self.responses.append(body)

    def queue_http_error(self, code: int) -> None:
        self.responses.append(code)

    def queue_exception(self, exc: Exception) -> None:
        self.responses.append(exc)

    def open(self, request: urllib.request.Request, timeout: float | None = None) -> FakeResponse:
        headers = {k.lower(): v for k, v in request.header_items()}
        self.requests.append(
            Recorded(request.full_url, request.get_method(), headers, request.data, timeout)
        )
        if not self.responses:
            raise AssertionError(f"unexpected request {request.get_method()} {request.full_url}")
        item = self.responses.pop(0)
        if isinstance(item, int):
            raise urllib.error.HTTPError(request.full_url, item, "error", None, None)
        if isinstance(item, Exception):
            raise item
        return FakeResponse(item)


def make_client() -> tuple[WaApiClient, FakeOpener]:
    """A client whose opener is a FakeOpener (nothing touches the network)."""
    fake = FakeOpener()
    api = WaApiClient("cid", "csecret")
    api._opener = fake
    return api, fake


def make_authed_client() -> tuple[WaApiClient, FakeOpener]:
    """A client authenticated with an API key against account 4242."""
    api, fake = make_client()
    fake.queue_json(dict(TOKEN))
    fake.queue_json(ACCOUNTS)
    api.authenticate_with_apikey("key-1")
    fake.requests.clear()
    return api, fake
