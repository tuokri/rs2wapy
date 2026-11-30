# Copyright (c) 2026 Tuomo Kriikkula
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Owned test resources, controllable time, and normalized HTTP evidence."""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from collections.abc import Awaitable
from collections.abc import Callable
from collections.abc import Generator
from contextlib import AsyncExitStack
from contextlib import ExitStack
from contextlib import asynccontextmanager
from contextlib import contextmanager
from dataclasses import dataclass
from math import isfinite
from pathlib import Path
from time import monotonic
from typing import NotRequired
from typing import Protocol
from typing import TypedDict
from typing import cast
from xml.etree import ElementTree

from httpx import Cookies
from sanic import Request
from sanic import Sanic
from sanic_testing.testing import SanicASGITestClient
from sanic_testing.testing import TestingResponse

from webadmin_mock_server import MockSeed
from webadmin_mock_server import MockServer
from webadmin_mock_server import create_mock_server

EVIDENCE_DIRECTORY = (
    Path(__file__).resolve().parents[2] / "webadmin-api-docs" / "fixtures"
)


class MockServerFactory(Protocol):
    def __call__(
        self,
        seed: MockSeed | None = None,
        *,
        enable_debug_panel: bool = False,
        clock: Callable[[], float] = monotonic,
    ) -> MockServer: ...


# Inherited HTTPX verb annotations omit Sanic Testing's (request, response) return shape.
class MockASGIClient(Protocol):
    @property
    def is_closed(self) -> bool: ...

    @property
    def cookies(self) -> Cookies: ...

    async def request(
        self, method: str, url: str, **kwargs: object
    ) -> tuple[Request | None, TestingResponse]: ...

    async def get(
        self, url: str, **kwargs: object
    ) -> tuple[Request | None, TestingResponse]: ...

    async def post(
        self, url: str, **kwargs: object
    ) -> tuple[Request | None, TestingResponse]: ...


type MockClientFactory = Callable[[MockServer], Awaitable[MockASGIClient]]


def login_token(document: str) -> str:
    element = ElementTree.fromstring(document).find(".//*[@name='token']")
    assert element is not None
    token = element.get("value")
    assert token
    return token


async def login(
    client: MockASGIClient,
    *,
    username: str = "mock-admin",
    password: str = "mock-password",
    remember: str | None = None,
) -> None:
    _, page = await client.get("/ServerAdmin/", follow_redirects=False)
    data = {
        "token": login_token(page.text),
        "username": username,
        "password": password,
        "password_hash": "",
    }
    if remember is not None:
        data["remember"] = remember
    _, response = await client.post(
        "/ServerAdmin/",
        data=data,
        follow_redirects=False,
    )
    assert response.status == 302
    assert response.headers["location"] == "/ServerAdmin/current"


@dataclass(frozen=True, slots=True)
class MockTestServer:
    server: MockServer
    client: MockASGIClient


@contextmanager
def managed_servers() -> Generator[MockServerFactory]:
    with ExitStack() as resources:

        def create(
            seed: MockSeed | None = None,
            *,
            enable_debug_panel: bool = False,
            clock: Callable[[], float] = monotonic,
        ) -> MockServer:
            server = create_mock_server(
                seed, enable_debug_panel=enable_debug_panel, clock=clock
            )
            resources.callback(Sanic.unregister_app, server.app)
            return server

        yield create


@asynccontextmanager
async def managed_clients() -> AsyncGenerator[MockClientFactory]:
    async with AsyncExitStack() as resources:

        async def create(server: MockServer) -> MockASGIClient:
            client = await resources.enter_async_context(
                SanicASGITestClient(server.app)
            )
            return cast(MockASGIClient, client)

        yield create


@dataclass(slots=True)
class FakeClock:
    _now: float = 0.0

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        if not isfinite(seconds) or seconds < 0:
            raise ValueError("clock advance must be finite and non-negative")
        self._now += seconds


class CaptureRequest(TypedDict):
    method: str
    url: str
    form: dict[str, object]
    headers: NotRequired[dict[str, str]]


class _CaptureRecord(TypedDict):
    name: str
    request: str
    response: str
    status: int
    headers: dict[str, str]


class _CaptureIndex(TypedDict):
    captures: list[_CaptureRecord]


@dataclass(frozen=True, slots=True)
class EvidenceCapture:
    request: CaptureRequest
    status: int
    headers: dict[str, str]
    response: str


@dataclass(frozen=True, slots=True)
class CaptureLoader:
    root: Path = EVIDENCE_DIRECTORY

    def __call__(self, fixture_set: str, capture_name: str) -> EvidenceCapture:
        directory = self.root / fixture_set
        index = cast(
            _CaptureIndex,
            json.loads((directory / "index.json").read_text(encoding="utf-8")),
        )
        records = [
            record for record in index["captures"] if record["name"] == capture_name
        ]
        if len(records) != 1:
            raise LookupError(
                f"expected one capture '{capture_name}' in '{directory}', found {len(records)}"
            )
        record = records[0]
        request = cast(
            CaptureRequest,
            json.loads((directory / record["request"]).read_text(encoding="utf-8")),
        )
        return EvidenceCapture(
            request=request,
            status=record["status"],
            headers=record["headers"],
            response=(directory / record["response"]).read_text(encoding="utf-8"),
        )
