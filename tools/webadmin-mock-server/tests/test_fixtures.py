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

"""Regression checks for fixture ownership, session isolation, and evidence lookup."""

from __future__ import annotations

import json
from contextlib import nullcontext
from pathlib import Path

import pytest
from mock_test_support import CaptureLoader
from mock_test_support import FakeClock
from mock_test_support import MockASGIClient
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import managed_clients
from mock_test_support import managed_servers
from sanic import Request
from sanic import Sanic
from sanic.exceptions import SanicException
from sanic.response import HTTPResponse
from sanic.response import text

from webadmin_mock_server import MockServer


@pytest.mark.asyncio
@pytest.mark.parametrize("fail", (False, True))
async def test_owned_resources_are_released_on_success_and_failure(
    fail: bool, server_factory: MockServerFactory
) -> None:
    unrelated = server_factory()
    server: MockServer | None = None
    clients: list[MockASGIClient] = []
    expected = (
        pytest.raises(RuntimeError, match="scenario failed") if fail else nullcontext()
    )

    with expected, managed_servers() as create_server:
        server = create_server()
        async with managed_clients() as create_client:
            clients.append(await create_client(server))
            clients.append(await create_client(server))
            await clients[0].get("/", follow_redirects=False)
            if fail:
                raise RuntimeError("scenario failed")

    assert server is not None
    assert all(client.is_closed for client in clients)
    with pytest.raises(SanicException):
        Sanic.get_app(server.app.name)
    assert Sanic.get_app(unrelated.app.name) is unrelated.app


@pytest.mark.asyncio
async def test_session_clients_keep_cookie_jars_isolated(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    server = server_factory()

    @server.app.get("/__test__/cookie")
    async def cookie_probe(request: Request) -> HTTPResponse:
        response = text(str(request.cookies.get("test-session") or ""))
        value = request.args.get("value")
        if value:
            response.add_cookie("test-session", value, path="/__test__/", secure=False)
        return response

    first = await client_factory(server)
    second = await client_factory(server)
    await first.get("/__test__/cookie?value=first")
    await second.get("/__test__/cookie?value=second")
    _, first_response = await first.get("/__test__/cookie")
    _, second_response = await second.get("/__test__/cookie")

    assert first_response.text == "first"
    assert second_response.text == "second"


def test_clock_advances_deadlines_without_sleeping(clock: FakeClock) -> None:
    deadline = clock() + 10

    clock.advance(9)
    assert clock() < deadline
    clock.advance(1)
    assert clock() >= deadline


@pytest.mark.parametrize("seconds", (-1.0, float("nan"), float("inf"), float("-inf")))
def test_clock_rejects_invalid_advances_without_changing_time(
    seconds: float, clock: FakeClock
) -> None:
    clock.advance(5)
    before = clock()

    with pytest.raises(ValueError, match="finite and non-negative"):
        clock.advance(seconds)

    assert clock() == before


def test_capture_lookup_is_scoped_to_the_fixture_set(
    load_capture: CaptureLoader,
) -> None:
    plaintext = load_capture("capture", "login-page")
    multiadmin = load_capture("multiadmin-sha1", "login-page")

    assert plaintext.request["method"] == "GET"
    assert plaintext.request["url"] == "{{BASE_URL}}/"
    assert plaintext.status == 200
    assert plaintext.headers["Content-Type"] == "text/html"
    assert 'id="loginform"' in plaintext.response
    assert 'var hashAlg = "";' in plaintext.response
    assert 'var hashAlg = "sha1";' in multiadmin.response


def test_capture_loader_uses_request_evidence_not_redirected_index_url(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "redirect"
    directory.mkdir()
    record = {
        "name": "login",
        "url": "{{BASE_URL}}/current",
        "request": "login.request.json",
        "response": "login.html",
        "status": 302,
        "headers": {"Location": "/ServerAdmin/current"},
    }
    (directory / "index.json").write_text(
        json.dumps({"captures": [record]}), encoding="utf-8"
    )
    (directory / "login.request.json").write_text(
        json.dumps(
            {
                "method": "POST",
                "url": "{{BASE_URL}}/",
                "form": {"username": "mock-admin"},
            }
        ),
        encoding="utf-8",
    )
    (directory / "login.html").write_text("", encoding="utf-8")

    capture = CaptureLoader(tmp_path)("redirect", "login")

    assert capture.request["url"] == "{{BASE_URL}}/"
    assert capture.request["form"] == {"username": "mock-admin"}
    assert capture.headers["Location"] == "/ServerAdmin/current"


@pytest.mark.parametrize("count", (0, 2))
def test_capture_loader_rejects_missing_or_ambiguous_names(
    count: int, tmp_path: Path
) -> None:
    directory = tmp_path / "ambiguous"
    directory.mkdir()
    (directory / "index.json").write_text(
        json.dumps({"captures": [{"name": "same"}] * count}), encoding="utf-8"
    )

    with pytest.raises(LookupError, match=f"found {count}"):
        CaptureLoader(tmp_path)("ambiguous", "same")
