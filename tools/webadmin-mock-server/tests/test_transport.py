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

"""Native transport and single-interrupt shutdown regression checks."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
from typing import TYPE_CHECKING

import pytest
from mock_test_support import MockServerFactory
from mock_test_support import login_token
from sanic_testing.reusable import ReusableClient

if TYPE_CHECKING:
    from loguru import Message as LogMessage

_PROBE = r"""
import asyncio
import json
import signal
import socket
import sys
import time

from sanic import Sanic

from webadmin_mock_server.cli import _create_cli_app

app = _create_cli_app(debug_panel=True)
report = {}


@app.after_server_start
async def start_probe(app: Sanic, loop: asyncio.AbstractEventLoop) -> None:
    async def probe() -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        request = (
            f"GET {sys.argv[1]} HTTP/1.1\r\n"
            "Host: localhost\r\nConnection: keep-alive\r\n\r\n"
        )
        writer.write(request.encode("ascii"))
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        headers = {}
        for line in head.decode("iso-8859-1").split("\r\n")[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.lower()] = value.strip()
        await reader.readexactly(int(headers["content-length"]))
        report["connection"] = headers["connection"]
        try:
            report["eof"] = await asyncio.wait_for(reader.read(1), timeout=0.5) == b""
        except TimeoutError:
            report["eof"] = False

        if report["eof"]:
            writer.close()
            await writer.wait_closed()
        else:
            # Keep the client open during shutdown; bound cleanup for a failing regression.
            loop.call_later(2.0, writer.close)

        def interrupt() -> None:
            report["interrupted_at"] = time.monotonic()
            # Signal only this child, never the shared Windows console/process group.
            signal.raise_signal(signal.SIGINT)

        loop.call_later(0.1, interrupt)

    app.add_task(probe())


with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    app.run(sock=listener, single_process=True, access_log=False)

report["shutdown_seconds"] = time.monotonic() - report.pop("interrupted_at")
print(json.dumps(report), flush=True)
"""


@pytest.mark.parametrize("path", ("/ServerAdmin/current", "/__debug__/"))
def test_native_connections_close_and_one_interrupt_stops_the_server(path: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", _PROBE, path],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout.splitlines()[-1])

    assert report["connection"] == "close", report
    assert report["eof"], report
    assert report["shutdown_seconds"] < 1.0, report


@pytest.mark.parametrize("remember", ("0", "1800"))
def test_native_login_cookie_scope_and_logout(
    remember: str, server_factory: MockServerFactory, event_logs: list[LogMessage]
) -> None:
    server = server_factory(enable_debug_panel=True)
    loop = asyncio.new_event_loop()
    try:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            with ReusableClient(
                server.app,
                host="127.0.0.1",
                port=port,
                loop=loop,
                server_kwargs={"sock": listener},
            ) as client:
                _, page = client.get("/ServerAdmin/", follow_redirects=False)
                assert page is not None
                assert page.status == 200
                _, result = client.post(
                    "/ServerAdmin/",
                    data={
                        "username": "mock-admin",
                        "password": "mock-password",
                        "token": login_token(page.text),
                        "password_hash": "",
                        "remember": remember,
                    },
                    follow_redirects=False,
                )
                assert result is not None and result.status == 302
                _, current = client.get("/ServerAdmin/current")
                assert current is not None and current.status == 200
                assert 'id="currentGame"' in current.text
                assert len(current.headers.get_list("set-cookie")) == (
                    2 if remember == "1800" else 0
                )
                _, chat = client.post(
                    "/ServerAdmin/current/chat/data",
                    data={"ajax": "1", "message": "Native chat", "teamsay": "0"},
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )
                assert chat is not None and chat.status == 200
                assert 'class="chatmessage"' in chat.text and "Native chat" in chat.text
                assert chat.headers["connection"] == "close"
                _, poll = client.get(
                    "/ServerAdmin/current/chat/data",
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )
                assert poll is not None and poll.status == 200 and not poll.content
                request, _ = client.get("/__debug__/")
                assert request is not None and request.cookies.get("sessionid") is None
                assert request.cookies.get("authcred") is None
                _, result = client.get("/ServerAdmin/logout", follow_redirects=False)
                assert result is not None and result.status == 302
                _, after = client.get("/ServerAdmin/current")
                assert after is not None
                if remember == "1800":
                    assert after.status == 200 and 'id="currentGame"' in after.text
                    assert len(after.headers.get_list("set-cookie")) == 3
                else:
                    assert after.status == 200 and 'id="loginform"' in after.text
    finally:
        loop.close()

    messages = [message.record["message"] for message in event_logs]
    assert sum(message.startswith("mock server ready:") for message in messages) == 1
    assert messages.count("mock server stopping") == 1
    assert messages.count("mock server stopped") == 1
