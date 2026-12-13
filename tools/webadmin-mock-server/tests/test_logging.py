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

"""Logging integration checks for the standalone mock server."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import pytest
from loguru import logger
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import MockTestServer
from mock_test_support import login
from mock_test_support import login_token

from webadmin_mock_server import AdminSeed
from webadmin_mock_server import ChatEvent
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server.logging import _format_record
from webadmin_mock_server.logging import _SanicAccessLogHandler
from webadmin_mock_server.logging import configure_logging

if TYPE_CHECKING:
    from loguru import Message as LogMessage


def test_configure_logging_routes_sanic_access_logs_to_loguru() -> None:
    configure_logging()

    sanic_access_logger = logging.getLogger("sanic.access")

    assert sanic_access_logger.propagate is False
    assert sanic_access_logger.level == logging.INFO
    assert len(sanic_access_logger.handlers) == 1
    assert isinstance(sanic_access_logger.handlers[0], _SanicAccessLogHandler)


def test_sanic_access_log_handler_renders_structured_access_data() -> None:
    messages: list[str] = []
    handler_id = logger.add(messages.append, format=_format_record, colorize=False)
    record = logging.LogRecord("sanic.access", logging.INFO, __file__, 1, "", (), None)
    record.host = "127.0.0.1:50443"
    record.request = (
        "GET http://hidden-url-user:hidden-url-password@127.0.0.1:8081/"
        "__debug__/?token=hidden-query#hidden-fragment"
    )
    record.status = 200
    record.byte = 1234
    record.duration = " 3.4ms"

    try:
        _SanicAccessLogHandler().emit(record)
    finally:
        logger.remove(handler_id)

    assert len(messages) == 1
    assert (
        "| sanic.access - sanic access | 127.0.0.1:50443 | "
        "GET http://127.0.0.1:8081/__debug__/ | 200 | 1234 bytes |  3.4ms"
        in messages[0]
    )
    assert "logging:emit" not in messages[0]
    assert (
        "hidden-url-user" not in messages[0]
        and "hidden-url-password" not in messages[0]
    )
    assert "hidden-query" not in messages[0] and "hidden-fragment" not in messages[0]


def test_invalid_access_url_does_not_expose_its_content(
    event_logs: list[LogMessage],
) -> None:
    record = logging.LogRecord("sanic.access", logging.INFO, __file__, 1, "", (), None)
    record.request = "GET http://[invalid?password=hidden-password"

    _SanicAccessLogHandler().emit(record)

    assert "GET <invalid URL>" in str(event_logs[0])
    assert "hidden-password" not in str(event_logs[0])


def test_formatter_quotes_actor_names_and_preserves_exceptions() -> None:
    messages: list[str] = []
    handler = logger.add(messages.append, format=_format_record, colorize=False)
    try:
        logger.bind(actor="admin\nother-line").info("state changed")
        try:
            raise ValueError("failure marker")
        except ValueError:
            logger.exception("operation failed")
    finally:
        logger.remove(handler)

    assert "actor='admin\\nother-line'" in messages[0]
    assert messages[0].count("\n") == 1
    assert "ValueError: failure marker" in messages[1]


@pytest.mark.asyncio
async def test_login_logout_events_identify_the_authenticated_user(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    event_logs: list[LogMessage],
) -> None:
    client = await client_factory(
        server_factory(MockSeed(admins=(AdminSeed("event-admin", "hidden-password"),)))
    )
    await login(client, username="event-admin", password="hidden-password")
    await client.get("/ServerAdmin/current")
    await client.get("/ServerAdmin/current")
    await client.get("/ServerAdmin/logout", follow_redirects=False)

    events = [
        message
        for message in event_logs
        if message.record["message"].startswith("admin logged")
    ]
    assert [message.record["message"] for message in events] == [
        "admin logged in",
        "admin logged out",
    ]
    assert all(message.record["extra"]["actor"] == "event-admin" for message in events)
    assert "hidden-password" not in "".join(event_logs)
    assert not any("mock server ready" in message for message in event_logs)
    assert not any("mock server stopped" in message for message in event_logs)


@pytest.mark.asyncio
async def test_rejected_logins_have_safe_reasons_without_credentials_or_tokens(
    mock_server: MockTestServer, event_logs: list[LogMessage]
) -> None:
    _, page = await mock_server.client.get("/ServerAdmin/")
    token = login_token(page.text)
    session_id = mock_server.client.cookies.get("sessionid")
    await mock_server.client.post(
        "/ServerAdmin/",
        data={
            "username": "untrusted-user",
            "password": "hidden-password",
            "token": "hidden-token",
        },
    )
    await mock_server.client.post(
        "/ServerAdmin/",
        data={
            "username": "untrusted-user",
            "password": "hidden-password",
            "token": token,
        },
    )
    await mock_server.client.post(
        "/ServerAdmin/",
        data={
            "username": "mock-admin",
            "password": "mock-password",
            "token": token,
            "remember": "not-a-duration",
        },
    )

    warnings = [
        message for message in event_logs if message.record["level"].name == "WARNING"
    ]
    assert len(warnings) == 3
    assert "invalid form token" in warnings[0]
    assert "invalid credentials" in warnings[1]
    assert "unsupported remember duration" in warnings[2]
    output = "".join(warnings) + str([message.record["extra"] for message in warnings])
    assert session_id is not None
    for value in (
        "untrusted-user",
        "hidden-password",
        "hidden-token",
        token,
        session_id,
    ):
        assert value not in output


def test_player_add_event_reports_only_successful_control_plane_mutation(
    server_factory: MockServerFactory, event_logs: list[LogMessage]
) -> None:
    server = server_factory()
    player = PlayerSeed("hidden-player-id", "hidden-unique-id", "hidden-player-name")
    server.debug.add_player(player)
    with pytest.raises(ValueError):
        server.debug.add_player(player)

    additions = [
        message for message in event_logs if "control-plane player added" in message
    ]
    assert len(additions) == 1
    assert "players=1" in additions[0]
    assert additions[0].record["extra"]["actor"] is None
    for value in (player.player_id, player.unique_id, player.name):
        assert value not in "".join(event_logs)


@pytest.mark.asyncio
async def test_chat_events_log_authoritative_actor_without_message_contents(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    event_logs: list[LogMessage],
) -> None:
    server = server_factory(enable_debug_panel=True)
    server.debug.add_chat_message(
        ChatEvent("hidden-player-sender", "hidden-player-message")
    )
    client = await client_factory(server)
    await login(client)
    _, sent = await client.post(
        "/ServerAdmin/current/chat/data",
        headers={"X-Requested-With": "XMLHttpRequest"},
        data={
            "ajax": "1",
            "message": "hidden-admin-message",
            "teamsay": "1",
            "__Submitter": "forged-actor",
        },
    )
    assert sent.status == 200
    _, poll = await client.get("/ServerAdmin/current/chat/data")
    _, state = await client.get("/__debug__/state")
    assert not poll.content

    events = [entry for entry in event_logs if "chat message added" in entry]
    assert len(events) == 2
    assert [entry.record["extra"]["actor"] for entry in events] == [None, "mock-admin"]
    output = "".join(event_logs) + str([entry.record["extra"] for entry in event_logs])
    for value in (
        "hidden-player-sender",
        "hidden-player-message",
        "hidden-admin-message",
        "forged-actor",
    ):
        assert value not in output
        assert value not in state.text
