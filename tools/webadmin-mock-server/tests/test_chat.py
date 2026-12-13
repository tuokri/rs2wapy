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

"""Evidence-backed chat forms, independent cursors, and shared message delivery."""

from __future__ import annotations

from xml.etree import ElementTree

import pytest
from mock_test_support import CaptureLoader
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import MockTestServer
from mock_test_support import login

from webadmin_mock_server import ChatEvent
from webadmin_mock_server import MockSeed

XHR = {"X-Requested-With": "XMLHttpRequest"}
CHAT = "/ServerAdmin/current/chat"


def _document(body: str, *, fragment: bool = False) -> ElementTree.Element:
    if fragment:
        body = f"<root>{body}</root>"
    return ElementTree.fromstring(body.replace("&nbsp;", "&#160;"))


def _element(doc: ElementTree.Element, identifier: str) -> ElementTree.Element:
    element = doc.find(f".//*[@id='{identifier}']")
    assert element is not None, identifier
    return element


def _message_spans(doc: ElementTree.Element) -> list[list[tuple[dict[str, str], str]]]:
    return [
        [(span.attrib, "".join(span.itertext())) for span in div.findall("{*}span")]
        for div in doc.findall(".//{*}div[@class='chatmessage']")
    ]


def _texts(body: str, *, fragment: bool = True) -> list[str]:
    return [
        "".join(span.itertext())
        for span in _document(body, fragment=fragment).findall(
            ".//{*}span[@class='message']"
        )
    ]


@pytest.mark.asyncio
async def test_authenticated_chat_page_has_form_and_refresh_link(
    authenticated_server: MockTestServer, load_capture: CaptureLoader
) -> None:
    evidence = load_capture("phase5-webadmin-chat-send", "webadmin-chat-all")
    _, response = await authenticated_server.client.get(CHAT)
    actual, expected = _document(response.text), _document(evidence.response)

    assert response.status == evidence.status == 200
    for header in ("Content-Type", "Server", "Connection"):
        assert response.headers[header] == evidence.headers[header]
    for identifier in ("pageTitle", "pageDescription"):
        assert _element(actual, identifier).text == _element(expected, identifier).text
    for identifier in ("chatform", "chatmessage"):
        assert (
            _element(actual, identifier).attrib == _element(expected, identifier).attrib
        )
    for doc in (actual, expected):
        assert _element(doc, "chatlog") is not None
        assert _element(doc, "refresh").find("{*}a") is not None
        assert _element(doc, "chatform").find(".//{*}input[@name='rnd']") is not None
    assert [
        (radio.get("value"), radio.get("checked"))
        for radio in _element(actual, "teamsayctrl").findall(".//{*}input")
    ] == [
        (radio.get("value"), radio.get("checked"))
        for radio in _element(expected, "teamsayctrl").findall(".//{*}input")
    ]


@pytest.mark.asyncio
async def test_two_held_sessions_receive_captured_markers_independently(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    load_capture: CaptureLoader,
) -> None:
    server = server_factory()
    clients = [await client_factory(server), await client_factory(server)]
    for client in clients:
        await login(client)
        _, empty = await client.post(f"{CHAT}/data", data={"ajax": "1"}, headers=XHR)
        assert empty.status == 200 and not empty.content
    events = (
        ChatEvent("{{ADMIN_NAME}}", "a1", team=0),
        ChatEvent("{{PLAYER_1}}", "a2", team=0, team_only=True),
        ChatEvent("{{ADMIN_NAME}}", "b1", team=1),
        ChatEvent("{{PLAYER_2}}", "b2", team=1, team_only=True),
    )
    for event in events:
        server.debug.add_chat_message(event)
    evidence = load_capture(
        "phase5-chat-human-markers-held-20261120", "chat-a-marker-poll"
    )
    expected = _message_spans(_document(evidence.response, fragment=True))
    for client, method in zip(clients, ("POST", "GET"), strict=True):
        _, response = await client.request(method, f"{CHAT}/data", headers=XHR)
        assert response.status == evidence.status
        assert response.headers["Content-Type"] == evidence.headers["Content-Type"]
        assert _message_spans(_document(response.text, fragment=True)) == expected
        _, second = await client.post(f"{CHAT}/data", data={"ajax": "1"}, headers=XHR)
        assert second.status == 200 and not second.content
    assert [event.audience for event in server.debug.snapshot().chat_messages] == [
        -1,
        0,
        -1,
        1,
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("route", (CHAT, f"{CHAT}/data"))
@pytest.mark.parametrize("teamsay", ("-1", "0", "1"))
async def test_send_paths_consume_only_the_senders_cursor_and_full_page_replays_history(
    route: str,
    teamsay: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    server = server_factory(MockSeed(chat_messages=(ChatEvent("Player", "seed"),)))
    client = await client_factory(server)
    observer = await client_factory(server)
    await login(client)
    await login(observer)
    await client.get(f"{CHAT}/data", headers=XHR)
    server.debug.add_chat_message(ChatEvent("Player", "unread", team=0))
    _, response = await client.post(
        route,
        data={
            "ajax": "1",
            "message": "sent",
            "teamsay": teamsay,
            "__Submitter": "forged",
        },
        headers=XHR,
    )
    assert response.status == 200
    assert _texts(response.text, fragment=route.endswith("/data")) == (
        ["unread", "sent"] if route.endswith("/data") else ["seed", "unread", "sent"]
    )
    event = server.debug.snapshot().chat_messages[-1]
    assert event.sender == "mock-admin" and event.source == "webadmin"
    assert event.audience == int(teamsay)
    _, consumed = await client.get(f"{CHAT}/data", headers=XHR)
    assert not consumed.content
    _, observed = await observer.post(f"{CHAT}/data", data={"ajax": "1"}, headers=XHR)
    assert _texts(observed.text) == ["seed", "unread", "sent"]
    _, replay = await client.get(CHAT)
    assert _texts(replay.text, fragment=False) == ["seed", "unread", "sent"]
    _, following = await client.post(
        f"{CHAT}/data", data={"ajax": "1", "message": ""}, headers=XHR
    )
    assert not following.content
    assert len(server.debug.snapshot().chat_messages) == 3


@pytest.mark.asyncio
async def test_seed_and_snapshots_do_not_share_mutable_history_or_truncate_at_fifty(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    seed = MockSeed(
        chat_messages=tuple(ChatEvent("Player", f"message {i}") for i in range(55))
    )
    first, second = server_factory(seed), server_factory(seed)
    original = first.debug.snapshot()
    first.debug.add_chat_message(ChatEvent("Player", "new"))
    assert (
        original.chat_messages
        == second.debug.snapshot().chat_messages
        == seed.chat_messages
    )
    assert len(first.debug.snapshot().chat_messages) == 56
    for server, count in ((first, 56), (second, 55)):
        client = await client_factory(server)
        await login(client)
        _, response = await client.get(f"{CHAT}/data", headers=XHR)
        assert len(_texts(response.text)) == count


@pytest.mark.asyncio
async def test_escaped_text_preserves_unicode_whitespace_and_browser_only_length_boundary(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    sender = 'Player "<script>"'
    text = "  <script>& caf\u00e9\n" + "x" * 300 + "  "
    server = server_factory(MockSeed(chat_messages=(ChatEvent(sender, text, team=1),)))
    client = await client_factory(server)
    await login(client)
    _, response = await client.post(
        f"{CHAT}/data", data={"ajax": "1", "message": text}, headers=XHR
    )
    assert response.status == 200 and "<script>" not in response.text
    assert _texts(response.text) == [text, text]
    user = _document(response.text, fragment=True).find(".//{*}span[@class='username']")
    assert user is not None and user.text == sender
    assert server.debug.snapshot().chat_messages[-1].text == text


@pytest.mark.asyncio
@pytest.mark.parametrize("teamsay", ("", "22", "invalid"))
async def test_invalid_send_leaves_pending_messages_unconsumed(
    teamsay: str, server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    seed = MockSeed(chat_messages=(ChatEvent("Player", "pending"),))
    server = server_factory(seed)
    client = await client_factory(server)
    await login(client)
    _, rejected = await client.post(
        f"{CHAT}/data",
        data={"message": "do not append", "teamsay": teamsay},
        headers=XHR,
    )
    assert rejected.status == 400
    assert server.debug.snapshot().chat_messages == seed.chat_messages
    _, response = await client.get(f"{CHAT}/data", headers=XHR)
    assert _texts(response.text) == ["pending"]


@pytest.mark.asyncio
@pytest.mark.parametrize("path", (CHAT, f"{CHAT}/data"))
@pytest.mark.parametrize("method", ("GET", "POST"))
async def test_anonymous_chat_requests_cannot_send_or_consume(
    path: str, method: str, mock_server: MockTestServer
) -> None:
    _, response = await mock_server.client.request(
        method, path, headers=XHR, data={"message": "unauthorized", "teamsay": "0"}
    )
    assert response.status == 200 and 'id="loginform"' in response.text
    assert not mock_server.server.debug.snapshot().chat_messages
