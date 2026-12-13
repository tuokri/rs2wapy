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

"""Remembered-cookie restoration, sliding expiry, and session-only isolation."""

from __future__ import annotations

from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from time import time
from typing import TYPE_CHECKING

import pytest
from httpx import Cookies
from mock_test_support import CaptureLoader
from mock_test_support import FakeClock
from mock_test_support import MockASGIClient
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import login
from mock_test_support import login_token

from webadmin_mock_server import AdminSeed
from webadmin_mock_server import ChatEvent
from webadmin_mock_server import MockSeed

if TYPE_CHECKING:
    from loguru import Message as LogMessage


def _cookies(headers: list[str]) -> SimpleCookie:
    cookies = SimpleCookie()
    for header in headers:
        cookies.load(header)
    return cookies


def _tamper(client: MockASGIClient, name: str, value: str) -> None:
    original = next(cookie for cookie in client.cookies.jar if cookie.name == name)
    client.cookies.set(name, value, domain=original.domain, path=original.path)


@pytest.mark.asyncio
@pytest.mark.parametrize("duration", (1800, 3600, 86400, 604800, 2678400))
async def test_remembered_cookie_shape_and_renewal_match_evidence(
    duration: int,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
    load_capture: CaptureLoader,
) -> None:
    server = server_factory(clock=clock)
    client = await client_factory(server)
    _, page = await client.get("/ServerAdmin/")
    _, response = await client.post(
        "/ServerAdmin/",
        data={
            "username": "mock-admin",
            "password": "mock-password",
            "password_hash": "",
            "token": login_token(page.text),
            "remember": str(duration),
        },
        follow_redirects=False,
    )
    assert response.status == 302
    headers = response.headers.get_list("set-cookie")
    assert len(headers) == 2
    cookies = _cookies(headers)
    evidence = load_capture("multiadmin-sha1-authz", "primary-sha1-login-submit")
    reference = _cookies(evidence.headers["Set-Cookie"].splitlines())
    assert set(cookies) == set(reference) == {"authcred", "authtimeout"}
    for name in cookies:
        cookie = cookies[name]
        assert cookie["path"] == reference[name]["path"] == "/ServerAdmin/"
        assert cookie["max-age"] == str(duration)
        assert cookie["expires"]
        assert (
            not cookie["secure"] and not cookie["httponly"] and not cookie["samesite"]
        )
    assert cookies["authtimeout"].value == str(duration)
    assert all(
        cookie.expires is not None and cookie.expires > time()
        for cookie in client.cookies.jar
        if cookie.name != "sessionid"
    )
    initial_expiry = parsedate_to_datetime(cookies["authcred"]["expires"].strip('"'))
    initial_credential = cookies["authcred"].value

    clock.advance(10)
    _, renewed = await client.get("/ServerAdmin/current")
    assert renewed.status == 200 and 'id="currentGame"' in renewed.text
    renewed_cookies = _cookies(renewed.headers.get_list("set-cookie"))
    assert renewed_cookies["authcred"].value == initial_credential
    assert (
        parsedate_to_datetime(renewed_cookies["authcred"]["expires"].strip('"'))
        - initial_expiry
    ).total_seconds() == 10
    assert renewed_cookies["authcred"]["max-age"] == str(duration)
    _, missing = await client.get("/ServerAdmin/unknown")
    assert missing.status == 404
    assert set(_cookies(missing.headers.get_list("set-cookie"))) == {
        "authcred",
        "authtimeout",
    }


@pytest.mark.asyncio
async def test_missing_session_cookie_is_replaced_using_remembered_credentials(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    client = await client_factory(server_factory(clock=clock))
    await login(client, remember="1800")
    old_session = client.cookies.get("sessionid")
    old_credential = client.cookies.get("authcred")
    client.cookies.delete("sessionid")
    clock.advance(50)

    _, response = await client.get("/ServerAdmin/current")
    assert response.status == 200 and 'id="currentGame"' in response.text
    assert client.cookies.get("sessionid") != old_session
    assert client.cookies.get("authcred") == old_credential
    assert set(_cookies(response.headers.get_list("set-cookie"))) == {
        "sessionid",
        "authcred",
        "authtimeout",
    }
    _, following = await client.get("/ServerAdmin/current")
    assert (
        following.status == 200 and len(following.headers.get_list("set-cookie")) == 2
    )


@pytest.mark.asyncio
async def test_remembered_replacement_session_gets_an_independent_chat_cursor(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    server = server_factory(
        MockSeed(chat_messages=(ChatEvent("Player", "Remembered history"),))
    )
    client = await client_factory(server)
    await login(client, remember="1800")
    _, first = await client.get("/ServerAdmin/current/chat/data")
    _, consumed = await client.get("/ServerAdmin/current/chat/data")
    assert "Remembered history" in first.text and not consumed.content
    client.cookies.delete("sessionid")

    _, restored = await client.get("/ServerAdmin/current/chat/data")
    _, next_poll = await client.get("/ServerAdmin/current/chat/data")
    assert restored.status == 200 and "Remembered history" in restored.text
    assert not next_poll.content


@pytest.mark.asyncio
async def test_sliding_expiry_uses_server_clock_even_while_browser_retains_cookies(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    client = await client_factory(server_factory(clock=clock))
    await login(client, remember="1800")
    clock.advance(1799)
    _, active = await client.get("/ServerAdmin/current")
    assert active.status == 200 and 'id="currentGame"' in active.text
    clock.advance(1799)
    _, renewed = await client.get("/ServerAdmin/current")
    assert renewed.status == 200 and 'id="currentGame"' in renewed.text
    stale_cookies = Cookies(client.cookies)
    clock.advance(1800)
    assert client.cookies.get("authcred") is not None

    _, expired = await client.get("/ServerAdmin/current")
    assert expired.status == 200 and 'id="loginform"' in expired.text
    assert "Session timeout." in expired.text
    assert client.cookies.get("authcred") is None
    assert client.cookies.get("authtimeout") is None
    client.cookies.update(stale_cookies)
    _, replay = await client.get("/ServerAdmin/current")
    assert replay.status == 200 and 'id="loginform"' in replay.text
    await login(client)


@pytest.mark.asyncio
async def test_logout_preserves_remembered_login_but_invalidates_the_old_session(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    server = server_factory(clock=clock)
    first = await client_factory(server)
    second = await client_factory(server)
    await login(first, remember="1800")
    await login(second)
    old_session = first.cookies.get("sessionid")
    remembered = first.cookies.get("authcred")

    _, logout = await first.get("/ServerAdmin/logout", follow_redirects=False)
    assert logout.status == 302 and logout.headers["location"] == "/ServerAdmin/"
    assert first.cookies.get("sessionid") is None
    assert first.cookies.get("authcred") == remembered
    clock.advance(20)
    _, restored = await first.get("/ServerAdmin/", follow_redirects=False)
    assert restored.status == 302
    assert restored.headers["location"] == "/ServerAdmin/current"
    assert first.cookies.get("sessionid") != old_session
    _, untouched = await second.get("/ServerAdmin/current")
    assert untouched.status == 200 and "set-cookie" not in untouched.headers
    assert 'id="currentGame"' in untouched.text
    _, second_logout = await second.get("/ServerAdmin/logout", follow_redirects=False)
    assert len(second_logout.headers.get_list("set-cookie")) == 3
    _, second_after = await second.get("/ServerAdmin/current")
    assert second_after.status == 200 and 'id="loginform"' in second_after.text


@pytest.mark.asyncio
@pytest.mark.parametrize("remove_session", (False, True))
@pytest.mark.parametrize(
    "alteration",
    ("missing-credential", "unknown-credential", "missing-timeout", "altered-timeout"),
)
async def test_remembered_authentication_requires_a_valid_cookie_pair(
    remove_session: bool,
    alteration: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    client = await client_factory(server_factory(clock=clock))
    await login(client, remember="1800")
    if remove_session:
        client.cookies.delete("sessionid")
    if alteration == "missing-credential":
        client.cookies.delete("authcred")
    elif alteration == "unknown-credential":
        _tamper(client, "authcred", "not-a-valid-credential")
    elif alteration == "missing-timeout":
        client.cookies.delete("authtimeout")
    else:
        _tamper(client, "authtimeout", "2678400")

    _, response = await client.get("/ServerAdmin/current")
    assert response.status == 200 and 'id="loginform"' in response.text
    assert client.cookies.get("authcred") is None
    assert client.cookies.get("authtimeout") is None


@pytest.mark.asyncio
async def test_remembered_cookies_cannot_cross_accounts_or_server_instances(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    seed = MockSeed(
        admins=(AdminSeed("one", "password-one"), AdminSeed("two", "password-two"))
    )
    server = server_factory(seed, clock=clock)
    first = await client_factory(server)
    second = await client_factory(server)
    other_server = await client_factory(server_factory(seed, clock=clock))
    await login(first, username="one", password="password-one", remember="1800")
    await login(second, username="two", password="password-two", remember="1800")
    first_credential = first.cookies.get("authcred")
    assert first_credential is not None
    _tamper(second, "authcred", first_credential)
    _, swapped = await second.get("/ServerAdmin/current")
    assert swapped.status == 200 and 'id="loginform"' in swapped.text
    other_server.cookies.update(first.cookies)
    _, crossed = await other_server.get("/ServerAdmin/current")
    assert crossed.status == 200 and 'id="loginform"' in crossed.text


@pytest.mark.asyncio
@pytest.mark.parametrize("remember", (None, "0", "-1"))
async def test_session_only_logins_do_not_acquire_an_invented_expiry(
    remember: str | None,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    client = await client_factory(server_factory(clock=clock))
    await login(client, remember=remember)
    assert set(client.cookies) == {"sessionid"}
    clock.advance(2678401)
    _, response = await client.get("/ServerAdmin/current")
    assert response.status == 200 and 'id="currentGame"' in response.text
    assert "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_debug_activity_does_not_renew_remembered_authentication(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    client = await client_factory(server_factory(enable_debug_panel=True, clock=clock))
    await login(client, remember="1800")
    clock.advance(1799)
    _, debug = await client.get("/__debug__/state")
    assert debug.status == 200 and "set-cookie" not in debug.headers
    clock.advance(1)
    client.cookies.delete("sessionid")
    _, expired = await client.get("/ServerAdmin/current")
    assert expired.status == 200 and 'id="loginform"' in expired.text


@pytest.mark.asyncio
async def test_remembered_sessions_of_the_same_account_expire_independently(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
) -> None:
    server = server_factory(clock=clock)
    first = await client_factory(server)
    second = await client_factory(server)
    await login(first, remember="1800")
    await login(second, remember="3600")
    assert first.cookies.get("authcred") != second.cookies.get("authcred")
    clock.advance(1800)

    _, first_response = await first.get("/ServerAdmin/current")
    _, second_response = await second.get("/ServerAdmin/current")
    assert first_response.status == 200 and 'id="loginform"' in first_response.text
    assert second_response.status == 200 and 'id="currentGame"' in second_response.text
    assert second.cookies.get("authcred") is not None


@pytest.mark.asyncio
async def test_remembered_cookies_and_expiry_events_do_not_expose_secrets(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    clock: FakeClock,
    event_logs: list[LogMessage],
) -> None:
    client = await client_factory(server_factory(enable_debug_panel=True, clock=clock))
    await login(client, remember="1800")
    secrets = [str(client.cookies.get(name)) for name in ("sessionid", "authcred")]
    _, debug = await client.get("/__debug__/state")
    client.cookies.delete("sessionid")
    await client.get("/ServerAdmin/current")
    clock.advance(1800)
    await client.get("/ServerAdmin/current")
    output = (
        debug.text
        + "".join(event_logs)
        + str([message.record["extra"] for message in event_logs])
    )
    assert all(secret not in output for secret in secrets)
    events = [
        message
        for message in event_logs
        if "restored" in message or "expired" in message
    ]
    assert len(events) == 2
    assert all(message.record["extra"]["actor"] == "mock-admin" for message in events)
