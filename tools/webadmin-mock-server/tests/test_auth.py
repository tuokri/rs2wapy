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

"""Plaintext login, cookie boundaries, and independent session lifecycles."""

from __future__ import annotations

import re
from xml.etree import ElementTree

import pytest
from httpx import Cookies
from mock_test_support import CaptureLoader
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import MockTestServer
from mock_test_support import login
from mock_test_support import login_token

from webadmin_mock_server import AdminSeed
from webadmin_mock_server import MockSeed
from webadmin_mock_server import SessionSeed


@pytest.mark.asyncio
async def test_login_page_matches_plaintext_form_and_scoped_cookie(
    mock_server: MockTestServer, load_capture: CaptureLoader
) -> None:
    evidence = load_capture("capture", "login-page")
    _, response = await mock_server.client.get("/ServerAdmin/")
    actual = ElementTree.fromstring(response.content)
    expected = ElementTree.fromstring(evidence.response)
    actual_form = actual.find(".//*[@id='loginform']")
    expected_form = expected.find(".//*[@id='loginform']")
    assert actual_form is not None and expected_form is not None
    assert actual_form.attrib == expected_form.attrib
    actual_inputs = actual_form.findall(".//{*}input")
    expected_inputs = expected_form.findall(".//{*}input")
    assert [
        (element.get("name"), element.get("type")) for element in actual_inputs
    ] == [(element.get("name"), element.get("type")) for element in expected_inputs]
    actual_options = actual_form.findall(".//{*}option")
    expected_options = expected_form.findall(".//{*}option")
    assert [element.attrib for element in actual_options] == [
        element.attrib for element in expected_options
    ]
    assert 'var hashAlg = "";' in response.text
    assert response.status == evidence.status == 200
    for header in ("Content-Type", "Connection", "Server"):
        assert response.headers[header] == evidence.headers[header]
    header = response.headers["set-cookie"]
    assert re.fullmatch(r'sessionid="[0-9a-f]+"; path=/ServerAdmin/', header)
    cookie = next(
        cookie
        for cookie in mock_server.client.cookies.jar
        if cookie.name == "sessionid"
    )
    assert cookie.path == "/ServerAdmin/" and not cookie.secure
    assert cookie.expires is None
    _, repeated = await mock_server.client.get("/ServerAdmin/")
    assert login_token(repeated.text) == login_token(response.text)
    assert "set-cookie" not in repeated.headers


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ("GET", "POST"))
@pytest.mark.parametrize(
    "path",
    (
        "/ServerAdmin/current",
        "/ServerAdmin/settings",
        "/ServerAdmin/unknown",
        "/ServerAdmin/logout",
    ),
)
async def test_anonymous_protected_requests_show_login_before_dispatch(
    method: str, path: str, mock_server: MockTestServer
) -> None:
    _, response = await mock_server.client.request(method, path)

    assert response.status == 200
    assert 'id="loginform"' in response.text
    assert "not implemented" not in response.text
    assert "Page not found" not in response.text
    assert login_token(response.text)
    assert mock_server.client.cookies.get("sessionid") is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("foreign_token", (False, True))
async def test_login_rejects_missing_and_other_session_tokens(
    foreign_token: bool, mock_server: MockTestServer, client_factory: MockClientFactory
) -> None:
    await mock_server.client.get("/ServerAdmin/")
    other = await client_factory(mock_server.server)
    _, other_page = await other.get("/ServerAdmin/")
    token = login_token(other_page.text) if foreign_token else ""

    _, response = await mock_server.client.post(
        "/ServerAdmin/",
        data={"username": "mock-admin", "password": "mock-password", "token": token},
    )
    _, protected = await mock_server.client.get("/ServerAdmin/current")

    assert response.status == 200 and "Invalid form data." in response.text
    assert 'id="loginform"' in protected.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("username", "password"),
    (("mock-admin", "wrong-password-marker"), ("unknown-admin", "mock-password")),
)
async def test_invalid_credentials_never_authenticate_or_echo_password(
    username: str, password: str, mock_server: MockTestServer
) -> None:
    _, page = await mock_server.client.get("/ServerAdmin/")
    _, response = await mock_server.client.post(
        "/ServerAdmin/",
        data={
            "username": username,
            "password": password,
            "token": login_token(page.text),
            "remember": "1800",
        },
    )
    _, protected = await mock_server.client.get("/ServerAdmin/current")

    assert response.status == 200 and "Invalid credentials." in response.text
    assert password not in response.text
    assert 'id="loginform"' in protected.text
    assert set(mock_server.client.cookies) == {"sessionid"}


@pytest.mark.asyncio
async def test_empty_login_fields_return_plain_login_without_error(
    mock_server: MockTestServer, load_capture: CaptureLoader
) -> None:
    evidence = load_capture("multiadmin-readonly", "auth-empty-fields")
    await mock_server.client.get("/ServerAdmin/")
    _, response = await mock_server.client.post("/ServerAdmin/", data={})

    assert response.status == evidence.status == 200
    assert 'class="message error"' not in response.text
    assert 'id="loginform"' in response.text
    assert "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_logout_invalidates_only_its_session_and_retained_cookie(
    mock_server: MockTestServer, client_factory: MockClientFactory
) -> None:
    first = mock_server.client
    second = await client_factory(mock_server.server)
    await login(first)
    await login(second)
    first_id = first.cookies.get("sessionid")
    retained = Cookies(first.cookies)

    _, home = await first.get("/ServerAdmin/", follow_redirects=False)
    assert home.status == 302 and home.headers["location"] == "/ServerAdmin/current"
    _, response = await first.get("/ServerAdmin/logout", follow_redirects=False)
    assert response.status == 302 and response.headers["location"] == "/ServerAdmin/"
    assert len(response.headers.get_list("set-cookie")) == 3
    assert first.cookies.get("sessionid") is None
    _, second_current = await second.get("/ServerAdmin/current")
    assert second_current.status == 200 and 'id="currentGame"' in second_current.text
    assert "mock-admin" in second_current.text

    replay = await client_factory(mock_server.server)
    replay.cookies.update(retained)
    _, replayed = await replay.get("/ServerAdmin/current")
    assert replayed.status == 200 and 'id="loginform"' in replayed.text
    assert replay.cookies.get("sessionid") != first_id


@pytest.mark.asyncio
async def test_seeded_credentials_preserve_unicode_and_password_whitespace_without_leaks(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    password = " padded p\u00e4ssword "
    seed = MockSeed(
        admins=(AdminSeed("other-admin", password),),
        sessions=(SessionSeed("a" * 32, "seed-token-marker", "other-admin"),),
    )
    server = server_factory(seed, enable_debug_panel=True)
    client = await client_factory(server)
    await login(client, username="other-admin", password=password)
    _, current = await client.get("/ServerAdmin/current")
    _, debug = await client.get("/__debug__/state")
    _, requests = await client.get("/__debug__/requests")

    assert current.status == 200 and "other-admin" in current.text
    assert 'id="currentGame"' in current.text
    assert password not in current.text + debug.text + requests.text + repr(seed)
    assert "seed-token-marker" not in debug.text + requests.text + repr(seed)
    session_id = client.cookies.get("sessionid")
    assert session_id is not None and session_id not in debug.text + requests.text


@pytest.mark.asyncio
async def test_seeded_sessions_are_copied_between_server_instances(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    session = SessionSeed("a" * 32, "seed-token", "mock-admin")
    seed = MockSeed(sessions=(session,))
    first = await client_factory(server_factory(seed))
    second = await client_factory(server_factory(seed))
    for client in (first, second):
        await client.get("/ServerAdmin/")
        cookie = next(
            cookie for cookie in client.cookies.jar if cookie.name == "sessionid"
        )
        client.cookies.set(
            "sessionid",
            f'"{session.session_id}"',
            domain=cookie.domain,
            path=cookie.path,
        )
    await first.get("/ServerAdmin/logout", follow_redirects=False)
    assert first.cookies.get("sessionid") is None
    _, first_current = await first.get("/ServerAdmin/current")
    _, second_current = await second.get("/ServerAdmin/current")

    assert first_current.status == 200 and 'id="loginform"' in first_current.text
    assert second_current.status == 200 and 'id="currentGame"' in second_current.text
    assert session.username == "mock-admin"
    await login(first)


@pytest.mark.asyncio
async def test_session_cookie_does_not_authenticate_another_server(
    authenticated_server: MockTestServer,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    other = await client_factory(server_factory())
    other.cookies.update(authenticated_server.client.cookies)
    _, response = await other.get("/ServerAdmin/current")

    assert response.status == 200 and 'id="loginform"' in response.text


@pytest.mark.asyncio
async def test_unsupported_remember_duration_does_not_authenticate(
    mock_server: MockTestServer,
) -> None:
    _, page = await mock_server.client.get("/ServerAdmin/")
    _, response = await mock_server.client.post(
        "/ServerAdmin/",
        data={
            "username": "mock-admin",
            "password": "mock-password",
            "token": login_token(page.text),
            "remember": "not-a-duration",
        },
    )
    _, protected = await mock_server.client.get("/ServerAdmin/current")

    assert (
        response.status == 200
        and "Unsupported mock remember duration." in response.text
    )
    assert 'id="loginform"' in protected.text
    assert set(mock_server.client.cookies) == {"sessionid"}


@pytest.mark.parametrize(
    "seed",
    (
        MockSeed(admins=(AdminSeed("duplicate", "one"), AdminSeed("duplicate", "two"))),
        MockSeed(sessions=(SessionSeed("a", "token", "unknown-admin"),)),
        MockSeed(sessions=(SessionSeed("a", "one"), SessionSeed("a", "two"))),
    ),
)
def test_invalid_identity_seeds_are_rejected(
    seed: MockSeed, server_factory: MockServerFactory
) -> None:
    with pytest.raises(ValueError):
        server_factory(seed)


def test_session_seed_rejects_header_injection() -> None:
    with pytest.raises(ValueError, match="hexadecimal"):
        SessionSeed("session\r\ninjected: value", "token")
