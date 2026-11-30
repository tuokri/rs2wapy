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

"""Evidence-backed checks for shared compatibility responses."""

from __future__ import annotations

from xml.etree import ElementTree

import pytest
from mock_test_support import CaptureLoader
from mock_test_support import MockTestServer
from sanic import Request
from sanic.response import HTTPResponse

from webadmin_mock_server.responses import Message
from webadmin_mock_server.responses import html_response
from webadmin_mock_server.responses import render_page
from webadmin_mock_server.responses import request_xml_response


@pytest.mark.asyncio
async def test_root_redirect_preserves_location_and_legacy_headers(
    mock_server: MockTestServer, load_capture: CaptureLoader
) -> None:
    evidence = load_capture("capture", "login-page")

    _, response = await mock_server.client.get("/", follow_redirects=False)

    assert response.status == 302
    assert response.headers["location"] == "/ServerAdmin/"
    for header in ("Content-Type", "Server", "Connection"):
        assert response.headers[header] == evidence.headers[header]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fixture_set", "capture_name"),
    (
        ("capture", "get-policy/hashbans"),
        ("multiadmin-readonly", "protected-trailing-slash"),
        ("multiadmin-readonly", "protected-unknown-child"),
    ),
)
async def test_missing_webadmin_pages_match_legacy_error_shape(
    fixture_set: str,
    capture_name: str,
    authenticated_server: MockTestServer,
    load_capture: CaptureLoader,
) -> None:
    evidence = load_capture(fixture_set, capture_name)
    path = "/ServerAdmin" + evidence.request["url"].removeprefix("{{BASE_URL}}")

    _, response = await authenticated_server.client.request(
        evidence.request["method"], path
    )

    assert response.status == evidence.status == 404
    for header in ("Content-Type", "Server", "Connection"):
        assert response.headers[header] == evidence.headers[header]
    expected = ElementTree.fromstring(evidence.response)
    actual = ElementTree.fromstring(response.content)
    for identifier in ("pageUri", "pageTitle"):
        expected_element = expected.find(f".//*[@id='{identifier}']")
        actual_element = actual.find(f".//*[@id='{identifier}']")
        assert expected_element is not None and actual_element is not None
        assert actual_element.text == expected_element.text
    expected_message = expected.find(".//*[@class='message error']")
    actual_message = actual.find(".//*[@class='message error']")
    assert expected_message is not None and actual_message is not None
    assert (actual_message.text or "").strip() == (expected_message.text or "").strip()
    identifiers = {element.get("id") for element in actual.iter()}
    assert {
        "header",
        "adminName",
        "pageDescription",
        "messages",
        "menu",
        "footer",
    } <= identifiers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path", ("/__debug__/missing", "/other", "/ServerAdminExtra/current")
)
async def test_non_webadmin_errors_keep_framework_behavior(
    path: str, mock_server: MockTestServer
) -> None:
    _, response = await mock_server.client.get(path)

    assert response.status == 404
    assert 'id="pageTitle"' not in response.text
    assert response.headers.get("Server") != "UnrealEngine IpDrv Web Server Build 7258"


@pytest.mark.asyncio
async def test_error_pages_do_not_echo_query_data(
    authenticated_server: MockTestServer,
) -> None:
    _, response = await authenticated_server.client.get(
        "/ServerAdmin/missing?token=private"
    )

    assert response.status == 404
    assert "private" not in response.text
    assert (
        authenticated_server.server.debug.snapshot().request_records[-1].path
        == "/ServerAdmin/missing"
    )


def test_page_shell_escapes_dynamic_values_and_uses_utf8() -> None:
    value = 'caf\u00e9 <script>alert("x")</script> &'
    response = render_page(
        "compat/error.jinja",
        title=value,
        page_uri=value,
        admin_name=value,
        description=value,
        messages=(Message(value, "error"),),
    )
    assert response.body is not None
    actual = ElementTree.fromstring(response.body)

    assert b"caf\xc3\xa9" in response.body
    assert b"<script>" not in response.body
    for identifier in ("pageTitle", "pageUri", "pageDescription"):
        element = actual.find(f".//*[@id='{identifier}']")
        assert element is not None and element.text == value
    message = actual.find(".//*[@class='message error']")
    assert message is not None and message.text == value


@pytest.mark.parametrize(
    "messages", ((), (Message("Requested unknown data type: ", "error"),))
)
def test_xml_messages_match_captured_envelope(
    messages: tuple[Message, ...], load_capture: CaptureLoader
) -> None:
    name = "get-data" if messages else "post-current/data"
    evidence = load_capture("capture", name)
    response = request_xml_response(messages)
    expected = ElementTree.fromstring(evidence.response)
    assert response.body is not None
    actual = ElementTree.fromstring(response.body)

    assert response.status == evidence.status
    assert response.content_type == evidence.headers["Content-Type"]
    assert actual.tag == expected.tag == "request"
    actual_messages = actual.find("messages")
    expected_messages = expected.find("messages")
    assert actual_messages is not None and expected_messages is not None
    if messages:
        actual_html = ElementTree.fromstring((actual_messages.text or "").strip())
        expected_html = ElementTree.fromstring((expected_messages.text or "").strip())
        assert actual_html.attrib == expected_html.attrib
        assert (actual_html.text or "").strip() == (expected_html.text or "").strip()
    else:
        assert not (actual_messages.text or "").strip()


def test_xml_messages_escape_html_and_cdata_delimiters() -> None:
    value = "<script> & ]]> caf\u00e9"
    response = request_xml_response((Message(value),))
    assert response.body is not None
    document = ElementTree.fromstring(response.body)
    messages = document.find("messages")
    assert messages is not None
    fragment = ElementTree.fromstring((messages.text or "").strip())

    assert fragment.text == value
    assert not list(fragment)


@pytest.mark.asyncio
async def test_response_helpers_preserve_repeated_cookies(
    mock_server: MockTestServer,
) -> None:
    @mock_server.server.app.get("/__test__/cookies")
    async def cookies(_request: Request) -> HTTPResponse:
        response = html_response("")
        response.add_cookie("test-one", "first", path="/__test__/", secure=False)
        response.add_cookie("test-two", "second", path="/__test__/", secure=False)
        return response

    _, response = await mock_server.client.get("/__test__/cookies")

    headers = response.headers.get_list("set-cookie")
    assert len(headers) == 2
    assert any(header.startswith("test-one=first;") for header in headers)
    assert any(header.startswith("test-two=second;") for header in headers)
    assert dict(response.cookies) == {"test-one": "first", "test-two": "second"}
