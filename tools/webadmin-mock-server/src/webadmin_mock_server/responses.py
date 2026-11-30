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

"""Shared rendering and transport conventions for the legacy compatibility surface."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from jinja2 import Environment
from jinja2 import FileSystemLoader
from jinja2 import select_autoescape
from sanic.response import HTTPResponse

WEBADMIN_BASE_PATH = "/ServerAdmin/"
SERVER_HEADER = "UnrealEngine IpDrv Web Server Build 7258"

_templates = Environment(
    loader=FileSystemLoader(Path(__file__).resolve().parent / "templates"),
    autoescape=select_autoescape(("html", "xml", "jinja")),
    trim_blocks=True,
    lstrip_blocks=True,
)


@dataclass(frozen=True, slots=True)
class Message:
    text: str
    level: Literal["info", "warning", "error"] = "info"


def is_webadmin_path(path: str) -> bool:
    return path == WEBADMIN_BASE_PATH.rstrip("/") or path.startswith(WEBADMIN_BASE_PATH)


def page_uri(path: str) -> str:
    return path[len(WEBADMIN_BASE_PATH) - 1 :] or "/"


def render_template(template_name: str, **context: object) -> str:
    return _templates.get_template(template_name).render(**context)


def _response(body: str, *, status: int, content_type: str) -> HTTPResponse:
    return HTTPResponse(
        body.encode("utf-8"),
        status=status,
        content_type=content_type,
        headers={"Server": SERVER_HEADER, "Connection": "Close"},
    )


def html_response(body: str, *, status: int = 200) -> HTTPResponse:
    return _response(body, status=status, content_type="text/html")


def xml_response(body: str, *, status: int = 200) -> HTTPResponse:
    return _response(body, status=status, content_type="text/xml")


def redirect_response(location: str) -> HTTPResponse:
    response = html_response("", status=302)
    response.headers["Location"] = location
    return response


def render_page(
    template_name: str,
    *,
    title: str,
    page_uri: str,
    description: str = "",
    admin_name: str = "",
    messages: Sequence[Message] = (),
    status: int = 200,
    **context: object,
) -> HTTPResponse:
    return html_response(
        render_template(
            template_name,
            title=title,
            page_uri=page_uri,
            description=description,
            admin_name=admin_name,
            messages=messages,
            webadmin_base_path=WEBADMIN_BASE_PATH,
            **context,
        ),
        status=status,
    )


def request_xml_response(messages: Sequence[Message] = ()) -> HTTPResponse:
    fragment = render_template("compat/messages.jinja", messages=messages)
    fragment = fragment.replace("]]>", "]]]]><![CDATA[>")
    return xml_response(
        f"<request>\n<messages><![CDATA[\n{fragment}\n]]></messages>\n</request>"
    )
