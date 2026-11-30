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

"""Plaintext authentication and the cookie-backed WebAdmin session boundary."""

from __future__ import annotations

from collections.abc import Sequence
from hmac import compare_digest

from sanic import Request
from sanic.response import HTTPResponse

from webadmin_mock_server.logging import logger
from webadmin_mock_server.models import MockState
from webadmin_mock_server.models import Session
from webadmin_mock_server.responses import WEBADMIN_BASE_PATH
from webadmin_mock_server.responses import Message
from webadmin_mock_server.responses import is_webadmin_path
from webadmin_mock_server.responses import redirect_response
from webadmin_mock_server.responses import render_page


def get_session(request: Request) -> Session:
    state: MockState = request.app.ctx.mock_state
    session: Session | None = getattr(request.ctx, "webadmin_session", None)
    if session is None:
        session_id = request.cookies.get("sessionid")
        session = (
            state.sessions.get(session_id) if isinstance(session_id, str) else None
        )
        request.ctx.webadmin_new_session = session is None
        if session is None:
            session = state.create_session()
        request.ctx.webadmin_session = session
    return session


def _form_text(request: Request, name: str) -> str:
    value = request.form.get(name) if request.form is not None else None
    return value if isinstance(value, str) else ""


def _login_page(
    request: Request, session: Session, messages: Sequence[Message] = ()
) -> HTTPResponse:
    response = render_page(
        "compat/login.jinja",
        title="Login",
        page_uri="/",
        description=(
            "Log in using the administrator username and password. "
            "Cookies must be enabled for this site."
        ),
        messages=messages,
        token=session.token,
    )
    if request.ctx.webadmin_new_session:
        # Raw header preserves quoted hex without adding Sanic's Secure/SameSite defaults.
        response.headers.add(
            "Set-Cookie", f'sessionid="{session.session_id}"; path={WEBADMIN_BASE_PATH}'
        )
    return response


def _submit_login(request: Request, session: Session) -> HTTPResponse:
    username = _form_text(request, "username")
    password = _form_text(request, "password")
    if not username or not password:
        return _login_page(request, session)
    token = _form_text(request, "token")
    if not compare_digest(session.token.encode("utf-8"), token.encode("utf-8")):
        logger.bind(actor=None).warning("login rejected: invalid form token")
        return _login_page(request, session, (Message("Invalid form data.", "error"),))
    if _form_text(request, "remember") not in ("", "0", "-1"):
        logger.bind(actor=None).warning(
            "login deferred: remembered authentication is not implemented"
        )
        return render_page(
            "compat/not_implemented.jinja",
            title="WebAdmin route not implemented",
            page_uri="/",
            endpoint_id="remembered-auth",
            request_method=request.method,
            status=501,
        )
    state: MockState = request.app.ctx.mock_state
    if not state.authenticate(session, username, password):
        return _login_page(
            request, session, (Message("Invalid credentials.", "error"),)
        )
    return redirect_response(f"{WEBADMIN_BASE_PATH}current")


def authentication_response(request: Request) -> HTTPResponse | None:
    if not is_webadmin_path(request.path):
        return None
    session = get_session(request)
    if session.username is not None:
        return None
    if request.path == WEBADMIN_BASE_PATH and request.method == "POST":
        return _submit_login(request, session)
    return _login_page(request, session)


def logout_response(request: Request) -> HTTPResponse:
    state: MockState = request.app.ctx.mock_state
    state.logout(get_session(request))
    response = redirect_response(WEBADMIN_BASE_PATH)
    for name in ("sessionid", "authcred", "authtimeout"):
        response.headers.add(
            "Set-Cookie", f'{name}=""; path={WEBADMIN_BASE_PATH}; max-age=0'
        )
    return response
