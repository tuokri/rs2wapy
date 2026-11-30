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

REMEMBER_DURATIONS = {
    str(value): value for value in (1800, 3600, 86400, 604800, 2678400)
}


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


def _login_page(session: Session, messages: Sequence[Message] = ()) -> HTTPResponse:
    return render_page(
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


def _submit_login(request: Request, session: Session) -> HTTPResponse:
    username = _form_text(request, "username")
    password = _form_text(request, "password")
    if not username or not password:
        return _login_page(session)
    token = _form_text(request, "token")
    if not compare_digest(session.token.encode("utf-8"), token.encode("utf-8")):
        logger.bind(actor=None).warning("login rejected: invalid form token")
        return _login_page(session, (Message("Invalid form data.", "error"),))
    remember_text = _form_text(request, "remember")
    remember = REMEMBER_DURATIONS.get(remember_text, 0)
    if remember_text not in ("", "0", "-1") and remember == 0:
        logger.bind(actor=None).warning("login rejected: unsupported remember duration")
        return _login_page(
            session, (Message("Unsupported mock remember duration.", "error"),)
        )
    state: MockState = request.app.ctx.mock_state
    if not state.authenticate(session, username, password, remember=remember):
        return _login_page(session, (Message("Invalid credentials.", "error"),))
    return redirect_response(f"{WEBADMIN_BASE_PATH}current")


def authentication_response(request: Request) -> HTTPResponse | None:
    if not is_webadmin_path(request.path):
        return None
    session = get_session(request)
    state: MockState = request.app.ctx.mock_state
    expired = state.resume_authentication(
        session,
        str(request.cookies.get("authcred") or ""),
        str(request.cookies.get("authtimeout") or ""),
    )
    if session.username is not None:
        return None
    if request.path == WEBADMIN_BASE_PATH and request.method == "POST":
        return _submit_login(request, session)
    messages = (Message("Session timeout.", "error"),) if expired else ()
    return _login_page(session, messages)


def authentication_cookies(request: Request, response: HTTPResponse) -> None:
    if not is_webadmin_path(request.path) or getattr(
        request.ctx, "webadmin_logged_out", False
    ):
        return
    session: Session | None = getattr(request.ctx, "webadmin_session", None)
    if session is None:
        return
    # Raw headers preserve quoted wire values without Sanic's Secure/SameSite defaults.
    if request.ctx.webadmin_new_session:
        response.headers.add(
            "Set-Cookie", f'sessionid="{session.session_id}"; path={WEBADMIN_BASE_PATH}'
        )
    state: MockState = request.app.ctx.mock_state
    remembered = state.remembered_login(session)
    if remembered is not None:
        attributes = (
            f'path={WEBADMIN_BASE_PATH}; expires="{state.cookie_expiry(remembered.timeout)}"; '
            f"max-age={remembered.timeout}"
        )
        for name, value in (
            ("authcred", session.remember_token),
            ("authtimeout", str(remembered.timeout)),
        ):
            response.headers.add("Set-Cookie", f'{name}="{value}"; {attributes}')
    elif session.username is None and (
        request.cookies.get("authcred") or request.cookies.get("authtimeout")
    ):
        for name in ("authcred", "authtimeout"):
            response.headers.add(
                "Set-Cookie", f'{name}=""; path={WEBADMIN_BASE_PATH}; max-age=0'
            )


def logout_response(request: Request) -> HTTPResponse:
    state: MockState = request.app.ctx.mock_state
    session = get_session(request)
    remembered = state.remembered_login(session)
    state.logout(session)
    request.ctx.webadmin_logged_out = True
    response = redirect_response(WEBADMIN_BASE_PATH)
    names = (
        ("sessionid",)
        if remembered is not None
        else ("sessionid", "authcred", "authtimeout")
    )
    for name in names:
        response.headers.add(
            "Set-Cookie", f'{name}=""; path={WEBADMIN_BASE_PATH}; max-age=0'
        )
    return response
