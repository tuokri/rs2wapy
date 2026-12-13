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

"""Chat pages, incremental HTML fragments, and authenticated message submissions."""

from __future__ import annotations

from sanic import Request
from sanic.response import HTTPResponse

from webadmin_mock_server.auth import get_session
from webadmin_mock_server.current import TEAM_COLORS
from webadmin_mock_server.logging import logger
from webadmin_mock_server.models import ChatTeam
from webadmin_mock_server.models import MockState
from webadmin_mock_server.responses import Message
from webadmin_mock_server.responses import html_response
from webadmin_mock_server.responses import render_page
from webadmin_mock_server.responses import render_template

_CHAT_TEAMS: dict[str, ChatTeam] = {"-1": -1, "0": 0, "1": 1}


def chat_response(request: Request, *, fragment: bool = False) -> HTTPResponse:
    state: MockState = request.app.ctx.mock_state
    session = get_session(request)
    form = (
        request.get_form(keep_blank_values=True) if request.method == "POST" else None
    )
    text = form.get("message", "") if form is not None else ""
    if isinstance(text, str) and text:
        team_value = form.get("teamsay", "-1") if form is not None else "-1"
        team = _CHAT_TEAMS.get(team_value) if isinstance(team_value, str) else None
        if team is None:
            logger.bind(actor=session.username).warning(
                "chat send rejected: unsupported team"
            )
            return render_page(
                "compat/error.jinja",
                title="Chat console",
                page_uri="/current/chat/data" if fragment else "/current/chat",
                admin_name=session.username or "",
                messages=(Message("Unsupported mock chat team.", "error"),),
                status=400,
            )
        state.post_chat_message(session, text, team)
    messages = state.read_chat_messages(session, full_history=not fragment)
    team_colors = {-1: "transparent", 0: TEAM_COLORS[0], 1: TEAM_COLORS[1]}
    team_names = {
        0: next((team.name for team in state.teams if team.index == 0), "North"),
        1: next((team.name for team in state.teams if team.index == 1), "South"),
    }
    if fragment:
        return html_response(
            render_template(
                "compat/chat_messages.jinja",
                chat_messages=messages,
                team_colors=team_colors,
                team_names=team_names,
            ).strip()
        )
    return render_page(
        "compat/chat.jinja",
        title="Chat console",
        page_uri="/current/chat",
        description="This console allows you to chat with the players on the server.",
        admin_name=session.username or "",
        chat_messages=messages,
        team_colors=team_colors,
        team_names=team_names,
    )
