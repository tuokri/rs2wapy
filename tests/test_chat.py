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

"""Temporary parser-level smoke coverage, not public RS2WebAdmin integration."""

from __future__ import annotations

import pytest
from sanic import Sanic
from sanic_testing.testing import SanicASGITestClient
from webadmin_mock_server import ChatEvent
from webadmin_mock_server import MockSeed
from webadmin_mock_server import SessionSeed
from webadmin_mock_server import create_mock_server

from rs2wapy.models import BlueTeam
from rs2wapy.models import ChatChannelAll
from rs2wapy.models import ChatChannelTeam
from rs2wapy.models import RedTeam
from rs2wapy.models import Team
from rs2wapy.parsing.parsing import RS2WebAdminResponseParser


# TODO(I02): Replace this temporary shortcut with public RS2WebAdmin chat tests
# once its async lifecycle is ready; relocate any remaining parser-only cases.
@pytest.mark.asyncio
@pytest.mark.parametrize("fragment", (False, True))
async def test_chat_parser_accepts_mock_wire_shape_all_and_team_messages(
    fragment: bool,
) -> None:
    session = SessionSeed("a" * 32, "parser-token", "mock-admin")
    seed = MockSeed(
        sessions=(session,),
        chat_messages=(
            ChatEvent("Admin", "hello all", team=-1, team_only=False),
            ChatEvent("PlayerRed", "team msg", team=0, team_only=True),
            ChatEvent("PlayerBlue", "team response", team=1, team_only=True),
            ChatEvent("PlayerRed", "all chat from North", team=0),
        ),
    )
    server = create_mock_server(seed)
    try:
        async with SanicASGITestClient(server.app) as client:
            client.cookies.set(
                "sessionid", f'"{session.session_id}"', path="/ServerAdmin/"
            )
            _, response = await client.request(
                "GET",
                "/ServerAdmin/current/chat" + ("/data" if fragment else ""),
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            assert response is not None and response.status == 200
            messages = RS2WebAdminResponseParser(encoding="utf-8").parse_chat_messages(
                response.content
            )
            _, consumed = await client.request(
                "POST", "/ServerAdmin/current/chat/data", data={"ajax": "1"}
            )
            assert consumed is not None
            assert (
                RS2WebAdminResponseParser(encoding="utf-8").parse_chat_messages(
                    consumed.content
                )
                == []
            )
        assert len(messages) == 4
        assert messages[0].sender == "Admin"
        assert messages[0].text == "hello all"
        assert messages[0].team == Team.from_hex_color("transparent")
        assert messages[0].channel == ChatChannelAll

        assert messages[1].sender == "PlayerRed"
        assert messages[1].text == "team msg"
        assert messages[1].team == RedTeam
        assert messages[1].channel == ChatChannelTeam

        assert messages[2].sender == "PlayerBlue"
        assert messages[2].text == "team response"
        assert messages[2].team == BlueTeam
        assert messages[2].channel == ChatChannelTeam
        assert messages[3].team == RedTeam and messages[3].channel == ChatChannelAll
    finally:
        Sanic.unregister_app(server.app)
