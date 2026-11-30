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

"""Offline compatibility of the Current Game parser with the seeded mock."""

from __future__ import annotations

import pytest
from sanic import Sanic
from sanic_testing.testing import SanicASGITestClient
from webadmin_mock_server import CurrentGameSeed
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server import SessionSeed
from webadmin_mock_server import create_mock_server

from rs2wapy.parsing.parsing import RS2WebAdminResponseParser


@pytest.mark.asyncio
@pytest.mark.parametrize("populated", (False, True))
async def test_current_game_parser_accepts_mock_wire_shape(populated: bool) -> None:
    session = SessionSeed("a" * 32, "parser-token", "mock-admin")
    seed = MockSeed(
        server_name="Parser test server",
        map_name="VNTE-Example",
        sessions=(session,),
        current_game=CurrentGameSeed(
            ranked=False, time_limit=2100, time_remaining=1500
        ),
        players=(
            PlayerSeed("one", "unique-one", "Test player", team="North", score=42),
        )
        if populated
        else (),
    )
    server = create_mock_server(seed)
    try:
        async with SanicASGITestClient(server.app) as client:
            client.cookies.set(
                "sessionid", f'"{session.session_id}"', path="/ServerAdmin/"
            )
            _, response = await client.request("GET", "/ServerAdmin/current")
            assert response is not None and response.status == 200
            current = RS2WebAdminResponseParser(encoding="utf-8").parse_current_game(
                response.content
            )
        assert current.info["Server Name"] == seed.server_name
        assert current.info["Map"] == seed.map_name
        assert current.info["Game Type"] == seed.game_type
        assert not current.ranked
        assert current.rules["Time Limit"] == "2100 seconds (1500 seconds remaining)"
        if populated:
            assert current.player_scoreboard["Player name"] == "Test player"
            assert current.player_scoreboard["Score"] == "42"
    finally:
        Sanic.unregister_app(server.app)
