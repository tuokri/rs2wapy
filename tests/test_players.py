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

"""Offline Players parser checks without constructing the WIP WebAdmin adapter."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
from sanic import Sanic
from sanic_testing.testing import SanicASGITestClient
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server import SessionSeed
from webadmin_mock_server import create_mock_server

from rs2wapy.adapters.adapters import WebAdminAdapter
from rs2wapy.models.models import Player as ClientPlayer
from rs2wapy.parsing import parsing


@pytest.mark.asyncio
@pytest.mark.parametrize("populated", (False, True))
async def test_players_parser_preserves_account_and_connection_identity(
    populated: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Player enrichment is still synchronous in this parser during the async migration.
    steam_api = Mock()
    steam_api.get_persona_names.return_value = {}
    factory = Mock(return_value=steam_api)
    monkeypatch.setattr(parsing, "SteamWebAPI", factory)
    adapter = Mock(spec=WebAdminAdapter)
    account_one = "76561197960265729"
    account_two = "76561197960265730"
    session = SessionSeed("a" * 32, "parser-token", "mock-admin")
    seed = MockSeed(
        sessions=(session,),
        players=(
            PlayerSeed(account_one, f"0x{int(account_one):016X}", "Same", team="North"),
            PlayerSeed(
                account_two,
                f"0x{int(account_two):016X}",
                "Same",
                team="South",
                steam_id="",
            ),
            PlayerSeed("100001", "mock-egs-100001", "EGS", identity_kind="egs"),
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
            _, response = await client.request("GET", "/ServerAdmin/current/players")
            assert response is not None and response.status == 200
            parser = parsing.RS2WebAdminResponseParser(encoding="utf-8")
            players = parser.parse_players(response.content, adapter)
            if not populated:
                assert players == []
                factory.assert_not_called()
                return
            assert len(players) == 3
            assert {player.stats["Unique ID"] for player in players} == {
                player.webadmin_unique_id for player in server.debug.snapshot().players
            }
            steam_players = [
                player for player in players if player.stats["Player name"] == "Same"
            ]
            assert len(steam_players) == 2
            key_models: dict[int, ClientPlayer] = {}
            for player in steam_players:
                # The WIP name accessor expects "Player Name", unlike the captured heading.
                model = ClientPlayer(
                    ident=player.steam_id,
                    stats={"Player Name": player.stats["Player name"]},
                )
                key_models[player.steam_id.as_64] = model
                runtime = next(
                    runtime
                    for runtime in server.debug.snapshot().players
                    if runtime.player_id == str(player.steam_id.as_64)
                )
                assert parser.parse_player_id_key(response.content, model) == (
                    runtime.connection_id,
                    runtime.player_key,
                )
            server.debug.disconnect_player(account_one)
            _, disconnected = await client.request(
                "GET", "/ServerAdmin/current/players"
            )
            assert disconnected is not None
            assert parser.parse_player_id_key(
                disconnected.content, key_models[int(account_one)]
            ) == (
                -1,
                "",
            )
            server.debug.connect_player(account_one)
            _, refreshed = await client.request("GET", "/ServerAdmin/current/players")
            assert refreshed is not None
            runtime = server.debug.snapshot().players[0]
            assert parser.parse_player_id_key(
                refreshed.content, key_models[int(account_one)]
            ) == (
                runtime.connection_id,
                runtime.player_key,
            )
    finally:
        Sanic.unregister_app(server.app)
