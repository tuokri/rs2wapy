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

"""Players wire shape and account-versus-connection identity lifecycles."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING
from xml.etree import ElementTree

import pytest
from mock_test_support import CaptureLoader
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import MockTestServer
from mock_test_support import login

from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed

if TYPE_CHECKING:
    from loguru import Message as LogMessage


def _document(body: str) -> ElementTree.Element:
    body = re.sub(r"\bnowrap(?=[ >])", 'nowrap="nowrap"', body)
    return ElementTree.fromstring(body.replace("&nbsp;", "&#160;"))


def _text(element: ElementTree.Element) -> str:
    return "".join(element.itertext()).strip()


def _table(document: ElementTree.Element) -> ElementTree.Element:
    table = document.find(".//*[@id='players']")
    assert table is not None
    return table


def _rows(document: ElementTree.Element) -> list[ElementTree.Element]:
    return _table(document).findall("./{*}tbody/{*}tr")


def _controls(row: ElementTree.Element) -> dict[str, str]:
    return {
        element.attrib["name"].rsplit("_", 1)[0]: element.attrib["value"]
        for element in row.findall(".//{*}input")
    }


@pytest.mark.asyncio
async def test_empty_players_match_captured_headers_controls_and_sort_links(
    authenticated_server: MockTestServer, load_capture: CaptureLoader
) -> None:
    evidence = load_capture("multiadmin-empty-state", "players-sort-ping")
    path = "/ServerAdmin" + evidence.request["url"].removeprefix("{{BASE_URL}}")
    _, response = await authenticated_server.client.get(path)
    actual, expected = _document(response.text), _document(evidence.response)

    assert response.status == evidence.status == 200
    for header in ("Content-Type", "Connection", "Server"):
        assert response.headers[header] == evidence.headers[header]
    for identifier in ("pageTitle", "pageUri", "pageDescription"):
        actual_element = actual.find(f".//*[@id='{identifier}']")
        expected_element = expected.find(f".//*[@id='{identifier}']")
        assert actual_element is not None and expected_element is not None
        assert _text(actual_element) == _text(expected_element)
    assert [element.attrib for element in _table(actual).findall(".//{*}a")] == [
        element.attrib for element in _table(expected).findall(".//{*}a")
    ]
    assert [_text(element) for element in _table(actual).findall(".//{*}th")] == [
        _text(element) for element in _table(expected).findall(".//{*}th")
    ]
    actual_cell = _rows(actual)[0].find("{*}td")
    expected_cell = _rows(expected)[0].find("{*}td")
    assert actual_cell is not None and expected_cell is not None
    assert actual_cell.attrib == expected_cell.attrib
    assert _text(actual_cell) == _text(expected_cell) == "There are no players"
    assert [
        (element.get("name"), element.get("id"), element.get("type"))
        for element in actual.findall(".//{*}input")
    ] == [
        (element.get("name"), element.get("id"), element.get("type"))
        for element in expected.findall(".//{*}input")
    ]


@pytest.mark.asyncio
async def test_player_columns_and_action_options_match_live_two_player_capture(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    load_capture: CaptureLoader,
) -> None:
    steam_id = "76561197960265730"
    steam_unique = f"0x{int(steam_id):016X}"
    egs_unique = f"0x{23385:016X}"
    seed = MockSeed(
        players=(
            PlayerSeed(
                steam_id,
                steam_unique,
                "Alpha",
                team="South",
                ping=12,
                ip_address="192.0.2.2",
            ),
            PlayerSeed(
                "23385",
                egs_unique,
                "Zulu",
                team="North",
                is_admin=True,
                is_member=True,
                is_tracked=True,
                identity_kind="egs",
                ping=12,
                ip_address="192.0.2.3",
            ),
        )
    )
    server = server_factory(seed)
    client = await client_factory(server)
    await login(client)
    before = server.debug.snapshot()
    _, response = await client.get("/ServerAdmin/current/players")
    evidence = load_capture("phase5-two-player-readonly-20261120", "session-a-players")
    body = evidence.response
    for placeholder, value in {
        "{{PLAYER_2}}": "Alpha",
        "{{PLAYER_1}}": "Zulu",
        "{{UNIQUE_ID_1}}": steam_unique,
        "{{UNIQUE_ID_2}}": steam_id,
        "{{UNIQUE_ID_3}}": egs_unique,
        "{{IP_ADDRESS_1}}": "192.0.2.2",
        "{{IP_ADDRESS_2}}": "192.0.2.3",
    }.items():
        body = body.replace(placeholder, value)
    actual, expected = _document(response.text), _document(body)

    assert response.status == 200
    for index, (actual_row, expected_row) in enumerate(
        zip(_rows(actual), _rows(expected), strict=True)
    ):
        assert [_text(cell) for cell in actual_row.findall("{*}td")[:10]] == [
            _text(cell) for cell in expected_row.findall("{*}td")[:10]
        ]
        assert [
            (option.get("value"), _text(option))
            for option in actual_row.findall(".//{*}option")
        ] == [
            (option.get("value"), _text(option))
            for option in expected_row.findall(".//{*}option")
        ]
        controls = _controls(actual_row)
        player = before.players[index]
        assert controls == {
            "__PlayerId": str(player.connection_id),
            "__PlayerKey": player.player_key,
            "__PlayerName": player.name,
        }
        assert actual_row.find(f".//*[@id='__Action_{index}']") is not None
        assert actual_row.find(f".//*[@id='PlayerActionGo_{index}']") is not None
    after = server.debug.snapshot()
    assert replace(after, request_records=before.request_records) == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sortby", "reverse", "expected_pings"),
    (
        ("name", "", [90, 8]),
        ("ping", "", [8, 90]),
        ("ping", "true", [90, 8]),
        ("ping", "1", [8, 90]),
    ),
)
async def test_sorting_does_not_change_connection_ids_or_row_identity(
    sortby: str,
    reverse: str,
    expected_pings: list[int],
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    server = server_factory(
        MockSeed(
            players=(
                PlayerSeed("one", "0x1", "Alpha", ping=90),
                PlayerSeed("two", "0x2", "Zulu", ping=8),
            )
        )
    )
    client = await client_factory(server)
    await login(client)
    before = server.debug.snapshot()
    _, response = await client.get(
        "/ServerAdmin/current/players", params={"sortby": sortby, "reverse": reverse}
    )
    _, post = await client.post(
        "/ServerAdmin/current/players", data={"sortby": sortby, "reverse": reverse}
    )
    rows = _rows(_document(response.text))
    assert [int(_text(row.findall("{*}td")[2])) for row in rows] == expected_pings
    assert [_controls(row) for row in _rows(_document(post.text))] == [
        _controls(row) for row in rows
    ]
    expected = {player.name: player for player in before.players}
    for row in rows:
        controls = _controls(row)
        player = expected[controls["__PlayerName"]]
        assert controls["__PlayerId"] == str(player.connection_id)
        assert controls["__PlayerKey"] == player.player_key
    assert server.debug.snapshot().players == before.players


@pytest.mark.asyncio
async def test_connection_controls_invalidate_keys_without_removing_same_name_accounts(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    event_logs: list[LogMessage],
) -> None:
    seed = MockSeed(
        players=(
            PlayerSeed("account-one", "0x1", "Same", team="North", score=12),
            PlayerSeed("account-two", "0x2", "Same", team="South"),
            PlayerSeed("offline", "0x3", "Offline", connected=False),
        )
    )
    first, second = server_factory(seed), server_factory(seed)
    client = await client_factory(first)
    await login(client)
    original = first.debug.snapshot().players[0]
    observer = first.debug.snapshot().players[1]
    first.debug.connect_player("account-one")
    assert first.debug.snapshot().players[0] == original
    first.debug.disconnect_player("account-one")
    first.debug.disconnect_player("account-one")
    disconnected = first.debug.snapshot().players[0]
    assert (
        not disconnected.connected
        and disconnected.connection_id is None
        and not disconnected.player_key
    )
    assert (
        disconnected.player_id == original.player_id
        and disconnected.unique_id == original.unique_id
    )
    _, page = await client.get("/ServerAdmin/current/players")
    assert [_controls(row)["__PlayerKey"] for row in _rows(_document(page.text))] == [
        observer.player_key
    ]

    first.debug.connect_player("account-one")
    reconnected = first.debug.snapshot().players[0]
    assert reconnected.connected
    assert (
        reconnected.connection_id != original.connection_id
        and reconnected.player_key != original.player_key
    )
    assert reconnected.unique_id == original.unique_id and reconnected.score == 12
    assert first.debug.snapshot().players[1] == observer
    assert second.debug.snapshot().players[0] == original
    first.debug.connect_player("offline")
    assert first.debug.snapshot().players[2].connection_id not in {
        original.connection_id,
        observer.connection_id,
        reconnected.connection_id,
    }
    _, page = await client.get("/ServerAdmin/current/players")
    assert original.player_key not in {
        _controls(row)["__PlayerKey"] for row in _rows(_document(page.text))
    }
    _, current = await client.get("/ServerAdmin/current")
    assert "Offline" in current.text
    changes = [
        message
        for message in event_logs
        if "control-plane player connected" in message
        or "control-plane player disconnected" in message
    ]
    assert len(changes) == 3
    output = "".join(changes)
    assert all(
        value not in output
        for value in (original.player_id, original.unique_id, original.player_key)
    )


@pytest.mark.parametrize("operation", ("connect_player", "disconnect_player"))
def test_unknown_connection_accounts_are_rejected_without_state_change(
    operation: str,
    server_factory: MockServerFactory,
) -> None:
    server = server_factory()
    before = server.debug.snapshot()
    with pytest.raises(ValueError, match="unknown player account"):
        getattr(server.debug, operation)("missing")
    assert server.debug.snapshot() == before


@pytest.mark.asyncio
async def test_bot_spectator_synthetic_egs_and_escaped_metadata_projections(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    value = 'A "<script>x</script>" & caf\u00e9'
    server = server_factory(
        MockSeed(
            players=(
                PlayerSeed(
                    "100001",
                    "mock-egs-100001",
                    value,
                    identity_kind="egs",
                    ip_address=value,
                    steam_id="",
                ),
                PlayerSeed("bot", "0x0", "BOT Example", is_bot=True, team="North"),
                PlayerSeed("offline", "0x3", "Offline", connected=False),
            )
        ),
        enable_debug_panel=True,
    )
    client = await client_factory(server)
    await login(client)
    _, response = await client.get("/ServerAdmin/current/players")
    rows = _rows(_document(response.text))
    assert len(rows) == 1
    cells = rows[0].findall("{*}td")
    assert _text(cells[1]) == value and _text(cells[3]) == value
    assert _text(cells[4]) == f"0x{100001:016X}" and _text(cells[5]) == ""
    assert _text(cells[7]) == "Yes" and _text(cells[0]) == ""
    assert _controls(rows[0])["__PlayerName"] == value
    assert "<script>" not in response.text
    assert "BOT Example" not in response.text and "Offline" not in response.text
    _, current = await client.get("/ServerAdmin/current")
    assert "BOT Example" in current.text
    _, debug = await client.get("/__debug__/state")
    assert "mock-egs-100001" not in debug.text
    assert server.debug.snapshot().players[0].player_key not in debug.text
    server.debug.disconnect_player("100001")
    _, empty = await client.get("/ServerAdmin/current/players")
    assert "There are no players" in empty.text


@pytest.mark.parametrize(
    "players",
    (
        (PlayerSeed("same", "0x1", "One"), PlayerSeed("same", "0x2", "Two")),
        (PlayerSeed("one", "0xA", "Same"), PlayerSeed("two", "0x000a", "Same")),
    ),
)
def test_ambiguous_account_and_unique_ids_are_rejected(
    players: tuple[PlayerSeed, ...],
    server_factory: MockServerFactory,
) -> None:
    with pytest.raises(ValueError, match="already exists"):
        server_factory(MockSeed(players=players))


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ("kick", "sessionban", "whisper", "makemember"))
async def test_advertised_actions_do_not_mutate_player_state_yet(
    action: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    server = server_factory(MockSeed(players=(PlayerSeed("one", "0x1", "Example"),)))
    client = await client_factory(server)
    await login(client)
    player = server.debug.snapshot().players[0]
    _, response = await client.post(
        "/ServerAdmin/current/players",
        data={"action": action, "playerkey": player.player_key},
    )
    assert response.status == 501 and "players-action" in response.text
    assert server.debug.snapshot().players == (player,)
    _, legacy = await client.post(
        "/ServerAdmin/current/players/data",
        data={"action": action, "playerkey": player.player_key},
    )
    assert legacy.status == 404
    assert server.debug.snapshot().players == (player,)
