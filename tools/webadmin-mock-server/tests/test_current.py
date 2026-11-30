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

"""Fixture-backed Current Game markup, seeded values, and non-mutating sorting."""

from __future__ import annotations

from dataclasses import replace
from xml.etree import ElementTree

import pytest
from mock_test_support import CaptureLoader
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import login

from webadmin_mock_server import CurrentGameSeed
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server import TeamSeed


def _document(body: str) -> ElementTree.Element:
    return ElementTree.fromstring(
        body.replace("<br>", "<br />").replace("&nbsp;", "&#160;")
    )


def _text(element: ElementTree.Element) -> str:
    return "".join(element.itertext()).strip()


def _element(document: ElementTree.Element, identifier: str) -> ElementTree.Element:
    element = document.find(f".//*[@id='{identifier}']")
    assert element is not None, identifier
    return element


def _rows(document: ElementTree.Element, identifier: str) -> list[list[str]]:
    return [
        [_text(cell) for cell in row.findall("{*}td")]
        for row in _element(document, identifier).findall("./{*}tbody/{*}tr")
    ]


def _definitions(document: ElementTree.Element, identifier: str) -> dict[str, str]:
    element = _element(document, identifier)
    return {
        _text(label): _text(value)
        for label, value in zip(
            element.findall("{*}dt"), element.findall("{*}dd"), strict=True
        )
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "capture_name", ("current-sort-name", "current-sort-name-reverse")
)
async def test_empty_current_game_matches_documented_tables_and_sort_links(
    capture_name: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    load_capture: CaptureLoader,
) -> None:
    client = await client_factory(server_factory())
    await login(client)
    evidence = load_capture("multiadmin-empty-state", capture_name)
    path = "/ServerAdmin" + evidence.request["url"].removeprefix("{{BASE_URL}}")
    _, response = await client.get(path)
    actual, expected = _document(response.text), _document(evidence.response)

    assert response.status == evidence.status == 200
    for header in ("Content-Type", "Connection", "Server"):
        assert response.headers[header] == evidence.headers[header]
    for identifier in ("currentGame", "currentRules"):
        assert list(_definitions(actual, identifier)) == list(
            _definitions(expected, identifier)
        )
    assert _definitions(actual, "currentRules") == _definitions(
        expected, "currentRules"
    )
    for identifier in ("teams", "players"):
        actual_table, expected_table = (
            _element(actual, identifier),
            _element(expected, identifier),
        )
        assert [_text(th) for th in actual_table.findall(".//{*}th")] == [
            _text(th) for th in expected_table.findall(".//{*}th")
        ]
        assert _rows(actual, identifier) == _rows(expected, identifier)
        assert [
            (link.attrib, _text(link)) for link in actual_table.findall(".//{*}a")
        ] == [(link.attrib, _text(link)) for link in expected_table.findall(".//{*}a")]
    assert (
        _element(actual, "notesForm").attrib == _element(expected, "notesForm").attrib
    )
    assert (
        _element(actual, "resetCampaign").attrib
        == _element(expected, "resetCampaign").attrib
    )
    empty_cell = actual.find(".//*[@id='players']/{*}tbody/{*}tr/{*}td")
    assert empty_cell is not None and empty_cell.get("colspan") == "11"


@pytest.mark.asyncio
async def test_two_player_current_matches_captured_scoreboard_values(
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    load_capture: CaptureLoader,
) -> None:
    seed = MockSeed(
        server_name="A" * 34,
        map_name="VNTE-CuChi",
        current_game=CurrentGameSeed(
            map_title="Cu Chi", time_limit=2100, time_remaining=1347, member_count=1
        ),
        teams=(TeamSeed(0, "North", attacking=False), TeamSeed(1, "South")),
        players=(
            PlayerSeed(
                "one",
                "unique-one",
                "{{PLAYER_1}}",
                team="North",
                is_admin=True,
                role="GUERRILLA",
                ping=4,
            ),
            PlayerSeed(
                "two", "unique-two", "{{PLAYER_2}}", team="South", role="GRUNT", ping=12
            ),
        ),
    )
    client = await client_factory(server_factory(seed))
    await login(client)
    _, response = await client.get("/ServerAdmin/current")
    evidence = load_capture("phase5-two-player-readonly-20261120", "session-a-current")
    actual, expected = _document(response.text), _document(evidence.response)

    assert response.status == 200
    assert _rows(actual, "players") == _rows(expected, "players")
    assert _rows(actual, "teams") == _rows(expected, "teams")
    assert _definitions(actual, "currentRules") == _definitions(
        expected, "currentRules"
    )
    assert {
        key: " ".join(value.split())
        for key, value in _definitions(actual, "currentGame").items()
    } == {
        key: " ".join(value.split())
        for key, value in _definitions(expected, "currentGame").items()
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sortby", "reverse", "expected_scores"),
    (
        ("score", None, [80, 20, 9]),
        ("score", "", [9, 20, 80]),
        ("score", "true", [80, 20, 9]),
        ("score", "1", [9, 20, 80]),
        ("name", "", [20, 9, 80]),
        ("role", "", [80, 20, 9]),
        ("ping", "", [80, 20, 9]),
        ("kdratio", "", [20, 9, 80]),
        ("kills", "", [9, 20, 80]),
        ("deaths", "", [80, 20, 9]),
    ),
)
async def test_sorting_keeps_player_fields_and_runtime_state_together(
    sortby: str,
    reverse: str | None,
    expected_scores: list[int],
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    seed = MockSeed(
        players=(
            PlayerSeed(
                "one",
                "unique-one",
                "Same",
                team="North",
                score=9,
                role="Zulu",
                kills=2,
                deaths=10,
                kd_ratio=2,
                ping=100,
            ),
            PlayerSeed(
                "two",
                "unique-two",
                "Same",
                team="South",
                score=80,
                role="Alpha",
                kills=12,
                deaths=1,
                kd_ratio=10,
                ping=9,
            ),
            PlayerSeed(
                "three",
                "unique-three",
                "alpha",
                team="North",
                score=20,
                role="Beta",
                kills=5,
                deaths=5,
                kd_ratio=1,
                ping=50,
            ),
        )
    )
    server = server_factory(seed)
    client = await client_factory(server)
    await login(client)
    before = server.debug.snapshot()
    query = {"sortby": sortby}
    if reverse is not None:
        query["reverse"] = reverse
    _, response = await client.get("/ServerAdmin/current", params=query)
    _, post = await client.post("/ServerAdmin/current", data=query)
    rows = _rows(_document(response.text), "players")

    assert [int(row[3]) for row in rows] == expected_scores
    assert _rows(_document(post.text), "players") == rows
    assert {(row[1], int(row[3]), int(row[7])) for row in rows} == {
        ("Same", 9, 100),
        ("Same", 80, 9),
        ("alpha", 20, 50),
    }
    after = server.debug.snapshot()
    assert replace(after, request_records=before.request_records) == before


@pytest.mark.asyncio
async def test_seeded_info_rules_and_spectator_counts_are_escaped_and_static(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    text = '<script>alert("x")</script> & caf\u00e9'
    seed = MockSeed(
        server_name=text,
        map_name="VNTE-Example",
        current_game=CurrentGameSeed(
            ranked=False,
            game_type_name=text,
            map_title=text,
            mutators=(text,),
            realism_mode=text,
            campaign_active=True,
            notes=text,
            time_limit=100,
            time_remaining=75,
            round_number=2,
            round_limit=3,
            max_players=32,
            max_spectators=4,
            member_count=2,
            max_members=8,
        ),
        teams=(
            TeamSeed(0, text, rounds_won=2, score=12, territories=text),
            TeamSeed(1, "South"),
        ),
        players=(
            PlayerSeed("one", "secret-one", text, team="North", score=12, role=text),
            PlayerSeed("two", "secret-two", "South bot", team="South", is_bot=True),
            PlayerSeed("spectator", "secret-three", "Watcher"),
            PlayerSeed("offline", "secret-four", "Disconnected", connected=False),
        ),
    )
    server = server_factory(seed)
    client = await client_factory(server)
    await login(client)
    _, response = await client.get("/ServerAdmin/current")
    document = _document(response.text)
    rules = _definitions(document, "currentRules")

    assert response.status == 200
    assert "<script>" not in response.text and "Disconnected" not in response.text
    assert _text(_element(document, "notes")) == text
    ranked = document.find(".//*[@class='ranked']")
    assert ranked is not None and _text(ranked) == "Ranked: No"
    game_type_code = document.find(".//*[@id='currentGame']/{*}dd/{*}code")
    assert game_type_code is not None and game_type_code.text == seed.game_type
    assert rules == {
        "Time Limit": "100 seconds75 seconds remaining",
        "Round Limit": "2 of 3",
        "Players (Max)": "2 (32)",
        "Spectators (Max)": "1 (4)",
        "Members (Max)": "2 (8)",
    }
    assert [row[2] for row in _rows(document, "teams")] == ["1", "1"]
    assert any(
        row[1] == "Watcher" and row[-1] == "Yes" and row[0] == ""
        for row in _rows(document, "players")
    )
    assert "secret-" not in response.text
    snapshot_player = server.debug.snapshot().players[0]
    snapshot_player.score = 9999
    assert server.debug.snapshot().players[0].score == 12


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ("save", "resetCampaign"))
async def test_current_write_actions_remain_explicitly_unimplemented(
    action: str, server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    server = server_factory(MockSeed(current_game=CurrentGameSeed(notes="Original")))
    client = await client_factory(server)
    await login(client)
    before = server.debug.snapshot()
    _, response = await client.post(
        "/ServerAdmin/current", data={"action": action, "notes": "Changed"}
    )

    assert response.status == 501 and "current-action" in response.text
    after = server.debug.snapshot()
    assert replace(after, request_records=before.request_records) == before
