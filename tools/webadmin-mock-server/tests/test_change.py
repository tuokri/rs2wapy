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

"""Change Map catalog reads and non-mutating selection refreshes."""

from dataclasses import replace
from xml.etree import ElementTree

import pytest
from mock_test_support import CaptureLoader
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import login

from webadmin_mock_server import GameTypeSeed
from webadmin_mock_server import MapSeed
from webadmin_mock_server import MockSeed


def _document(body: str) -> ElementTree.Element:
    return ElementTree.fromstring(
        body.replace("<br>", "<br />").replace("&nbsp;", "&#160;")
    )


def _fragment_document(body: str) -> ElementTree.Element:
    return _document(f"<fragment>{body}</fragment>")


def _element(document: ElementTree.Element, identifier: str) -> ElementTree.Element:
    element = document.find(f".//*[@id='{identifier}']")
    assert element is not None, identifier
    return element


def _options(
    document: ElementTree.Element, identifier: str
) -> list[tuple[str, str, bool]]:
    return [
        (
            option.get("value", ""),
            "".join(option.itertext()).strip(),
            option.get("selected") == "selected",
        )
        for option in _element(document, identifier).findall("{*}option")
    ]


@pytest.mark.asyncio
async def test_change_page_exposes_seeded_catalog_and_no_mutator_profile(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    seed = MockSeed(map_name="VNTE-CuChi")
    client = await client_factory(server_factory(seed))
    await login(client)
    _, response = await client.get("/ServerAdmin/current/change")
    document = _document(response.text)

    assert response.status == 200
    assert response.headers["Content-Type"] == "text/html"
    assert response.headers["Connection"] == "Close"
    assert response.headers["Server"] == "UnrealEngine IpDrv Web Server Build 7258"
    assert [
        (value, selected) for value, _text, selected in _options(document, "gametype")
    ] == [
        ("ROGame.ROGameInfoSkirmish", False),
        ("GreenMenMod.GMGameInfoSkirmish", False),
        ("ROGame.ROGameInfoSupremacy", False),
        ("GreenMenMod.GMGameInfoSupremacy", False),
        ("ROGame.ROGameInfoTerritories", True),
        ("GreenMenMod.GMGameInfoTerritories", False),
    ]
    maps = _options(document, "map")
    assert len(maps) == 26
    assert ("VNTE-CuChi", "VNTE-CuChi (Cu Chi)", True) in maps
    assert "no mutators available" in "".join(_element(document, "mutators").itertext())
    hidden_count = document.find(".//*[@name='mutatorGroupCount']")
    assert hidden_count is not None
    assert hidden_count.get("value") == "0"
    assert _element(document, "btnupdate").get("value") == "update"
    assert _element(document, "btnchange").get("value") == "change"
    assert "GamePassword, AdminPassword, Port, QueryPort" in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "capture_name",
    (
        "change-data-skirmish",
        "change-data-greenmen-skirmish",
        "change-data-supremacy",
        "change-data-greenmen-supremacy",
        "change-data-territories",
        "change-data-greenmen-territories",
    ),
)
async def test_data_refreshes_each_verified_game_type_catalog(
    capture_name: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    load_capture: CaptureLoader,
) -> None:
    seed = MockSeed(map_name="VNTE-CuChi")
    client = await client_factory(server_factory(seed))
    await login(client)
    evidence = load_capture("multiadmin-empty-state", capture_name)
    _, response = await client.post(
        "/ServerAdmin/current/change/data", data=evidence.request["form"]
    )
    actual = _fragment_document(response.text)
    expected = _fragment_document(evidence.response)

    assert response.status == evidence.status == 200
    assert _options(actual, "map") == _options(expected, "map")
    assert _element(actual, "mutatorGroupCount").get("value") == "0"
    assert "no mutators available" in "".join(_element(actual, "mutators").itertext())


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ("get", "post"))
async def test_empty_game_type_returns_exact_empty_selector_shape(
    method: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
) -> None:
    client = await client_factory(server_factory())
    await login(client)
    kwargs = (
        {"params": {"gametype": ""}} if method == "get" else {"data": {"gametype": ""}}
    )
    _, response = await getattr(client, method)(
        "/ServerAdmin/current/change/data", **kwargs
    )
    document = _fragment_document(response.text)

    assert _options(document, "map") == []
    assert _element(document, "mutatorGroupCount").get("value") == "0"
    assert "There are no mutators available for this gametype." in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "capture_name",
    (
        "change-update-skirmish",
        "change-update-greenmen-skirmish",
        "change-update-supremacy",
        "change-update-greenmen-supremacy",
        "change-update-territories",
        "change-update-greenmen-territories",
    ),
)
async def test_update_refreshes_page_without_starting_travel_or_mutating_state(
    capture_name: str,
    server_factory: MockServerFactory,
    client_factory: MockClientFactory,
    load_capture: CaptureLoader,
) -> None:
    server = server_factory(MockSeed(map_name="VNTE-CuChi"))
    client = await client_factory(server)
    await login(client)
    before = server.debug.snapshot()
    evidence = load_capture("multiadmin-empty-state", capture_name)
    _, response = await client.post(
        "/ServerAdmin/current/change",
        data={**evidence.request["form"], "urlextra": "MaxPlayers=32"},
    )
    document = _document(response.text)
    expected = _document(evidence.response)

    assert response.status == evidence.status == 200
    assert _options(document, "gametype") == _options(expected, "gametype")
    assert _options(document, "map") == _options(expected, "map")
    mutator_count = document.find(".//*[@name='mutatorGroupCount']")
    assert mutator_count is not None
    assert mutator_count.get("value") == "0"
    assert _element(document, "urlextra").get("value") == "MaxPlayers=32"
    after = replace(server.debug.snapshot(), request_records=before.request_records)
    assert after == before


@pytest.mark.asyncio
async def test_custom_catalog_is_immutable_escaped_and_change_is_still_deferred(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> None:
    game_types = (
        GameTypeSeed(
            "Example.Game<&>",
            "Example & mode",
            (MapSeed("EX-Map<&>", "Example <map>"),),
        ),
    )
    server = server_factory(
        MockSeed(
            game_type="Example.Game<&>",
            map_name="EX-Map<&>",
            game_types=game_types,
        )
    )
    client = await client_factory(server)
    await login(client)
    _, response = await client.get("/ServerAdmin/current/change")
    before = server.debug.snapshot()

    assert "Example.Game&lt;&amp;&gt;" in response.text
    assert "EX-Map&lt;&amp;&gt; (Example &lt;map&gt;)" in response.text
    _, deferred = await client.post(
        "/ServerAdmin/current/change",
        data={
            "action": "change",
            "gametype": "Example.Game<&>",
            "map": "EX-Map<&>",
        },
    )
    assert deferred.status == 501
    after = replace(server.debug.snapshot(), request_records=before.request_records)
    assert after == before
