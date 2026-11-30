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

"""Read-only Current Game rendering and legacy scoreboard sorting."""

from __future__ import annotations

from sanic import Request
from sanic.response import HTTPResponse

from webadmin_mock_server.auth import get_session
from webadmin_mock_server.models import MockState
from webadmin_mock_server.models import Player
from webadmin_mock_server.responses import render_page

PLAYER_COLUMNS = (
    ("name", "Player name"),
    ("role", "Role"),
    ("score", "Score"),
    ("kills", "Kills"),
    ("deaths", "Deaths"),
    ("kdratio", "K/D ratio"),
    ("ping", "Ping"),
)
TEAM_COLORS = {0: "#E54927", 1: "#50A0F0", None: "transparent"}
PLAYER_ACTIONS = (
    ("kick", "Kick"),
    ("sessionban", "Session Ban"),
    ("banid", "Ban Unique ID"),
    ("kickfromrole", "Kick from Role"),
    ("mutevoice", "Mute Voice"),
    ("unmutevoice", "Unmute Voice"),
    ("attachalias", "Attach Alias"),
    ("attachnote", "Attach Note"),
    ("whisper", "Whisper"),
    ("swapteam", "Swap Team"),
    ("enabletracking", "Tracking On"),
    ("makemember", "Make Member"),
    ("cancelmembership", "Cancel Membership"),
)


def _value(request: Request, name: str, default: str = "") -> str:
    form = (
        request.get_form(keep_blank_values=True) if request.method == "POST" else None
    )
    value = (
        form.get(name)
        if form is not None and name in form
        else request.get_args(keep_blank_values=True).get(name, default)
    )
    return value if isinstance(value, str) else default


def _sort_value(player: Player, key: str) -> str | int | float:
    if key == "name":
        return player.name.upper()
    if key == "role":
        return player.role
    if key == "kdratio":
        return player.kd_ratio
    return getattr(player, key)


def _unimplemented_action(
    request: Request, path: str, endpoint_id: str
) -> HTTPResponse:
    return render_page(
        "compat/not_implemented.jinja",
        title="WebAdmin route not implemented",
        page_uri=path,
        admin_name=get_session(request).username or "",
        endpoint_id=endpoint_id,
        request_method=request.method,
        status=501,
    )


def current_response(request: Request) -> HTTPResponse:
    if _value(request, "action"):
        return _unimplemented_action(request, "/current", "current-action")
    state: MockState = request.app.ctx.mock_state
    sortby = _value(request, "sortby", "score").lower()
    if sortby not in {key for key, _label in PLAYER_COLUMNS}:
        sortby = "score"
    # This legacy flag recognizes "true", not "1"; omission defaults to descending.
    reverse = _value(request, "reverse", "true").lower() == "true"
    players = sorted(
        (player for player in state.players.values() if player.connected),
        key=lambda player: _sort_value(player, sortby),
        reverse=reverse,
    )
    return render_page(
        "compat/current.jinja",
        title="Current Game",
        page_uri="/current",
        description="The current game status.",
        admin_name=get_session(request).username or "",
        state=state,
        game=state.current_game,
        teams=state.teams,
        players=players,
        player_count=sum(not player.spectator for player in players),
        spectator_count=sum(player.spectator for player in players),
        team_sizes={
            team.index: sum(
                player.team_index == team.index and not player.spectator
                for player in players
            )
            for team in state.teams
        },
        columns=PLAYER_COLUMNS,
        team_colors=TEAM_COLORS,
        sortby=sortby,
        reverse=reverse,
    )


def _player_actions(player: Player) -> tuple[tuple[str, str], ...]:
    excluded = set()
    if player.is_admin:
        excluded.update(("kick", "sessionban", "banid"))
    if player.is_tracked:
        excluded.add("enabletracking")
    excluded.add("makemember" if player.is_member else "cancelmembership")
    return tuple(action for action in PLAYER_ACTIONS if action[0] not in excluded)


def players_response(request: Request) -> HTTPResponse:
    if _value(request, "action"):
        return _unimplemented_action(request, "/current/players", "players-action")
    state: MockState = request.app.ctx.mock_state
    sortby = _value(request, "sortby", "name").lower()
    if sortby not in ("name", "ping"):
        sortby = "name"
    reverse = _value(request, "reverse").lower() == "true"
    players = sorted(
        (
            player
            for player in state.players.values()
            if player.connected and not player.is_bot
        ),
        key=lambda player: _sort_value(player, sortby),
        reverse=reverse,
    )
    return render_page(
        "compat/players.jinja",
        title="Players",
        page_uri="/current/players",
        description="Manage the players currently on the server.",
        admin_name=get_session(request).username or "",
        players=players,
        actions={player.player_id: _player_actions(player) for player in players},
        team_colors=TEAM_COLORS,
        sortby=sortby,
        reverse=reverse,
    )
