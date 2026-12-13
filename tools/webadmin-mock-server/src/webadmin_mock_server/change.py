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

"""Seeded Change Map catalog reads and option-refresh responses."""

from sanic import Request
from sanic.response import HTTPResponse

from webadmin_mock_server.auth import get_session
from webadmin_mock_server.models import GameTypeSeed
from webadmin_mock_server.models import MapSeed
from webadmin_mock_server.models import MockState
from webadmin_mock_server.responses import html_response
from webadmin_mock_server.responses import render_page
from webadmin_mock_server.responses import render_template


def _value(request: Request, name: str, default: str = "") -> str:
    """Read one form/query value while preserving significant blank values."""
    if request.method == "POST":
        form = request.get_form(keep_blank_values=True)
        if form is not None and name in form:
            value = form.get(name)
            return value if isinstance(value, str) else default
    value = request.get_args(keep_blank_values=True).get(name, default)
    return value if isinstance(value, str) else default


def _catalog_selection(
    state: MockState, game_type_name: str, requested_map: str = ""
) -> tuple[GameTypeSeed | None, MapSeed | None]:
    game_type = next(
        (entry for entry in state.game_types if entry.game_type == game_type_name), None
    )
    if game_type is None or not game_type.maps:
        return game_type, None
    selected_name = requested_map
    if not selected_name and game_type_name == state.game_type:
        selected_name = state.map_name
    selected_map = next(
        (entry for entry in game_type.maps if entry.name == selected_name),
        next(
            (entry for entry in game_type.maps if entry.name == game_type.default_map),
            game_type.maps[0],
        ),
    )
    return game_type, selected_map


def _unimplemented_change(request: Request) -> HTTPResponse:
    return render_page(
        "compat/not_implemented.jinja",
        title="WebAdmin route not implemented",
        page_uri="/current/change",
        admin_name=get_session(request).username or "",
        endpoint_id="current-change-travel",
        request_method=request.method,
        status=501,
    )


def change_response(request: Request) -> HTTPResponse:
    """Render the current map catalog or refresh a non-mutating selection."""
    action = _value(request, "action")
    if action and action != "update":
        return _unimplemented_change(request)

    state: MockState = request.app.ctx.mock_state
    game_type, selected_map = _catalog_selection(
        state,
        _value(request, "gametype", state.game_type),
        _value(request, "map", state.map_name),
    )
    return render_page(
        "compat/change.jinja",
        title="Change Map",
        page_uri="/current/change",
        description="Change the current map or game mode.",
        admin_name=get_session(request).username or "",
        game_types=state.game_types,
        selected_game_type=game_type,
        selected_map=selected_map,
        url_extra=_value(request, "urlextra"),
    )


def change_data_response(request: Request) -> HTTPResponse:
    """Return the map and no-mutator fragment for one selected game type."""
    state: MockState = request.app.ctx.mock_state
    game_type, selected_map = _catalog_selection(state, _value(request, "gametype"))
    return html_response(
        render_template(
            "compat/change_options.jinja",
            maps=game_type.maps if game_type is not None else (),
            selected_map=selected_map,
        )
    )
