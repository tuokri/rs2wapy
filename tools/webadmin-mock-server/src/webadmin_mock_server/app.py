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

"""Sanic application factory and deliberately incomplete route surface."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from time import monotonic
from uuid import uuid4

from sanic import Request
from sanic import Sanic
from sanic.exceptions import NotFound
from sanic.response import HTTPResponse
from sanic.response import html

from webadmin_mock_server.auth import authentication_cookies
from webadmin_mock_server.auth import authentication_response
from webadmin_mock_server.auth import get_session
from webadmin_mock_server.auth import logout_response
from webadmin_mock_server.change import change_data_response
from webadmin_mock_server.change import change_response
from webadmin_mock_server.chat import chat_response
from webadmin_mock_server.current import current_response
from webadmin_mock_server.current import players_response
from webadmin_mock_server.generators import PlayerIdentityKind
from webadmin_mock_server.generators import bot_name
from webadmin_mock_server.generators import generate_player_id
from webadmin_mock_server.generators import generate_player_name
from webadmin_mock_server.generators import unique_id_for_player_id
from webadmin_mock_server.logging import logger
from webadmin_mock_server.models import MockDebugController
from webadmin_mock_server.models import MockSeed
from webadmin_mock_server.models import MockServer
from webadmin_mock_server.models import MockState
from webadmin_mock_server.models import PlayerSeed
from webadmin_mock_server.responses import WEBADMIN_BASE_PATH
from webadmin_mock_server.responses import Message
from webadmin_mock_server.responses import is_webadmin_path
from webadmin_mock_server.responses import page_uri
from webadmin_mock_server.responses import redirect_response
from webadmin_mock_server.responses import render_page
from webadmin_mock_server.responses import render_template

PACKAGE_DIRECTORY = Path(__file__).resolve().parent
TEMPLATES_DIRECTORY = PACKAGE_DIRECTORY / "templates"
STATIC_DIRECTORY = PACKAGE_DIRECTORY / "static"
DEBUG_BASE_PATH = "/__debug__/"


def _render(
    template_name: str,
    *,
    status: int = 200,
    context: dict[str, object] | None = None,
    **template_values: object,
) -> HTTPResponse:
    """Render one Jinja template with the expected HTML content type."""
    return html(
        render_template(template_name, **(context or {}), **template_values),
        status=status,
    )


def _record_response(
    request: Request,
    response: HTTPResponse,
    started_at: float,
) -> HTTPResponse:
    """Record safe metadata without preserving request data or credentials."""
    state: MockState = request.app.ctx.mock_state
    state.record_request(request.path, request.method, response.status, started_at)
    return response


def _form_value(request: Request, name: str) -> str:
    """Return one stripped scalar form value without retaining submitted data."""
    form = request.form
    if form is None:
        return ""
    value = form.get(name)
    return value.strip() if isinstance(value, str) else ""


def _form_has_value(request: Request, name: str) -> bool:
    """Return whether a submitted form contains one named value."""
    form = request.form
    return form is not None and name in form


def _identity_kind_from_request(request: Request) -> PlayerIdentityKind:
    """Read and validate the selected external account-ID family."""
    identity_kind = _form_value(request, "identity_kind") or "steam"
    if identity_kind == "steam":
        return "steam"
    if identity_kind == "egs":
        return "egs"
    raise ValueError("Player ID type must be Steam or EGS")


def _added_player_from_request(request: Request, state: MockState) -> PlayerSeed:
    """Create a safe runtime player from the debug panel's add-player form."""
    player_id = _form_value(request, "player_id")
    name = _form_value(request, "name")
    team = _form_value(request, "team")
    identity_kind = _identity_kind_from_request(request)
    if not player_id and _form_has_value(request, "generate_id"):
        player_id = generate_player_id(identity_kind, set(state.players))
    if not name and _form_has_value(request, "generate_name"):
        name = generate_player_name()
    if not player_id or not name or not team:
        raise ValueError("Player ID, player name, and team are required")
    if player_id in state.players:
        raise ValueError("A player with that player ID already exists")
    is_bot = _form_has_value(request, "is_bot")
    if is_bot:
        name = bot_name(name)
    return PlayerSeed(
        player_id=player_id,
        unique_id=unique_id_for_player_id(player_id, identity_kind),
        name=name,
        team=team,
        is_admin=_form_has_value(request, "is_admin"),
        is_bot=is_bot,
        connected=_form_has_value(request, "connected"),
        identity_kind=identity_kind,
    )


def _debug_context(request: Request, page: str) -> dict[str, object]:
    """Build safe, read-only context for a debug-panel page."""
    state: MockState = request.app.ctx.mock_state
    snapshot = state.snapshot()
    return {
        "active_page": page,
        "debug_base_path": DEBUG_BASE_PATH,
        "server": {
            "name": snapshot.server_name,
            "map_name": snapshot.map_name,
            "game_type": snapshot.game_type,
        },
        "players": snapshot.players,
        "request_records": tuple(reversed(snapshot.request_records)),
        "state_view": {
            "server_name": snapshot.server_name,
            "map_name": snapshot.map_name,
            "game_type": snapshot.game_type,
            "players": [
                {
                    "player_id": player.player_id,
                    "name": player.name,
                    "team": player.team,
                    "is_admin": player.is_admin,
                    "is_bot": player.is_bot,
                    "connected": player.connected,
                    "identity_kind": player.identity_kind,
                }
                for player in snapshot.players
            ],
        },
    }


def create_mock_server(
    seed: MockSeed | None = None,
    *,
    enable_debug_panel: bool = False,
    app_name: str | None = None,
    clock: Callable[[], float] = monotonic,
) -> MockServer:
    """Create a fresh seeded mock server with no persistence between instances."""
    state = MockState(seed or MockSeed(), clock=clock)
    app = Sanic(app_name or f"rs2_webadmin_mock_{uuid4().hex}", configure_logging=False)
    app.config.ACCESS_LOG = True
    # Native Sanic rewrites the Connection header from this setting.
    app.config.KEEP_ALIVE = False
    app.ctx.mock_state = state

    @app.after_server_start
    def server_ready(application: Sanic) -> None:
        if not application.asgi:
            logger.info(
                "mock server ready: seeded_players={}, admins={}",
                len(state.players),
                len(state.admins),
            )

    @app.before_server_stop
    def server_stopping(application: Sanic) -> None:
        if not application.asgi:
            logger.info("mock server stopping")

    @app.after_server_stop
    def server_stopped(application: Sanic) -> None:
        if not application.asgi:
            logger.info("mock server stopped")

    @app.on_request
    def authenticate_request(request: Request) -> HTTPResponse | None:
        started_at = monotonic()
        response = authentication_response(request)
        if response is not None:
            return _record_response(request, response, started_at)
        return None

    @app.on_response
    def set_authentication_cookies(request: Request, response: HTTPResponse) -> None:
        authentication_cookies(request, response)

    @app.exception(NotFound)
    def webadmin_not_found(request: Request, _error: NotFound) -> HTTPResponse | None:
        if not is_webadmin_path(request.path):
            # Sanic's default-error fallback requires this None return to be synchronous.
            return None

        started_at = monotonic()
        response = render_page(
            "compat/error.jinja",
            title="Error 404 - Page not found",
            page_uri=page_uri(request.path),
            admin_name=get_session(request).username or "",
            messages=(Message("The requested page was not found.", "error"),),
            status=404,
        )
        return _record_response(request, response, started_at)

    @app.get("/")
    async def root_redirect(_request: Request) -> HTTPResponse:
        """Provide only the documented path redirect as transport plumbing."""
        return redirect_response(WEBADMIN_BASE_PATH)

    @app.route(WEBADMIN_BASE_PATH, methods=("GET", "POST"), strict_slashes=True)
    async def app_root(request: Request) -> HTTPResponse:
        """Redirect an authenticated administrator to the Current page."""
        return _record_response(
            request, redirect_response(f"{WEBADMIN_BASE_PATH}current"), monotonic()
        )

    @app.get(f"{WEBADMIN_BASE_PATH}logout", strict_slashes=True)
    async def logout(request: Request) -> HTTPResponse:
        return _record_response(request, logout_response(request), monotonic())

    @app.route(
        f"{WEBADMIN_BASE_PATH}current", methods=("GET", "POST"), strict_slashes=True
    )
    async def current(request: Request) -> HTTPResponse:
        started_at = monotonic()
        return _record_response(request, current_response(request), started_at)

    @app.route(
        f"{WEBADMIN_BASE_PATH}current/players",
        methods=("GET", "POST"),
        strict_slashes=True,
    )
    async def current_players(request: Request) -> HTTPResponse:
        started_at = monotonic()
        return _record_response(request, players_response(request), started_at)

    @app.route(
        f"{WEBADMIN_BASE_PATH}current/chat",
        methods=("GET", "POST"),
        strict_slashes=True,
    )
    async def current_chat(request: Request) -> HTTPResponse:
        started_at = monotonic()
        return _record_response(request, chat_response(request), started_at)

    @app.route(
        f"{WEBADMIN_BASE_PATH}current/change",
        methods=("GET", "POST"),
        strict_slashes=True,
    )
    async def current_change(request: Request) -> HTTPResponse:
        started_at = monotonic()
        return _record_response(request, change_response(request), started_at)

    @app.route(
        f"{WEBADMIN_BASE_PATH}current/change/data",
        methods=("GET", "POST"),
        strict_slashes=True,
    )
    async def current_change_data(request: Request) -> HTTPResponse:
        started_at = monotonic()
        return _record_response(request, change_data_response(request), started_at)

    @app.route(
        f"{WEBADMIN_BASE_PATH}current/chat/data",
        methods=("GET", "POST"),
        strict_slashes=True,
    )
    async def current_chat_data(request: Request) -> HTTPResponse:
        started_at = monotonic()
        return _record_response(
            request, chat_response(request, fragment=True), started_at
        )

    if enable_debug_panel:
        app.static(
            f"{DEBUG_BASE_PATH}static",
            str(STATIC_DIRECTORY / "debug"),
            name="debug-static",
        )

        @app.get(DEBUG_BASE_PATH)
        async def debug_dashboard(request: Request) -> HTTPResponse:
            """Render a read-only summary of the seeded mock state."""
            started_at = monotonic()
            response = _render(
                "debug/dashboard.jinja", context=_debug_context(request, "dashboard")
            )
            return _record_response(request, response, started_at)

        @app.get(f"{DEBUG_BASE_PATH}players")
        async def debug_players(request: Request) -> HTTPResponse:
            """Render seeded players and available debug controls."""
            started_at = monotonic()
            response = _render(
                "debug/players.jinja", context=_debug_context(request, "players")
            )
            return _record_response(request, response, started_at)

        @app.get(f"{DEBUG_BASE_PATH}state")
        async def debug_state(request: Request) -> HTTPResponse:
            """Render a safe projection of the currently modelled runtime state."""
            started_at = monotonic()
            response = _render(
                "debug/state.jinja", context=_debug_context(request, "state")
            )
            return _record_response(request, response, started_at)

        @app.get(f"{DEBUG_BASE_PATH}requests")
        async def debug_requests(request: Request) -> HTTPResponse:
            """Render bounded sanitized request metadata."""
            started_at = monotonic()
            response = _render(
                "debug/requests.jinja", context=_debug_context(request, "requests")
            )
            return _record_response(request, response, started_at)

        @app.post(f"{DEBUG_BASE_PATH}actions/<action_name:str>")
        async def debug_action(request: Request, action_name: str) -> HTTPResponse:
            """Run the implemented debug actions or report a draft action."""
            started_at = monotonic()
            state_: MockState = request.app.ctx.mock_state
            if action_name == "add-player":
                try:
                    player = _added_player_from_request(request, state_)
                    state_.add_player(player)
                except ValueError as error:
                    logger.bind(actor=None).warning("control-plane player add rejected")
                    response = _render(
                        "debug/components/player_runtime.jinja",
                        status=422,
                        players=state_.snapshot().players,
                        action_message=str(error),
                        action_state="error",
                        debug_base_path=DEBUG_BASE_PATH,
                        oob_response=True,
                    )
                else:
                    response = _render(
                        "debug/components/player_runtime.jinja",
                        players=state_.snapshot().players,
                        action_message=f"Added player {player.name}",
                        action_state="success",
                        debug_base_path=DEBUG_BASE_PATH,
                        oob_response=True,
                    )
                return _record_response(request, response, started_at)

            allowed_actions = {"edit-player", "remove-player", "move-team"}
            if action_name not in allowed_actions:
                response = _render(
                    "debug/components/not_implemented.jinja",
                    action_name="unknown debug action",
                )
                return _record_response(request, response, started_at)
            response = _render(
                "debug/components/not_implemented.jinja",
                action_name=action_name.replace("-", " "),
            )
            return _record_response(request, response, started_at)

    return MockServer(app=app, debug=MockDebugController(state))
