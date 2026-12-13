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

"""Typed fixture input and runtime entities for the mock server."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from datetime import UTC
from datetime import datetime
from email.utils import format_datetime
from hmac import compare_digest
from string import hexdigits
from time import monotonic
from typing import Literal
from uuid import uuid4

from sanic import Sanic

from webadmin_mock_server.logging import logger

PlayerIdentityKind = Literal["steam", "egs"]
ChatTeam = Literal[-1, 0, 1]


def _unique_id_identity(value: str) -> int | str:
    try:
        return int(value, 16)
    except ValueError:
        return value.casefold()


@dataclass(frozen=True, slots=True)
class AdminSeed:
    """Immutable WebAdmin credentials, separate from in-game player identities."""

    username: str
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        if not self.username or not self.password:
            raise ValueError("mock admin username and password must not be empty")


DEFAULT_ADMIN = AdminSeed("mock-admin", "mock-password")


@dataclass(frozen=True, slots=True)
class ChatEvent:
    """One immutable message; sender team and game-recipient audience are distinct."""

    sender: str
    text: str
    team: ChatTeam = -1
    team_only: bool = False
    source: Literal["player", "webadmin"] = "player"

    def __post_init__(self) -> None:
        if self.team not in (-1, 0, 1):
            raise ValueError("chat team must be -1, 0, or 1")
        if self.team_only and self.team == -1:
            raise ValueError("team chat requires team 0 or 1")
        if not self.sender or not self.text:
            raise ValueError("chat sender and text must not be empty")

    @property
    def audience(self) -> ChatTeam:
        return self.team if self.team_only else -1


@dataclass(frozen=True, slots=True)
class SessionSeed:
    """Optional immutable session input for controlled test scenarios."""

    session_id: str = field(repr=False)
    token: str = field(repr=False)
    username: str | None = None

    def __post_init__(self) -> None:
        if not self.session_id or any(
            char not in hexdigits for char in self.session_id
        ):
            raise ValueError("session ID must be non-empty hexadecimal")
        if not self.token:
            raise ValueError("session token must not be empty")


@dataclass(slots=True)
class Session:
    session_id: str = field(repr=False)
    token: str = field(repr=False)
    username: str | None = None
    remember_token: str | None = field(default=None, repr=False)
    chat_cursor: int = 0

    @classmethod
    def from_seed(cls, seed: SessionSeed) -> Session:
        return cls(seed.session_id, seed.token, seed.username)


@dataclass(slots=True)
class RememberedLogin:
    username: str
    timeout: int
    expires_at: float


@dataclass(frozen=True, slots=True)
class PlayerSeed:
    """Immutable account/roster input; player_id is the legacy name for the account key."""

    player_id: str
    unique_id: str
    name: str
    team: str = "Spectator"
    is_admin: bool = False
    is_bot: bool = False
    connected: bool = True
    identity_kind: PlayerIdentityKind = "steam"
    role: str = ""
    score: int = 0
    kills: int = 0
    deaths: int = 0
    kd_ratio: float = 0.0
    ping: int = 0
    packet_loss: str = ""
    is_spectator: bool | None = None
    ip_address: str = "192.0.2.1"
    steam_id: str | None = None
    is_member: bool = False
    is_tracked: bool = False


@dataclass(slots=True)
class Player:
    """Mutable live player state for one mock-server lifetime."""

    player_id: str
    unique_id: str
    name: str
    team: str
    is_admin: bool
    is_bot: bool
    connected: bool
    identity_kind: PlayerIdentityKind
    role: str = ""
    score: int = 0
    kills: int = 0
    deaths: int = 0
    kd_ratio: float = 0.0
    ping: int = 0
    packet_loss: str = ""
    is_spectator: bool | None = None
    ip_address: str = "192.0.2.1"
    steam_id: str | None = None
    is_member: bool = False
    is_tracked: bool = False
    connection_id: int | None = None
    connection_generation: int = 0

    @property
    def webadmin_unique_id(self) -> str:
        if self.identity_kind == "egs" and self.unique_id.startswith("mock-egs-"):
            synthetic_id = self.unique_id.removeprefix("mock-egs-")
            if synthetic_id.isdecimal():
                return f"0x{int(synthetic_id):016X}"
        return self.unique_id

    @property
    def community_id(self) -> str:
        if self.steam_id is not None:
            return self.steam_id
        return (
            self.player_id
            if self.player_id.isascii() and self.player_id.isdecimal()
            else ""
        )

    @property
    def player_key(self) -> str:
        if not self.connected or self.connection_id is None:
            return ""
        return f"{self.connection_id}_{self.webadmin_unique_id}_{self.connection_generation}"

    @property
    def team_index(self) -> int | None:
        return {"north": 0, "south": 1}.get(self.team.lower())

    @property
    def spectator(self) -> bool:
        return (
            self.is_spectator
            if self.is_spectator is not None
            else self.team_index is None
        )

    @classmethod
    def from_seed(cls, seed: PlayerSeed) -> Player:
        """Copy immutable fixture data into one mutable runtime player."""
        return cls(
            player_id=seed.player_id,
            unique_id=seed.unique_id,
            name=seed.name,
            team=seed.team,
            is_admin=seed.is_admin,
            is_bot=seed.is_bot,
            connected=seed.connected,
            identity_kind=seed.identity_kind,
            role=seed.role,
            score=seed.score,
            kills=seed.kills,
            deaths=seed.deaths,
            kd_ratio=seed.kd_ratio,
            ping=seed.ping,
            packet_loss=seed.packet_loss,
            is_spectator=seed.is_spectator,
            ip_address=seed.ip_address,
            steam_id=seed.steam_id,
            is_member=seed.is_member,
            is_tracked=seed.is_tracked,
        )


@dataclass(frozen=True, slots=True)
class CurrentGameSeed:
    """Fixed game/rule display values; elapsed time does not simulate gameplay."""

    ranked: bool = True
    game_type_name: str = "Territories"
    map_title: str = "Unknown"
    mutators: tuple[str, ...] = ()
    realism_mode: str = "Standard"
    campaign_active: bool = False
    time_limit: int = 0
    time_remaining: int = 0
    round_number: int = 1
    round_limit: int = 1
    max_players: int = 64
    max_spectators: int = 2
    member_count: int = 0
    max_members: int | None = None
    notes: str = ""


@dataclass(frozen=True, slots=True)
class TeamSeed:
    index: Literal[0, 1]
    name: str
    attacking: bool = True
    rounds_won: int = 0
    score: int = 0
    territories: str = ""

    def __post_init__(self) -> None:
        if self.index not in (0, 1):
            raise ValueError("team index must be 0 or 1")


@dataclass(frozen=True, slots=True)
class MapSeed:
    """One WebAdmin map option within a game-type catalog."""

    name: str
    title: str

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.title.strip():
            raise ValueError("map name and title must not be empty")


@dataclass(frozen=True, slots=True)
class GameTypeSeed:
    """An immutable game type and its available map options."""

    game_type: str
    name: str
    maps: tuple[MapSeed, ...]
    default_map: str = ""

    def __post_init__(self) -> None:
        if not self.game_type.strip() or not self.name.strip():
            raise ValueError("game type and display name must not be empty")
        if len({entry.name for entry in self.maps}) != len(self.maps):
            raise ValueError("duplicate map name in game type catalog")
        if self.default_map and self.default_map not in {
            entry.name for entry in self.maps
        }:
            raise ValueError("default map is not in the game type catalog")


DEFAULT_GAME_TYPES = (
    GameTypeSeed(
        "ROGame.ROGameInfoSkirmish",
        "Skirmish",
        (
            MapSeed("VNSK-Compound", "Compound"),
            MapSeed("VNSK-Firebase", "Firebase"),
            MapSeed("VNSK-JungleCamp", "Jungle Camp"),
            MapSeed("VNSK-Riverbed", "Riverbed"),
            MapSeed("VNSK-Temple", "Temple"),
        ),
    ),
    GameTypeSeed("GreenMenMod.GMGameInfoSkirmish", "Skirmish - GreenMenMod", ()),
    GameTypeSeed(
        "ROGame.ROGameInfoSupremacy",
        "Supremacy",
        (
            MapSeed("VNSU-AnLaoValley", "An Lao Valley"),
            MapSeed("VNSU-HueCity", "Hue City"),
            MapSeed("VNSU-OperationForrest", "Operation Forrest"),
            MapSeed("VNSU-QuangTri", "Quang Tri"),
            MapSeed("VNSU-SongBe", "Song Be"),
        ),
    ),
    GameTypeSeed(
        "GreenMenMod.GMGameInfoSupremacy",
        "Supremacy - GreenMenMod",
        (MapSeed("GMSU-BeachParty2019", "Beach Party"),),
    ),
    GameTypeSeed(
        "ROGame.ROGameInfoTerritories",
        "Territories",
        (
            MapSeed("VNTE-ASau", "A Sau"),
            MapSeed("VNTE-AnLaoValley", "An Lao Valley"),
            MapSeed("VNTE-ApacheSnow", "Apache Snow"),
            MapSeed("VNTE-BorderWatch", "Border Watch"),
            MapSeed("VNTE-Compound", "Compound"),
            MapSeed("VNTE-CuChi", "Cu Chi"),
            MapSeed("VNTE-CuaViet", "Cua Viet"),
            MapSeed("VNTE-DaNangAirBase", "Da Nang Airbase"),
            MapSeed("VNTE-DemilitarizedZone", "Demilitarized Zone"),
            MapSeed("VNTE-DongHa", "Dong Ha"),
            MapSeed("VNTE-Firebase", "Firebase"),
            MapSeed("VNTE-FirebaseGeorgina", "Firebase Georgina"),
            MapSeed("VNTE-Highway14", "Highway 14"),
            MapSeed("VNTE-Hill937", "Hill 937"),
            MapSeed("VNTE-HueCity", "Hue City"),
            MapSeed("VNTE-KheSanh", "Khe Sanh"),
            MapSeed("VNTE-LongTan", "Long Tan"),
            MapSeed("VNTE-Mekong", "Mekong"),
            MapSeed("VNTE-NinhPhu", "Ninh Phu"),
            MapSeed("VNTE-OperationForrest", "Operation Forrest"),
            MapSeed("VNTE-QuangTri", "Quang Tri"),
            MapSeed("VNTE-Resort", "Resort"),
            MapSeed("VNTE-RungSac", "Rung Sac"),
            MapSeed("VNTE-Saigon", "Saigon"),
            MapSeed("VNTE-SongBe", "Song Be"),
            MapSeed("VNTE-StatsFixerLevel", "Stats Fixer Level"),
        ),
        "VNTE-CuChi",
    ),
    GameTypeSeed(
        "GreenMenMod.GMGameInfoTerritories",
        "Territories - GreenMenMod",
        (
            MapSeed("GMTE-Backyard2019", "Backyard"),
            MapSeed("GMTE-Christmas2018", "Green Army Christmas"),
            MapSeed("GMTE-PoolParty2019", "Pool Party"),
            MapSeed("GMTE-Sandbox2019", "Sandbox"),
            MapSeed("GMTE-Thanksgiving2019", "Thanksgiving"),
        ),
        "GMTE-Christmas2018",
    ),
)


@dataclass(frozen=True, slots=True)
class MockSeed:
    """Immutable input snapshot used to initialize one mock server."""

    server_name: str = "RS2 WebAdmin Mock"
    map_name: str = "VNTE-Unknown"
    game_type: str = "ROGame.ROGameInfoTerritories"
    players: tuple[PlayerSeed, ...] = ()
    admins: tuple[AdminSeed, ...] = (DEFAULT_ADMIN,)
    sessions: tuple[SessionSeed, ...] = ()
    current_game: CurrentGameSeed = CurrentGameSeed()
    teams: tuple[TeamSeed, ...] = (TeamSeed(0, "North"), TeamSeed(1, "South"))
    chat_messages: tuple[ChatEvent, ...] = ()
    game_types: tuple[GameTypeSeed, ...] = DEFAULT_GAME_TYPES


@dataclass(frozen=True, slots=True)
class RequestRecord:
    """Sanitized request metadata displayed by the development-only inspector."""

    path: str
    method: str
    status: int
    duration_ms: float


@dataclass(frozen=True, slots=True)
class MockStateSnapshot:
    """Read-only state projection exposed through the test-side debug handle."""

    server_name: str
    map_name: str
    game_type: str
    players: tuple[Player, ...]
    request_records: tuple[RequestRecord, ...]
    current_game: CurrentGameSeed = CurrentGameSeed()
    teams: tuple[TeamSeed, ...] = (TeamSeed(0, "North"), TeamSeed(1, "South"))
    chat_messages: tuple[ChatEvent, ...] = ()
    game_types: tuple[GameTypeSeed, ...] = DEFAULT_GAME_TYPES


class MockState:
    """Private mutable state discarded when the mock application is recreated."""

    def __init__(
        self, seed: MockSeed, *, clock: Callable[[], float] = monotonic
    ) -> None:
        self.clock = clock
        self._clock_start = clock()
        self._wall_start = datetime.now(UTC).timestamp()
        self._remembered_logins: dict[str, RememberedLogin] = {}
        self.server_name = seed.server_name
        self.map_name = seed.map_name
        self.game_type = seed.game_type
        self.current_game = seed.current_game
        self.teams = seed.teams
        self.chat_messages = list(seed.chat_messages)
        self.game_types = seed.game_types
        if len({entry.game_type for entry in self.game_types}) != len(self.game_types):
            raise ValueError("duplicate game type in catalog")
        if len({team.index for team in self.teams}) != len(self.teams):
            raise ValueError("duplicate team indexes")
        self.players: dict[str, Player] = {}
        self._next_connection_id = 1
        for player in seed.players:
            self._insert_player(player)
        self.admins = {admin.username: admin for admin in seed.admins}
        self.sessions = {
            session.session_id: Session.from_seed(session) for session in seed.sessions
        }
        if len(self.admins) != len(seed.admins):
            raise ValueError("duplicate mock admin usernames")
        if len(self.sessions) != len(seed.sessions):
            raise ValueError("duplicate session IDs")
        if any(
            session.username is not None and session.username not in self.admins
            for session in self.sessions.values()
        ):
            raise ValueError("session references an unknown mock admin")
        self.request_records: deque[RequestRecord] = deque(maxlen=50)

    def create_session(self) -> Session:
        session_id = uuid4().hex
        while session_id in self.sessions:
            session_id = uuid4().hex
        session = Session(session_id, uuid4().hex)
        self.sessions[session_id] = session
        return session

    def authenticate(
        self, session: Session, username: str, password: str, *, remember: int = 0
    ) -> bool:
        admin = self.admins.get(username)
        if admin is None or not compare_digest(
            admin.password.encode("utf-8"), password.encode("utf-8")
        ):
            logger.bind(actor=None).warning("login rejected: invalid credentials")
            return False
        session.username = admin.username
        session.remember_token = None
        if remember > 0:
            session.remember_token = uuid4().hex
            self._remembered_logins[session.remember_token] = RememberedLogin(
                admin.username, remember, self.clock() + remember
            )
        logger.bind(actor=admin.username).info("admin logged in")
        return True

    def resume_authentication(
        self, session: Session, authcred: str, authtimeout: str
    ) -> bool:
        """Restore/renew remembered authentication; return whether a timed session expired."""
        if session.username is not None and session.remember_token is None:
            return False
        remembered = self._remembered_logins.get(authcred)
        if remembered is not None and self.clock() >= remembered.expires_at:
            self._remembered_logins.pop(authcred)
            remembered = None
        valid = (
            remembered is not None
            and authtimeout == str(remembered.timeout)
            and remembered.username in self.admins
            and (session.remember_token is None or session.remember_token == authcred)
        )
        if not valid:
            if session.remember_token is not None:
                logger.bind(actor=session.username).info("admin authentication expired")
                session.username = None
                session.remember_token = None
                return True
            return False
        assert remembered is not None
        restoring = session.username is None
        session.username = remembered.username
        session.remember_token = authcred
        remembered.expires_at = self.clock() + remembered.timeout
        if restoring:
            logger.bind(actor=session.username).info(
                "admin session restored from remembered login"
            )
        return False

    def remembered_login(self, session: Session) -> RememberedLogin | None:
        return self._remembered_logins.get(session.remember_token or "")

    def cookie_expiry(self, timeout: int) -> str:
        timestamp = self._wall_start + (self.clock() - self._clock_start) + timeout
        return format_datetime(datetime.fromtimestamp(timestamp, UTC), usegmt=True)

    def logout(self, session: Session) -> None:
        username = session.username
        self.sessions.pop(session.session_id, None)
        session.username = None
        if username is not None:
            logger.bind(actor=username).info("admin logged out")

    def snapshot(self) -> MockStateSnapshot:
        """Return a detached, stable projection suitable for test assertions."""
        players = tuple(replace(player) for player in self.players.values())
        return MockStateSnapshot(
            server_name=self.server_name,
            map_name=self.map_name,
            game_type=self.game_type,
            players=players,
            request_records=tuple(self.request_records),
            current_game=self.current_game,
            teams=self.teams,
            chat_messages=tuple(self.chat_messages),
            game_types=self.game_types,
        )

    def read_chat_messages(
        self, session: Session, *, full_history: bool = False
    ) -> tuple[ChatEvent, ...]:
        start = 0 if full_history else session.chat_cursor
        messages = tuple(self.chat_messages[start:])
        session.chat_cursor = len(self.chat_messages)
        return messages

    def _append_chat_message(self, event: ChatEvent, *, actor: str | None) -> None:
        self.chat_messages.append(event)
        logger.bind(actor=actor).info(
            "{}chat message added: audience={}, characters={}",
            "control-plane " if actor is None else "",
            event.audience,
            len(event.text),
        )

    def add_chat_message(self, event: ChatEvent) -> None:
        self._append_chat_message(event, actor=None)

    def post_chat_message(
        self, session: Session, text: str, team: ChatTeam = -1
    ) -> None:
        if session.username is None:
            raise ValueError("chat sends require an authenticated administrator")
        event = ChatEvent(
            sender=session.username,
            text=text,
            team=team,
            team_only=team != -1,
            source="webadmin",
        )
        self._append_chat_message(event, actor=session.username)

    def record_request(
        self, path: str, method: str, status: int, started_at: float
    ) -> None:
        """Store only safe request metadata for the debug-panel inspector."""
        duration_ms = (monotonic() - started_at) * 1000
        self.request_records.append(
            RequestRecord(path, method, status, round(duration_ms, 2))
        )

    def _insert_player(self, seed: PlayerSeed) -> None:
        if not seed.player_id.strip():
            raise ValueError("Player ID is required")
        if not seed.unique_id.strip():
            raise ValueError("Unique ID is required")
        if not seed.name.strip():
            raise ValueError("Player name is required")
        if not seed.team.strip():
            raise ValueError("Player team is required")
        if seed.player_id in self.players:
            raise ValueError("A player with that player ID already exists")
        player = Player.from_seed(seed)
        if not player.is_bot and any(
            not existing.is_bot
            and _unique_id_identity(existing.webadmin_unique_id)
            == _unique_id_identity(player.webadmin_unique_id)
            for existing in self.players.values()
        ):
            raise ValueError("A player with that unique ID already exists")
        self.players[seed.player_id] = player
        if player.connected:
            self._open_connection(player)

    def _open_connection(self, player: Player) -> None:
        player.connection_id = self._next_connection_id
        self._next_connection_id += 1
        player.connection_generation += 1
        player.connected = True

    def add_player(self, seed: PlayerSeed) -> None:
        """Add an account and optionally its initial connection to runtime state."""
        self._insert_player(seed)
        logger.bind(actor=None).info(
            "control-plane player added: players={}, connected={}, bot={}",
            len(self.players),
            seed.connected,
            seed.is_bot,
        )

    def connect_player(self, account_id: str) -> None:
        player = self.players.get(account_id)
        if player is None:
            raise ValueError("unknown player account")
        if player.connected:
            return
        self._open_connection(player)
        logger.bind(actor=None).info(
            "control-plane player connected: connected_players={}",
            sum(player.connected for player in self.players.values()),
        )

    def disconnect_player(self, account_id: str) -> None:
        player = self.players.get(account_id)
        if player is None:
            raise ValueError("unknown player account")
        if not player.connected:
            return
        player.connected = False
        player.connection_id = None
        logger.bind(actor=None).info(
            "control-plane player disconnected: connected_players={}",
            sum(player.connected for player in self.players.values()),
        )


@dataclass(frozen=True, slots=True)
class MockDebugController:
    """Test-side control plane for external gameplay events."""

    _state: MockState

    def snapshot(self) -> MockStateSnapshot:
        """Expose a detached state view without allowing direct mutation."""
        return self._state.snapshot()

    def add_player(self, player: PlayerSeed) -> None:
        """Simulate a player joining after the mock server has been seeded."""
        self._state.add_player(player)

    def connect_player(self, account_id: str) -> None:
        """Connect a known account, preserving an existing active connection."""
        self._state.connect_player(account_id)

    def disconnect_player(self, account_id: str) -> None:
        """Disconnect a known account without deleting its identity or seeded stats."""
        self._state.disconnect_player(account_id)

    def add_chat_message(self, event: ChatEvent) -> None:
        """Inject one external message into the shared stream seen by WebAdmin sessions."""
        self._state.add_chat_message(event)


@dataclass(frozen=True, slots=True)
class MockServer:
    """Application and test-side debug handle returned by the factory."""

    app: Sanic
    debug: MockDebugController
