# RS2 WebAdmin Mock Server

This is a seeded, in-memory Sanic mock for rs2wapy development and tests. It
is a development-only rs2wapy dependency. It is excluded from the rs2wapy
wheel and included in the rs2wapy source distribution.

## Development

From this directory:

```bash
uv python install 3.14
uv sync --all-groups --python 3.14
uv run webadmin-mock-server --debug-panel
```

The mock listens on `http://127.0.0.1:8081`. Its optional non-WebAdmin debug
panel is available at `http://127.0.0.1:8081/__debug__/`. Sanic access logging
is enabled by default. Add `--reload` during local mock development to restart
the server when its source changes:

```bash
uv run webadmin-mock-server --debug-panel --reload
```

## Compatibility foundation

The root redirects to `/ServerAdmin/` with HTTP 302. The landing route supports
plaintext login; Current and Players render seeded read-only data after
authentication, and Chat supports message sends and incremental reads.
Anonymous WebAdmin requests return the login page with HTTP 200,
including unknown routes. Authenticated missing routes render the legacy full
HTML 404 shape, including the documented `/current/` trailing-slash error.
This does not imply that every missing mock route is absent on the real server.

`webadmin_mock_server.responses` provides shared page/message rendering,
HTML/XML response helpers, redirects, and the `<request><messages>` CDATA
envelope. Compatibility responses use the captured `text/html` or `text/xml`
content type without an added charset, the build-7258 Server header, and
`Connection: Close`. Bodies use the normalized evidence's UTF-8 convention.
Native keep-alive is disabled for the entire mock, including the debug panel:
each response actually closes its TCP connection. A response header alone is
insufficient because Sanic rewrites it from its transport configuration.
This also prevents idle browser connections from delaying Ctrl+C shutdown.
Rendering escapes dynamic text and does not load RS2 assets or remote fonts.
The page shell preserves common DOM IDs with minimal original markup/navigation,
not a browser-perfect reproduction.

The debug panel and non-WebAdmin errors retain their existing Sanic response
formats, apart from the server-wide close-after-response transport behavior.
XML helpers do not enable any data or action endpoints on their own.

## Current Game

Authenticated `/ServerAdmin/current` reads render game information/rules,
ranked status, player/team scoreboards, and the seeded notes form. Existing
`MockSeed.server_name`, `map_name`, and `game_type` remain the canonical server,
map-code, and game-class values. `CurrentGameSeed` supplies display labels,
mutators, realism/campaign flags, fixed time/round values, limits, and notes:

```python
from webadmin_mock_server import CurrentGameSeed
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server import TeamSeed

seed = MockSeed(
    current_game=CurrentGameSeed(time_limit=2100, time_remaining=1500),
    players=(
        PlayerSeed(
            "player-1",
            "unique-1",
            "Example",
            team="North",
            role="RIFLEMAN",
            score=42,
            kills=4,
            deaths=2,
            kd_ratio=2.0,
        ),
    ),
    teams=(TeamSeed(0, "North", score=10), TeamSeed(1, "South", attacking=False)),
)
```

`TeamSeed` supplies team names, attacking flags, rounds won, scores, and territory
display text. Game/team seed values are frozen and safe to share; runtime player
score fields are copied per server and detached in snapshots. Player/spectator
counts and team sizes reflect the connected roster. `North`/`South` map to team
indexes 0/1; other team labels render neutral. Unless explicitly overridden by
`is_spectator`, neutral players render as spectators. Member counts are seeded,
not inferred from WebAdmin users or in-game administrator flags.

Sorting accepts the documented `sortby`/`reverse` query or form fields. Omitted
`reverse` defaults to descending; only case-insensitive `true` selects reverse
order. Empty values and `1` select ascending order. Names are case-insensitive,
numeric columns sort numerically, ties preserve seed/insertion order, and
unknown sort keys fall back to score. Sorting does not reorder runtime state.

Scores, K/D ratios, and remaining time are explicit values, not calculated
gameplay. No clock advancement changes them. Notes-save, campaign-reset, and
other action submissions still return an explicit 501 without changing state.
The preserved forms do not imply those writes are supported.

## Change Map catalog

Authenticated `/ServerAdmin/current/change` renders a seeded game-type and map
catalog. `/ServerAdmin/current/change/data` returns the HTML map/mutator
selection fragment. The seed includes the six verified game types and their
captured no-workshop map inventory, but tests can replace the complete catalog:

```python
from webadmin_mock_server import GameTypeSeed, MapSeed, MockSeed

seed = MockSeed(
    game_type="Example.Game",
    map_name="EX-MapA",
    game_types=(
        GameTypeSeed(
            "Example.Game",
            "Example Mode",
            (MapSeed("EX-MapA", "Example A"), MapSeed("EX-MapB", "Example B")),
            default_map="EX-MapA",
        ),
    ),
)
```

GET and `action=update` reads preserve the legacy `#gametype`, `#map`,
`#mutators`, and `mutatorGroupCount` controls. A missing or empty game type
returns an empty map select and the count-zero no-mutator fragment. Selection
refreshes do not mutate the running game or start travel. This slice uses the
verified no-mutator profile; `action=change` remains an explicit 501 until
travel behavior is implemented.

## Players and connections

`/ServerAdmin/current/players` renders the captured player-table headings,
team/status cells, hidden identity controls, action selectors, and empty state.
`PlayerSeed` additionally accepts `ip_address`, an optional `steam_id` display
override, `is_member`, and `is_tracked`. The default IP is a synthetic TEST-NET
address. An explicit empty `steam_id` preserves the documented blank-ID cell.
The legacy Steam ID column can display an EGS-like numeric account value;
that does not make it a real Steam identity.

The original `PlayerSeed.player_id` remains the persistent **account key**.
Runtime `connection_id` is a separate integer assigned on connect. `player_key`
combines that connection ID, the wire unique ID, and a per-account connection
generation. The row-control suffix is only the current row index: sorting must
not change the connection identity or associate it with another same-name player.

```python
server.debug.disconnect_player("player-1")
server.debug.connect_player("player-1")
player = server.debug.snapshot().players[0]
```

These controls are idempotent and reject unknown accounts. Disconnecting
removes the player from Current/Players reads and clears the active ID/key,
but retains the account, flags, and seeded statistics. Reconnecting assigns
a fresh ID/key. No remove/team draft buttons are implemented by these methods.
Duplicate account keys and equivalent human unique IDs are rejected; duplicate
display names remain valid.

Only connected human players appear on Players; bots still appear on Current.
For the debug generator's explicit `mock-egs-N` markers, the wire unique ID is
a synthetic hexadecimal projection of `N`, not a claim about real EGS allocation.
Explicitly supplied UE3 IDs retain their text. Use valid UE3 hex IDs when
exercising the real client's identity parser.

Players defaults to ascending name order and also supports ping sorting through
query/form fields, preserving blank/reverse semantics. Action menus reflect
admin protection and seeded member/tracking flags; they do not execute actions.
Direct action submissions remain explicit 501s. `/current/players/data` remains
unimplemented (authenticated 404), rather than fabricating moderation results.

## Chat

`/ServerAdmin/current/chat` renders the chat history and the captured
`#chatlog`/`#chatform` controls. `/ServerAdmin/current/chat/data` returns only
HTML `.chatmessage` fragments, not JSON or XML. Both accept GET/POST reads;
non-empty POST `message` fields send once, with `teamsay=-1` (everybody),
`0` (North), or `1` (South). Missing/empty messages only read. An invalid
send team returns a mock validation error (400) without appending or consuming
messages. The `ajax` field does not change the full-page route into a fragment.
Browser-like data requests use `X-Requested-With: XMLHttpRequest`; the mock
does not invent a rejection response for a missing header.

Each authenticated session has an independent cursor. A data poll returns
unseen messages in insertion order, and its next poll is empty until a new
message arrives. Full-page reads always display all retained history and
advance that session's cursor too. A send returns the page/fragment containing
its own message; sending the same message again to the other route creates
another event, not an idempotent retry. Replacement sessions start with a fresh
cursor; cookies and remembered-authentication behavior remain unchanged.

Use immutable events as seed history or inject simulated player messages
through the typed control plane:

```python
from webadmin_mock_server import ChatEvent
from webadmin_mock_server import MockSeed
from webadmin_mock_server import create_mock_server

server = create_mock_server(
    MockSeed(chat_messages=(ChatEvent("Player", "Hello", team=0),)),
)
server.debug.add_chat_message(ChatEvent("Player", "North only", team=0, team_only=True))
history = server.debug.snapshot().chat_messages
```

`team` describes the sender's displayed team, independent of message audience:
human all-chat retains the player's team color without a `(Team)` notice.
Team chat includes the notice and team-name title. WebAdmin all-chat uses
transparent color and the authenticated username; WebAdmin team sends carry
the selected team color/notice. Every WebAdmin session sees both teams' events.
`ChatEvent.audience` records the simulated game-recipient team (`-1` for all);
the mock does not deliver messages to real game clients.

Messages and senders are HTML-escaped. The form preserves `maxlength=259`,
but unverified server-side truncation is not implemented. History has no
invented 50-message server cap; that observed limit belongs to the old browser's
DOM. The minimal original page supports form submits and manual Update
refreshes, not the bundled polling JavaScript. No chat debug-panel UI, notices,
whispers, gameplay simulation, or rate limiting is introduced in this slice.
Message contents and player sender identities stay out of operational logs;
WebAdmin sends log the authenticated actor and audience/character count.

## Authentication

The default mock-only account is **`mock-admin` / `mock-password`**. The CLI
accepts `--username` and `--password`, or the `WEBADMIN_MOCK_USERNAME` and
`WEBADMIN_MOCK_PASSWORD` environment variables. Prefer environment variables
when a password should not appear in shell history. Live-server credential
environment variables are not used.

Cookies are host/path scoped, not port scoped. When using the live WebAdmin
at `localhost:8080`, open the mock at `127.0.0.1:8081` (or use separate browser
profiles) so their identically named cookies do not overwrite each other.

Each client receives a quoted hexadecimal `sessionid` cookie scoped to
`/ServerAdmin/` and its own hidden login token. Login validates that token and
the plaintext credentials, then redirects to Current. An authenticated landing
request also redirects to Current. Logout removes only that session and
redirects to the landing page. Default sessions disappear when the mock is
recreated.

Seed custom accounts through `MockSeed(admins=(AdminSeed(...),))`. Optional
`SessionSeed` values can initialize controlled authenticated/anonymous sessions
for tests; their IDs must be hexadecimal and their tokens non-empty.
Passwords and session secrets are excluded from seed reprs and debug views.

Finite remember selections (`1800`, `3600`, `86400`, `604800`, `2678400`) issue
`authcred` and `authtimeout` cookies at `/ServerAdmin/`, with matching Max-Age
and Expires attributes. Authenticated WebAdmin requests slide their expiry
forward. Valid remembered cookies restore authentication with a replacement
session cookie if the old session is missing, including after logout.
Session-only logout instead expires all authentication cookies and returns
the login form after redirect.

The remembered credential is an opaque per-instance mock token, not encoded
production credentials. Its timeout cookie must match the server-side record.
Expired, missing, or invalid remembered credentials cannot retain a timed
session. Expiry is enforced by the mock even when a test cookie jar has not
reached its real-world expiry. Renewal does not happen on debug-panel requests.

`create_mock_server(clock=...)` accepts a callable monotonic clock. Cookie dates
are anchored to UTC at factory creation and advance with that clock, allowing
tests to cover idle expiry without sleeping or patching system time. Without an
override, elapsed real monotonic time is used. No timer task or worker is needed.

Omitted/empty remember values, `0`, and `-1` keep F03's session-only behavior
without an invented idle deadline. Live captures verify the 1800-second mode;
other finite selector values use the same mock model with their selected
duration. The SDK's distinct browser-session `-1` credential-cookie variant is
not live-verified and remains deferred. Unsupported values return an inline
mock error without authenticating. SHA-1 and MultiAdmin permissions remain
separate work.

## Logging

The console reports native server readiness/shutdown, successful login/logout,
login rejection, remembered-session restoration/expiry, and implemented control-plane
player additions. Authenticated events include the actual account username as
`actor='...'`; failed login input is not treated as an authenticated identity.
Debug-panel actions are labelled as control-plane actions because the panel is
outside WebAdmin authentication.

Access entries use the distinct `sanic.access` source label, not the Loguru
bridge's `logging:emit` location. They show client address, request URL, status,
response bytes, and duration using the original Sanic message layout:
`sanic access | client address | METHOD full URL | status | N bytes | duration`.
Only the misleading source prefix is replaced; client addresses, full URL
origin/path, and Sanic's duration spacing are preserved. URL credentials,
query strings, and fragments remain omitted, and control characters are escaped.
Application actor names remain quoted.
Passwords, tokens, cookies, and raw player identities are not included in events.

Application events retain their actual caller location. Native lifecycle events
are suppressed for ASGI clients, whose startup/shutdown listeners run per request.
State-change events are emitted at successful domain mutations, not on polling
reads; future WebAdmin actions should bind the authoritative authenticated
username rather than a submitted `__Submitter` value.

## Debug panel design

The optional debug panel is a dark-only, CSS-only modern reinterpretation of
RS2 WebAdmin's cinematic banner, distressed charcoal panels, high-contrast
navigation, and red action cues. It uses original styles rather than bundled
RS2 art, logos, stylesheets, or remote font and asset requests. The debug panel
is not a WebAdmin compatibility surface; its visual language and routes can
evolve independently of `/ServerAdmin/` fidelity work.

The player-add flow is implemented. Its edit, move-team, and remove controls
remain visibly labelled no-op drafts until their matching typed control-plane
operations are implemented.

For rs2wapy tests, create a seeded app through `create_mock_server()` and pass
`server.app` to a Sanic test client or test fixture. Starting another mock
server from the same seed always creates a fresh independent runtime state.

```python
from webadmin_mock_server import AdminSeed
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server import create_mock_server

server = create_mock_server(
    MockSeed(
        players=(PlayerSeed("player-1", "unique-1", "Example"),),
        admins=(AdminSeed("test-admin", "test-password"),),
    ),
    enable_debug_panel=True,
)
```

The optional debug panel can add a player after startup. It can generate a
SteamID64 (and matching UE3 hexadecimal unique ID) or a synthetic EGS-like
numeric ID, plus a compact multiplayer-style username. EGS IDs are synthetic:
the SDK does not disclose Tripwire's private allocation algorithm. Select Bot
to force one `BOT ` prefix onto the resulting name. Every runtime-only player
disappears when the mock server is recreated.

Generated usernames intentionally vary between compact handles, multi-word
names, and common player-name punctuation such as `_`, `-`, `#`, and `!`.

Run the package checks with:

```bash
uv run ty check .
uv run ruff check .
uv run pytest
```

## Test fixtures

Tests use pytest-asyncio in strict mode with function-scoped event loops.
`tests/conftest.py` provides `server_factory` for fresh seeded servers and
`client_factory` for independently owned ASGI clients targeting those servers.
The `mock_server` and `debug_server` fixtures return a typed server/client pair.
`authenticated_server` and `authenticated_debug_server` log in through the real
form/cookie flow; `login(client, username=..., password=...)` supports custom seeds.
Fixture teardown closes every client before unregistering only the apps it owns.
A test-only protocol describes Sanic Testing's tuple-returning verbs, correcting
their inherited HTTPX annotations without modifying the clients.

The `clock` fixture provides callable, manually advanced monotonic time for
deadline tests; pass it to `server_factory(clock=clock)`.
`load_capture(fixture_set, capture_name)` loads normalized
request/response evidence from the sibling API documentation without importing
it or contacting a real server. Always choose the fixture set explicitly:
capture names repeat across discovery runs.

ASGI requests replay Sanic startup/shutdown listeners, so runtime state must
remain factory-created rather than be reset in those listeners. Session tests
make sequential requests using separate cookie jars. Native-server lifecycle
and CLI checks are separate from this offline test harness.
`tests/test_transport.py` checks real loopback connections and single-interrupt
shutdown in isolated child processes without signalling the shared console.
It also checks native login, cookie path scoping, and logout with a synchronous
ReusableClient and an owned event loop, without nested-loop patches.

## HTMX vendor update

The debug panel vendors readable, unminified HTMX at
`src/webadmin_mock_server/static/debug/vendor/htmx/`. Do not replace it with a
CDN reference, a minified duplicate, or a Git submodule.

To upgrade it, download `dist/htmx.js` and `LICENSE` from the reviewed upstream
release, replace the two local files, update the version, source URLs, and
SHA-256 digests in `MANIFEST.toml`, then run `uv run pytest tests/test_vendor.py`.
Commit the asset, license, and manifest together.
