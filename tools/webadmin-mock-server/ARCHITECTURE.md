# Mock boilerplate architecture

## State boundary

`PlayerSeed` and `MockSeed` are frozen test-fixture input. The application
factory copies them into mutable runtime `Player` objects stored in private
`MockState`. This guarantees that a test's runtime state cannot mutate a
fixture used to create another server.

`AdminSeed` supplies immutable mock-only account configuration. `SessionSeed`
can supply controlled session IDs/tokens and authentication state; it is copied
into a mutable per-instance `Session`. Default sessions are created on demand
with independent opaque IDs/tokens. Account passwords and session secrets do
not appear in seed reprs or the debug snapshot.

`CurrentGameSeed` and `TeamSeed` are frozen display configuration, safely shared
without mutable containers. Runtime players copy their seeded role/score/stat
fields; snapshots detach all mutable player fields with `dataclasses.replace`.
The original top-level server/map/game-class fields remain canonical.

```python
server = create_mock_server(MockSeed(players=(PlayerSeed(...),)))
app = server.app
snapshot = server.debug.snapshot()
```

`server.debug` is the typed control-plane boundary for simulating external
gameplay events. It currently provides `add_player(PlayerSeed(...))`, which
adds an account and optionally its initial connection, and idempotent
`connect_player(account_id)`/`disconnect_player(account_id)` controls.
Unknown accounts are rejected. Future debug-panel controls and
WebAdmin-compatible route handlers must share the same state/domain operations.

The legacy `player_id` field is the persistent account dictionary key, not
the connection ID. Each actual connect allocates a fresh integer connection ID
and increments its generation; the protocol action key includes both and the
wire unique ID. Disconnect clears the active ID/key without removing the
account or seeded statistics. Snapshots preserve the connection view from
their capture time, and independent factories do not share counters/state.
Duplicate account keys and equivalent human UE3 IDs are rejected so parser
identity cannot depend on display names or row positions.

Chat history is a per-instance list of frozen `ChatEvent` values copied from
`MockSeed.chat_messages`. Snapshots expose an immutable tuple; external events
enter through `server.debug.add_chat_message(event)`. The HTTP and typed-control
paths share the same append operation. Each mutable `Session` stores its own
integer cursor into that stream, never a global last-read position.

## Compatibility boundary

`/ServerAdmin/` implements plaintext login and authenticated-root redirects;
`/ServerAdmin/logout` implements logout with the remembered/session-only
distinction below. `/ServerAdmin/current` renders seeded game/rule and scoreboard
reads; `/ServerAdmin/current/players` renders player-management reads. Chat
routes render the full console or incremental HTML fragments and accept
authenticated POST sends. Compatibility routes use strict slash matching;
 `/ServerAdmin/current/change` renders the seeded game-type/map selection form,
 and `/ServerAdmin/current/change/data` returns the corresponding option
 fragment. Selection refreshes are read-only in this slice; travel remains an
 explicit 501.
`/ServerAdmin/current/` is not an alias for
`/ServerAdmin/current`. Authenticated missing routes render the observed
full-HTML `404` shape. An unimplemented mock route is not evidence that the
production route is absent.

`auth.py` runs through request middleware before route/error dispatch.
Anonymous WebAdmin paths, including unknown paths, return Login HTML with
HTTP 200. Credentials and the per-session token are checked only on login POSTs
to the trailing-slash landing route. Tokens are tied to the cookie's session;
passwords retain significant whitespace and use UTF-8 comparison.
Authenticated usernames supply the shared page header.

Session cookies preserve the quoted hexadecimal wire value and exact base-path
scope without adding Secure, SameSite, or HttpOnly attributes absent from the
captures. Logout revokes server-side session state; retaining only the old
session cookie cannot preserve access. Valid remembered credentials survive
logout and restore a new session on the next WebAdmin request, matching the
captured remembered-cookie lifecycle. Session-only logout expires all auth
cookies. Other sessions remain authenticated. Sessions are not bound to TCP
connections.

The CLI defaults to the synthetic `mock-admin` account and accepts seed/CLI
credential overrides without logging passwords. Positive selector durations
issue quoted `authcred`/`authtimeout` cookies with path, Expires, and Max-Age.
Response middleware handles renewal/replacement cookies without collapsing
repeated headers, including on compatibility error responses. Debug routes
remain outside this mechanism.

The remembered token indexes private per-instance state rather than encoding
passwords. The timeout cookie must match that state, and cannot extend it.
Finite remembered sessions expire lazily on the injected monotonic clock;
valid activity extends their deadline and cookie dates. UTC cookie dates use
a factory-time wall-clock anchor plus elapsed injected time; test/browser
wall-clock expiry is not used as the server's authentication authority.
No background scheduler or persistence is introduced.

Omitted, empty, `0`, and `-1` values retain F03's session-only semantics. The
SDK's browser-session `-1` credential-cookie variant is not live-verified and
is deferred, as are SHA-1/MultiAdmin. The live-verified finite profile is 1800
seconds; other offered finite durations scale that same mock model. Unknown
remember values return an explicit mock validation error without login.

`responses.py` owns shared template rendering, escaped messages, the XML
`<request><messages><![CDATA[...]]>` envelope, and HTML/XML/redirect response
helpers. Compatibility responses preserve the captured content types without
a charset parameter, build-7258 Server header, and `Connection: Close`.
Bodies use the normalized fixtures' UTF-8 convention. Minimal original markup
preserves shared DOM IDs without redistributing RS2 assets or external fonts.
The factory sets `KEEP_ALIVE=False` so native Sanic closes each connection
instead of replacing the helper's Connection header with `keep-alive`.
This applies to the debug panel as well and avoids waiting on idle browser
connections during shutdown. Native transport tests cover response EOF and
prompt shutdown after one SIGINT using isolated processes and owned sockets.

The app-scoped not-found handler matches only the WebAdmin path boundary.
Outside it, including `/__debug__/`, Sanic retains its default error/response
formats, but shares the server-wide disabled keep-alive. The optional debug
panel stays outside the WebAdmin authentication boundary. XML helper
availability does not register any additional routes.

The `/` redirect is transport plumbing only. It directs browsers to
`/ServerAdmin/` and does not emulate a WebAdmin feature.

## Current Game reads

`current.py` translates documented read/sort form and query fields into the
shared `compat/current.jinja` page. It preserves parser-facing definition-list
IDs, scoreboard headings and column order, role/admin/spectator cells, empty
player rows, notes/reset forms, and sortable-link state. Original minimal markup
does not depend on bundled browser assets.

Scores, ratios, rules, team metadata, and timers are seeded display values.
Only counts/team sizes are projected from connected players; offline players
are omitted and spectator status defaults from the team label unless overridden.
Member counts are not inferred from unrelated administrator state.

Sort parameters must retain blank values: Sanic's default query/form parsing
drops `reverse=`, which changes this legacy contract. Only `true` reverses
sorting; omission defaults to descending. Header toggles mirror the captures,
including the fact that `reverse=1` is not `reverse=true`. In-memory sorting is
stable for ties and never mutates the canonical player collection.

Any non-empty action remains an explicit `501`, including notes saves and
campaign reset. No gameplay, score calculation, or write handler is simulated.
Root parser tests exercise the real response parser directly without
constructing the unfinished async adapter or contacting Steam.

## Players reads

`current.py` also renders `compat/players.jinja`, sharing blank-preserving form
parsing and the common response shell. Connected human rows preserve captured
column order, sortable-link state, per-row `__PlayerId_N`/`__PlayerKey_N`/
`__PlayerName_N` controls, action selections, and the empty variant. Bots are
excluded from this management table, but remain on Current. In-game Admin
protection removes kick/sessionban/banid choices. Membership changes the
make/cancel choice, while the verified tracked profile omits Tracking On;
unverified Tracking Off behavior is not invented.

Explicit Steam/UE3 IDs are kept separate from connection IDs. Existing debug
EGS markers remain private seed/runtime identity; the compatibility projection
formats their synthetic numeric suffix as hex. That projection is deliberately
mock-only. The legacy Steam ID column uses an optional display override, or a
numeric account value; blank values are supported. None of these fields, keys,
IP addresses, or player names are added to operational events.

Action menus are wire-shape evidence, not implementation claims: non-empty
direct actions return `501`, and `/current/players/data` remains unregistered
until the moderation slice. Debug edit/remove/move draft controls are unchanged.
Root parser tests stub only Steam enrichment and use explicit client models for
key matching because the WIP model name accessor expects `Player Name` while
the captured heading is `Player name`; the mock must not alter the wire heading
to conceal that unrelated client gap.

## Change Map catalog reads

`MapSeed` and `GameTypeSeed` provide frozen, per-server map catalogs. The
server's canonical `game_type` and `map_name` identify its current selection;
selection refreshes do not replace them. A catalog entry can declare a
`default_map` used when switching to another game type, while a current map
belonging to the active game type remains selected.

The `/current/change` form and `/current/change/data` fragment preserve the
`#gametype`, `#map`, `#mutators`, and `mutatorGroupCount` surfaces. Missing or
empty game types produce an empty map selector. This slice starts from the
verified no-mutator profile, so count is zero and the no-mutators message is
rendered. `action=update` only refreshes the page; `action=change` remains an
explicit 501 until travel is implemented.

## Chat reads and sends

`chat.py` renders original `compat/chat.jinja` and `chat_messages.jinja`
templates, preserving the documented form and `.chatmessage` selectors.
Full-page reads start at the beginning of retained history; fragment reads
start at the session's cursor. Both advance only that session after a valid
request. Data-route POST sends append once then return unseen events, including
the sent message. Invalid send teams do not append or advance the cursor.
Empty submissions are reads, and query parameters alone never broadcast.

The sender's team color is independent of audience. A human all-chat event
can have team 0/1 without a team notice. WebAdmin all-chat is transparent;
WebAdmin team chat has the target team color and `(Team)` marker. The sender
for an HTTP send always comes from the authenticated session, not a submitted
username. `audience` captures the game-recipient target without filtering the
administrators' shared view. No actual game networking is involved.

The browser's 259-character input constraint and 50-item retained DOM are not
evidence of server truncation: the mock preserves message text and stream
history, escaping both messages and sender text in Jinja. The minimal console
offers native form submits and manual refresh without redistributing the
bundled client assets. `chatRefresh` metadata remains present; automatic browser
polling, notices/whispers and a chat debug UI are deferred. HTTP tests use the
documented XHR header but do not claim an unverified missing-header denial.

## Logging boundary

Successful authentication/logout events bind the actual authenticated username
as Loguru `actor` metadata. Rejections use fixed reasons without echoing
credentials or attempted usernames. Implemented control-plane player additions
log state counts/flags, not player names or identifiers; they do not invent a
WebAdmin actor for the unauthenticated debug boundary.

Access records bind the original standard logger name as `log_source`, rendered
as `sanic.access` without the interception bridge's function/line. Other events
keep their real caller location. The formatter retains exception tracebacks and
quotes actor values. Access messages retain Sanic's original pipe-delimited
layout, client address, full URL origin/path, bytes suffix, and duration spacing;
only the bridge source label is replaced. URL user-info/query/fragment data is
still omitted and control characters are escaped. Native lifecycle listeners
log readiness/stopping/stopped once
per native lifetime, while ASGI's per-request listener cycles stay silent.

## Debug panel

`/__debug__/` is opt-in and is never a WebAdmin compatibility route. It renders
the seeded dashboard, player table, safe state projection, and bounded request
metadata. Request telemetry shows paths but intentionally omits cookies, tokens,
credentials, raw headers, query data, and request bodies.

The dark-only panel is a modern, CSS-only reinterpretation of RS2 WebAdmin's
cinematic banner, distressed charcoal surfaces, pale section strips, red action
cues, and semantic North/South team colours. It does not copy or distribute RS2
images, logos, stylesheets, or external font/asset requests. Its no-op controls
are visibly labelled as drafts. Responsive layouts, visible keyboard focus, and
reduced-motion support are required panel behavior.

The Add player form uses HTMX to create a player in the in-memory runtime state
and replace the player table partial. It accepts a manually supplied identity
or generates one at submit time. Steam generation produces a public individual
SteamID64 and follows the SDK's `SteamId64ToUniqueId` conversion: the same
64-bit integer formatted as `0x` plus 16 uppercase hexadecimal digits. EGS
generation creates a deliberately synthetic six- or seven-digit number in the
range observed on live servers. The SDK exposes no Tripwire EGS allocation
algorithm, so the mock stores its distinct `mock-egs-<number>` projection rather
than claim it is a real Epic identifier. Generated names are intentionally
allowed to use spaces and common player-name punctuation. Bot creation always
normalizes the resulting runtime name to exactly one `BOT ` prefix. Edit,
move-team, and remove remain no-op draft controls.

## Deferred work

- browser-session `-1` credential cookies and SHA-1/MultiAdmin profiles;
- stateful WebAdmin route behavior from `webadmin-api-docs/contract.yaml`;
- control-plane player remove/team operations;
- debug-panel write actions beyond add-player, bans, policies, chats, and session inspectors.
