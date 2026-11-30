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

The root redirects to `/ServerAdmin/` with HTTP 302. The landing, Current,
and Players routes remain explicit HTTP 501 stubs; login and sessions are
not implemented yet. Missing WebAdmin routes render the legacy full HTML
404 shape, including the documented `/current/` trailing-slash error.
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
from webadmin_mock_server import MockSeed
from webadmin_mock_server import PlayerSeed
from webadmin_mock_server import create_mock_server

server = create_mock_server(
    MockSeed(players=(PlayerSeed("player-1", "unique-1", "Example"),)),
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
Fixture teardown closes every client before unregistering only the apps it owns.
A test-only protocol describes Sanic Testing's tuple-returning verbs, correcting
their inherited HTTPX annotations without modifying the clients.

The `clock` fixture provides callable, manually advanced monotonic time for
deadline tests. `load_capture(fixture_set, capture_name)` loads normalized
request/response evidence from the sibling API documentation without importing
it or contacting a real server. Always choose the fixture set explicitly:
capture names repeat across discovery runs.

ASGI requests replay Sanic startup/shutdown listeners, so runtime state must
remain factory-created rather than be reset in those listeners. Session tests
make sequential requests using separate cookie jars. Native-server lifecycle
and CLI checks are separate from this offline test harness.
`tests/test_transport.py` checks real loopback connections and single-interrupt
shutdown in isolated child processes without signalling the shared console.

## HTMX vendor update

The debug panel vendors readable, unminified HTMX at
`src/webadmin_mock_server/static/debug/vendor/htmx/`. Do not replace it with a
CDN reference, a minified duplicate, or a Git submodule.

To upgrade it, download `dist/htmx.js` and `LICENSE` from the reviewed upstream
release, replace the two local files, update the version, source URLs, and
SHA-256 digests in `MANIFEST.toml`, then run `uv run pytest tests/test_vendor.py`.
Commit the asset, license, and manifest together.
