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

"""Click entrypoint for running the standalone mock server."""

from __future__ import annotations

from functools import partial

import click
from sanic import Sanic
from sanic.worker.loader import AppLoader

from webadmin_mock_server.app import create_mock_server
from webadmin_mock_server.logging import configure_logging
from webadmin_mock_server.logging import logger
from webadmin_mock_server.models import DEFAULT_ADMIN
from webadmin_mock_server.models import AdminSeed
from webadmin_mock_server.models import MockSeed

CLI_APP_NAME = "rs2_webadmin_mock_cli"


def _create_cli_app(*, debug_panel: bool, admin: AdminSeed = DEFAULT_ADMIN) -> Sanic:
    """Create one deterministically named CLI app for Sanic worker loading."""
    configure_logging()
    return create_mock_server(
        MockSeed(admins=(admin,)), enable_debug_panel=debug_panel, app_name=CLI_APP_NAME
    ).app


@click.command()
@click.option(
    "--host", default="127.0.0.1", show_default=True, help="Host interface to bind"
)
@click.option("--port", default=8081, show_default=True, type=click.IntRange(1, 65535))
@click.option("--debug-panel", is_flag=True, help="Enable the non-WebAdmin debug panel")
@click.option(
    "--reload", is_flag=True, help="Enable Sanic auto-reload for source changes"
)
@click.option(
    "--username",
    default=DEFAULT_ADMIN.username,
    envvar="WEBADMIN_MOCK_USERNAME",
    show_default=True,
    help="Mock administrator username",
)
@click.option(
    "--password",
    default=DEFAULT_ADMIN.password,
    envvar="WEBADMIN_MOCK_PASSWORD",
    help="Mock administrator password",
)
def main(
    host: str, port: int, debug_panel: bool, reload: bool, username: str, password: str
) -> None:
    """Run an empty seeded RS2 WebAdmin mock server."""
    try:
        admin = AdminSeed(username, password)
    except ValueError as error:
        raise click.ClickException(str(error)) from error
    if reload:
        app_loader = AppLoader(
            factory=partial(_create_cli_app, debug_panel=debug_panel, admin=admin)
        )
        app = app_loader.load()
        logger.info(
            "starting mock server at '{}:{}' with auto-reload: {}", host, port, reload
        )
        app.prepare(host=host, port=port, dev=True, access_log=True, auto_reload=True)
        Sanic.serve(primary=app, app_loader=app_loader)
        return

    app = _create_cli_app(debug_panel=debug_panel, admin=admin)
    logger.info(
        "starting mock server at '{}:{}' with auto-reload: {}", host, port, reload
    )
    app.run(host=host, port=port, access_log=True, single_process=True)
