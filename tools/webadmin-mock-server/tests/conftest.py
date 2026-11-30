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

"""Function-scoped fixtures for offline mock-server tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from collections.abc import Generator
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest
import pytest_asyncio
from loguru import logger
from mock_test_support import CaptureLoader
from mock_test_support import FakeClock
from mock_test_support import MockClientFactory
from mock_test_support import MockServerFactory
from mock_test_support import MockTestServer
from mock_test_support import login
from mock_test_support import managed_clients
from mock_test_support import managed_servers

if TYPE_CHECKING:
    from loguru import Message as LogMessage


@pytest.fixture
def event_logs() -> Generator[list[LogMessage]]:
    messages: list[LogMessage] = []
    handler = logger.add(messages.append, format="{message}")
    try:
        yield messages
    finally:
        logger.remove(handler)


@pytest.fixture
def server_factory() -> Iterator[MockServerFactory]:
    with managed_servers() as create:
        yield create


@pytest_asyncio.fixture
async def client_factory(
    server_factory: MockServerFactory,
) -> AsyncIterator[MockClientFactory]:
    # This dependency closes clients before unregistering their fixture-owned apps.
    async with managed_clients() as create:
        yield create


@pytest_asyncio.fixture
async def mock_server(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> MockTestServer:
    server = server_factory()
    return MockTestServer(server, await client_factory(server))


@pytest_asyncio.fixture
async def debug_server(
    server_factory: MockServerFactory, client_factory: MockClientFactory
) -> MockTestServer:
    server = server_factory(enable_debug_panel=True)
    return MockTestServer(server, await client_factory(server))


@pytest_asyncio.fixture
async def authenticated_server(mock_server: MockTestServer) -> MockTestServer:
    await login(mock_server.client)
    return mock_server


@pytest_asyncio.fixture
async def authenticated_debug_server(debug_server: MockTestServer) -> MockTestServer:
    await login(debug_server.client)
    return debug_server


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def load_capture() -> CaptureLoader:
    return CaptureLoader()
