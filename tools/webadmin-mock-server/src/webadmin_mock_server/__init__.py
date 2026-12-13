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

"""Seeded in-memory boilerplate for an RS2 WebAdmin-compatible mock."""

from webadmin_mock_server.app import create_mock_server
from webadmin_mock_server.models import AdminSeed
from webadmin_mock_server.models import ChatEvent
from webadmin_mock_server.models import CurrentGameSeed
from webadmin_mock_server.models import GameTypeSeed
from webadmin_mock_server.models import MapSeed
from webadmin_mock_server.models import MockSeed
from webadmin_mock_server.models import MockServer
from webadmin_mock_server.models import PlayerSeed
from webadmin_mock_server.models import SessionSeed
from webadmin_mock_server.models import TeamSeed

__all__ = [
    "AdminSeed",
    "ChatEvent",
    "CurrentGameSeed",
    "GameTypeSeed",
    "MapSeed",
    "MockSeed",
    "MockServer",
    "PlayerSeed",
    "SessionSeed",
    "TeamSeed",
    "create_mock_server",
]
