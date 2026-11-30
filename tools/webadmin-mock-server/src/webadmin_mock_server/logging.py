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

"""Loguru setup for the standalone mock-server CLI."""

from __future__ import annotations

import logging
import sys
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from loguru import logger

if TYPE_CHECKING:
    from loguru import Record


def _format_record(record: Record) -> str:
    source = (
        "{extra[log_source]}"
        if "log_source" in record["extra"]
        else "{name}:{function}:{line}"
    )
    actor = (
        " | actor={extra[actor]!r}" if record["extra"].get("actor") is not None else ""
    )
    return (
        "<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | "
        "<level>{level:<8}</level> | "
        f"<cyan>{source}</cyan>{actor} - "
        "<level>{message}</level>\n{exception}"
    )


def _request_label(value: object) -> str:
    method, separator, target = str(value).partition(" ")
    if not separator:
        return "<unknown request>"
    method = method.encode("unicode_escape").decode("ascii")
    try:
        url = urlsplit(target)
    except ValueError:
        return f"{method} <invalid URL>"
    target = (
        url._replace(
            netloc=url.netloc.rsplit("@", 1)[-1], query="", fragment=""
        ).geturl()
        or "/"
    )
    target = target.encode("unicode_escape").decode("ascii")
    return f"{method} {target}"


class _SanicAccessLogHandler(logging.Handler):
    """Forward Sanic's standard-library access records to the Loguru sink."""

    def emit(self, record: logging.LogRecord) -> None:
        """Emit one Sanic access record through the configured Loguru logger."""
        host = getattr(record, "host", "-")
        request = _request_label(getattr(record, "request", "-"))
        status = getattr(record, "status", "-")
        byte_count = getattr(record, "byte", "-")
        duration = getattr(record, "duration", "-")
        logger.bind(log_source=record.name).log(
            record.levelname,
            "sanic access | {} | {} | {} | {} bytes | {}",
            host,
            request,
            status,
            byte_count,
            duration,
        )


def configure_logging() -> None:
    """Configure the CLI log sink once before the Sanic server starts."""
    logger.remove()
    logger.add(
        sys.stdout,
        format=_format_record,
    )
    sanic_access_logger = logging.getLogger("sanic.access")
    sanic_access_logger.handlers = [_SanicAccessLogHandler()]
    sanic_access_logger.propagate = False
    sanic_access_logger.setLevel(logging.INFO)
