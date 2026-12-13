"""Coordinate Dependency-Track reads and exports within a project."""

import asyncio
import contextlib
from collections.abc import Callable


class ExchangeGate:
    """Export writes of one project share it; a findings read of the project
    holds it alone, so no export lands between the read and its
    classification. A waiting read goes before new writes.

    Releasing never awaits, so a cancellation cannot leave it held; waiters
    are woken by a separate task. ``on_idle`` is told when nobody holds or
    waits for it any more, so idle gates can be dropped."""

    def __init__(self, on_idle: Callable[[], None] = lambda: None) -> None:
        self._condition = asyncio.Condition()
        self._writers = 0
        self._reading = False
        self._read_waiting = 0
        self._write_waiting = 0
        self._on_idle = on_idle

    def read_pending(self) -> bool:
        """A read holds the gate or waits for it: a write now would wait."""
        return self._reading or self._read_waiting > 0

    def _idle(self) -> bool:
        return not (
            self._writers or self._reading or self._read_waiting or self._write_waiting
        )

    async def _wake(self) -> None:
        async with self._condition:
            self._condition.notify_all()
        if self._idle():
            self._on_idle()

    def _released(self) -> None:
        asyncio.get_running_loop().create_task(self._wake())

    @contextlib.asynccontextmanager
    async def write(self):
        self._write_waiting += 1
        try:
            async with self._condition:
                await self._condition.wait_for(
                    lambda: not self._reading and not self._read_waiting
                )
                self._writers += 1
        except asyncio.CancelledError:
            # Removing a waiting reader can unblock writers already queued behind it.
            self._released()
            raise
        finally:
            self._write_waiting -= 1
        try:
            yield
        finally:
            self._writers -= 1
            self._released()

    @contextlib.asynccontextmanager
    async def read(self):
        self._read_waiting += 1
        try:
            async with self._condition:
                await self._condition.wait_for(
                    lambda: not self._reading and self._writers == 0
                )
                self._reading = True
        except asyncio.CancelledError:
            # Removing a waiting reader can unblock writers already queued behind it.
            self._released()
            raise
        finally:
            self._read_waiting -= 1
        try:
            yield
        finally:
            self._reading = False
            self._released()
