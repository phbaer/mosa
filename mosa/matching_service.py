"""Materialize versioned match results during synchronization."""

import hashlib
import json
import threading
from collections.abc import Callable
from concurrent.futures import Future
from typing import Any

from .direct_findings import version_findings
from .local_store import LocalStore, get_default_database_path
from .matcher.mirror import MirrorStore

Result = dict[str, Any]


def _encoded(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


class MatchingService:
    """Share in-flight work by immutable revision. Callers treat results as read-only."""

    def __init__(
        self,
        mirror: MirrorStore,
        release: str = "",
        *,
        store: Callable[[], LocalStore] | None = None,
    ):
        self.mirror = mirror
        self.release = release
        if store is None:
            database = LocalStore(get_default_database_path())
            self.store = lambda: database
        else:
            self.store = store
        self._pending: dict[tuple, Future] = {}
        self._lock = threading.Lock()
        self._workers = threading.BoundedSemaphore(4)
        self._publication = [threading.Lock() for _ in range(64)]

    def marker(self) -> tuple:
        return self.release, *self.mirror.match_marker()

    def revision(self, inventory: object) -> str:
        # Keep the counter separate so a sync can prove an older scan still applies.
        return self.revision_at(inventory, self.marker())

    @staticmethod
    def revision_at(inventory: object, marker: tuple) -> str:
        release, counter, coverage, identity = marker
        digest = hashlib.sha256(
            _encoded((inventory, release, coverage, identity))
        ).hexdigest()
        return f"{digest}:{counter}"

    def reusable(
        self, project: str, owner: str, revision: str, generation: int
    ) -> bool:
        matches = self.store().matches
        previous = matches.revision(project, owner)
        if previous == revision:
            return True
        if not previous:
            return False
        old, _, since = previous.partition(":")
        scope, _, current = revision.partition(":")
        if old != scope or not since.isdigit() or int(since) >= int(current):
            return False
        if self.mirror.inputs_changed(matches.inputs(project), int(since)):
            return False
        return matches.advance(project, owner, previous, revision, generation)

    def change_hint(
        self, project: str, owner: str, inventory: str, marker: tuple
    ) -> int:
        """Keep the original scan counter when only unrelated advisories changed."""
        revision = self.revision_at(inventory, marker)
        matches = self.store().matches
        if self.reusable(project, owner, revision, matches.generation(project)):
            counter = matches.scan_counter(project, owner, revision)
            if counter is not None:
                return counter
        return marker[1]

    def materialize(
        self,
        project: str,
        owner: str,
        revision: str,
        compute: Callable[[], Result],
        current: Callable[[], str | None],
        *,
        generation: int,
        inventory: str | None = None,
    ) -> Result | None:
        store = self.store()
        key = (store, project, owner, revision, generation)

        def publish():
            if self.reusable(project, owner, revision, generation):
                return store.matches.read(project, owner, revision)
            with self.mirror.track_inputs() as inputs:
                result = compute()
            with self._publication[hash(project) % len(self._publication)]:
                if store is not self.store() or current() != revision:
                    return None
                if not store.matches.publish(
                    project,
                    owner,
                    revision,
                    result,
                    generation=generation,
                    inputs=inputs,
                    inventory=inventory,
                    scan_counter=int(revision.rsplit(":", 1)[1]),
                ):
                    return None
            return result

        return self.run(key, publish)

    def managed(
        self,
        project: str,
        bom: dict,
        revision: str,
        current: Callable[[], str | None],
        generation: int,
        inventory: str | None,
    ):
        return self.materialize(
            project,
            "dependency-track",
            revision,
            lambda: version_findings(self.mirror, project, bom),
            current,
            generation=generation,
            inventory=inventory,
        )

    def run(self, key: tuple, compute: Callable[[], Result | None]) -> Result | None:
        """Share only running work. SQLite owns completed results."""
        with self._lock:
            future = self._pending.get(key)
            if future is None:
                future = self._pending[key] = Future()
                leader = True
            else:
                leader = False
        if not leader:
            return future.result()
        try:
            with self._workers:
                result = compute()
            future.set_result(result)
            return result
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self._lock:
                del self._pending[key]
