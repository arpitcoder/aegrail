"""Shipping the sealed audit chain to a control plane.

`AuditSink.file(...)` writes the chain to disk, which is correct and
useless the moment you have more than one agent: nobody reads forty
JSONL files across thirty pods, and the one you most want is on the pod
that crashed.

`AuditSink.control_plane(...)` keeps the same chain and adds a shipper.

Four properties this has to hold, in order of how badly each one bites:

**Never take down the agent.** This is telemetry. A control plane that is
down, slow, misconfigured, or returning HTML must not stop an agent doing
its job. Every failure here is caught, counted, and logged once — never
raised into the caller's tool call.

**Never block the agent.** Events are handed to a queue and shipped by a
background thread. `record()` returns at memory speed whatever the
network is doing.

**Lose the oldest, not the newest.** The queue is bounded. An unbounded
one turns a two-hour outage into an OOM kill, which loses every event
instead of the oldest few — and takes the agent with it.

**Seal before shipping.** The digest is computed in `AuditSink.record`
before `emit` is called, so what goes over the wire is already frozen.
This module only moves bytes; it never touches the chain.
"""
from __future__ import annotations

import json
import os
import queue
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Optional

from ._version import __version__
from .audit import AuditSink, _canonical

# urllib's default User-Agent is blocked by enough WAFs and CDNs to be a
# real support cost. Say who we are.
USER_AGENT = f"aegrail-sdk/{__version__} (+https://mavops.xyz)"

DEFAULT_ENDPOINT = "https://api.mavops.xyz"

# How many events may wait in memory. ~500 events is a few hundred KB and
# covers a multi-minute control-plane outage for a busy agent.
DEFAULT_QUEUE_SIZE = 2000

# Batch bounds. The server rejects batches over 500.
MAX_BATCH = 400

# How long the shipper waits to fill a batch before sending what it has.
# Short enough that a console feels live, long enough that a chatty agent
# does not produce one request per tool call.
DEFAULT_FLUSH_SECONDS = 2.0

# How often an idle agent reports in.
#
# Agents are quiet most of the time — an incident agent might do nothing
# for an hour. Without this, the control plane cannot tell "working and
# idle" from "crashed", and every healthy agent shows as dead a few
# minutes after its last tool call. That is the fastest way to build a
# console nobody trusts.
#
# 60s matches the policy poll, so a live agent and a current policy
# travel at the same cadence.
DEFAULT_HEARTBEAT_SECONDS = 60.0


class ShipperStats:
    """What the shipper has managed to do. Readable from the agent."""

    __slots__ = ("queued", "shipped", "dropped", "failed", "last_error", "last_ship_at")

    def __init__(self) -> None:
        self.queued = 0
        self.shipped = 0
        self.dropped = 0
        self.failed = 0
        self.last_error: Optional[str] = None
        self.last_ship_at: Optional[float] = None

    def as_dict(self) -> dict:
        return {
            "queued": self.queued,
            "shipped": self.shipped,
            "dropped": self.dropped,
            "failed": self.failed,
            "last_error": self.last_error,
            "last_ship_at": self.last_ship_at,
        }

    def __repr__(self) -> str:
        return (
            f"<ShipperStats shipped={self.shipped} queued={self.queued} "
            f"dropped={self.dropped} failed={self.failed}>"
        )


class ControlPlaneShipper:
    """Background shipper for sealed audit events."""

    def __init__(
        self,
        *,
        api_key: str,
        identity: str,
        endpoint: str = DEFAULT_ENDPOINT,
        session_key: Optional[str] = None,
        agent_name: str = "",
        environment: str = "production",
        mode: str = "enforce",
        policy_source: str = "",
        capability_source: str = "",
        queue_size: int = DEFAULT_QUEUE_SIZE,
        flush_seconds: float = DEFAULT_FLUSH_SECONDS,
        heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS,
        timeout: float = 10.0,
        on_error: Optional[Any] = None,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.api_key = api_key
        self.identity = identity

        # A session key identifies one chain. Defaulting to a fresh uuid
        # per process is the only safe choice: two processes sharing a key
        # would interleave two independent chains into one that can never
        # verify, and the console would report tampering on a healthy
        # fleet.
        self.session_key = session_key or f"{identity}:{uuid.uuid4()}"

        self.agent_name = agent_name
        self.environment = environment
        self.mode = mode
        self.policy_source = policy_source
        self.capability_source = capability_source
        self.timeout = timeout
        self.flush_seconds = flush_seconds
        self.heartbeat_seconds = heartbeat_seconds
        self._on_error = on_error

        self.stats = ShipperStats()
        self.session_id: Optional[str] = None
        self.chain_ok = True
        self.chain_warning = ""

        self._q: "queue.Queue[dict]" = queue.Queue(maxsize=queue_size)
        self._inflight = 0
        self._last_contact = 0.0
        self._stop = threading.Event()
        self._host = socket.gethostname()

        self._thread = threading.Thread(
            target=self._run, name="aegrail-shipper", daemon=True
        )
        self._thread.start()

    # ── producer side ───────────────────────────────────────────────
    def submit(self, event: dict) -> None:
        """Hand one sealed event to the shipper. Never blocks, never raises."""
        try:
            self._q.put_nowait(event)
            self.stats.queued = self._q.qsize()
        except queue.Full:
            # Drop the oldest so the newest — which is the one someone is
            # probably watching for — still gets through. A drop is a hole
            # in the chain, and the control plane will say so; that is
            # strictly better than hiding it.
            try:
                self._q.get_nowait()
                self.stats.dropped += 1
                self._q.put_nowait(event)
            except (queue.Empty, queue.Full):
                self.stats.dropped += 1

    # ── consumer side ───────────────────────────────────────────────
    def _run(self) -> None:
        while not self._stop.is_set():
            batch = self._drain(block=True)
            if batch:
                self._inflight = len(batch)
                try:
                    self._ship(batch)
                finally:
                    self._inflight = 0
            elif self._heartbeat_due():
                # Nothing to send, and we have been quiet a while. Report
                # in with an empty batch: the control plane refreshes
                # last_seen_at on the session whether or not events came
                # with it, so this says "still here" without putting a
                # row in a feed someone is reading.
                self._ship([])

        # Drain whatever is left on the way out.
        while True:
            batch = self._drain(block=False)
            if not batch:
                break
            self._inflight = len(batch)
            try:
                self._ship(batch)
            finally:
                self._inflight = 0

    def _drain(self, *, block: bool) -> list:
        """Take one batch: the first event, plus everything behind it.

        Deliberately not "wait flush_seconds to fill a batch". Under load
        the queue is never empty, so batches fill naturally from whatever
        accumulated while the previous request was in flight; when it is
        quiet, a single event ships immediately instead of sitting in
        memory for two seconds waiting for company it will never get.
        That also makes the console feel live, which is most of why
        anybody looks at it.
        """
        batch: list = []

        if block:
            try:
                batch.append(self._q.get(timeout=self.flush_seconds))
            except queue.Empty:
                return batch

        while len(batch) < MAX_BATCH:
            try:
                batch.append(self._q.get_nowait())
            except queue.Empty:
                break
        return batch

    def _heartbeat_due(self) -> bool:
        if self.heartbeat_seconds <= 0:
            return False
        return (time.monotonic() - self._last_contact) >= self.heartbeat_seconds

    def _ship(self, batch: list) -> None:
        body = {
            "session_key": self.session_key,
            "identity": self.identity,
            "agent_name": self.agent_name,
            "environment": self.environment,
            "mode": self.mode,
            "policy_source": self.policy_source,
            "capability_source": self.capability_source,
            "sdk_version": __version__,
            "host": self._host,
            "events": batch,
        }

        req = urllib.request.Request(
            f"{self.endpoint}/v1/fleet/events",
            data=_canonical(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": USER_AGENT,
            },
            method="POST",
        )

        self._last_contact = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
            data = json.loads(raw) if raw else {}
            self.session_id = data.get("session_id", self.session_id)
            self.chain_ok = bool(data.get("chain_ok", True))
            self.chain_warning = data.get("chain_warning", "") or ""
            if batch:
                self.stats.shipped += int(data.get("accepted", len(batch)))
            self.stats.last_ship_at = time.time()
            self.stats.queued = self._q.qsize()

            if not self.chain_ok and self.chain_warning:
                # Worth surfacing loudly: the usual cause is that this
                # agent lost events in a buffer, and the operator needs to
                # know the record has a hole in it.
                self._report(f"control plane reports a broken audit chain: {self.chain_warning}")
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:200] if e.fp else ""
            self._fail(f"HTTP {e.code} from control plane: {detail}")
        except Exception as e:  # noqa: BLE001 — telemetry must never escape
            self._fail(f"{type(e).__name__}: {e}")

    def _fail(self, msg: str) -> None:
        # Events in a failed batch are not requeued. Retrying them would
        # duplicate the half the server may already have stored, and the
        # server's (session, seq) key makes the duplicate harmless but the
        # retry loop unbounded. The gap is visible in the chain, which is
        # the honest outcome.
        self.stats.failed += 1
        self.stats.last_error = msg
        self._report(msg)

    def _report(self, msg: str) -> None:
        if self._on_error is None:
            return
        try:
            self._on_error(msg)
        except Exception:  # noqa: BLE001
            pass

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until everything queued has been shipped, or time runs out.

        Checks the in-flight count as well as the queue: a batch that the
        shipper has already taken is no longer queued but has not yet
        reached the control plane, and returning True there would make
        `flush()` a lie at exactly the moment it is relied on — process
        exit.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._q.empty() and self._inflight == 0:
                return True
            time.sleep(0.02)
        return self._q.empty() and self._inflight == 0

    def close(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._thread.join(timeout=timeout)


def _control_plane_sink(
    *,
    api_key: str,
    identity: str,
    endpoint: str = DEFAULT_ENDPOINT,
    also_file: Optional[str] = None,
    **kwargs: Any,
) -> AuditSink:
    """Build an AuditSink that seals locally and ships to MavOps.

    `also_file` keeps a local copy. Worth doing in production: it is the
    copy that survives the control plane being unreachable, and the one an
    auditor can verify without trusting us at all.
    """
    shipper = ControlPlaneShipper(api_key=api_key, identity=identity, endpoint=endpoint, **kwargs)

    local = AuditSink.file(also_file) if also_file else None

    def emit(event: dict) -> None:
        if local is not None:
            local._emit(event)
        shipper.submit(event)

    sink = AuditSink(emit, name=f"control-plane:{endpoint}")
    sink.shipper = shipper
    if local is not None:
        sink.path = also_file
        # Continue the on-disk chain rather than forking a second one.
        sink._prev_hash = local._prev_hash
        sink._seq = local._seq
    return sink


# Attached as a constructor so it reads like the others:
#     AuditSink.control_plane(api_key=..., identity=...)
AuditSink.control_plane = staticmethod(_control_plane_sink)  # type: ignore[attr-defined]
