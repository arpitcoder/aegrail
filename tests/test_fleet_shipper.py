"""The shipper's job is to move evidence without ever endangering the agent."""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from aegrail import AuditSink  # noqa: E402
from aegrail.fleet import ControlPlaneShipper  # noqa: E402


class _Collector(BaseHTTPRequestHandler):
    """Stands in for /v1/fleet/events."""

    batches = []
    status = 202
    delay = 0.0
    lock = threading.Lock()

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        if _Collector.delay:
            time.sleep(_Collector.delay)
        with _Collector.lock:
            _Collector.batches.append((dict(self.headers), body))

        if _Collector.status >= 400:
            self.send_response(_Collector.status)
            self.end_headers()
            self.wfile.write(b"nope")
            return

        payload = json.dumps({
            "session_id": "11111111-1111-1111-1111-111111111111",
            "accepted": len(body.get("events", [])),
            "duplicate": 0,
            "last_seq": len(body.get("events", [])),
            "head": "a" * 64,
            "chain_ok": True,
        }).encode()
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


@pytest.fixture
def collector():
    _Collector.batches = []
    _Collector.status = 202
    _Collector.delay = 0.0
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", _Collector
    srv.shutdown()


def events_seen(col):
    out = []
    for _, body in col.batches:
        out.extend(body["events"])
    return out


def test_events_reach_the_control_plane(collector):
    url, col = collector
    sink = AuditSink.control_plane(api_key="mvo_test", identity="sre/v1", endpoint=url)

    sink.record("session.start", mode="enforce")
    sink.record("tool.executed", tool="read_telemetry")
    sink.record("tool.denied", tool="rollback_deploy", verdict="deny")

    assert sink.shipper.flush(timeout=5.0)
    seen = events_seen(col)
    assert [e["kind"] for e in seen] == ["session.start", "tool.executed", "tool.denied"]


def test_shipped_events_are_already_sealed(collector):
    """The digest must be frozen before the event hits the network."""
    url, col = collector
    sink = AuditSink.control_plane(api_key="mvo_test", identity="sre/v1", endpoint=url)
    for i in range(5):
        sink.record("tool.executed", tool=f"t{i}")
    assert sink.shipper.flush(timeout=5.0)

    seen = events_seen(col)
    assert len(seen) == 5
    ok, msg = AuditSink.verify(seen)
    assert ok, msg
    assert seen[0]["prev"] == "0" * 64


def test_identity_and_auth_are_sent(collector):
    url, col = collector
    sink = AuditSink.control_plane(
        api_key="mvo_secret", identity="sre/v1", endpoint=url,
        agent_name="bugraid-investigator", environment="production",
        mode="shadow", capability_source="read-only-profile",
    )
    sink.record("session.start")
    assert sink.shipper.flush(timeout=5.0)

    headers, body = col.batches[0]
    assert headers["Authorization"] == "Bearer mvo_secret"
    assert "aegrail-sdk" in headers["User-Agent"]
    assert body["identity"] == "sre/v1"
    assert body["agent_name"] == "bugraid-investigator"
    assert body["mode"] == "shadow"
    assert body["capability_source"] == "read-only-profile"


def test_a_dead_control_plane_never_reaches_the_agent(collector):
    """The whole point: telemetry failure must not become agent failure."""
    seen_errors = []
    sink = AuditSink.control_plane(
        api_key="mvo_test", identity="sre/v1",
        endpoint="http://127.0.0.1:1",  # nothing listening
        on_error=seen_errors.append,
    )
    for i in range(10):
        sink.record("tool.executed", tool=f"t{i}")  # must not raise

    time.sleep(1.0)
    assert sink.shipper.stats.failed > 0
    assert seen_errors, "a connection failure should be reported to the caller's hook"


def test_an_http_error_never_reaches_the_agent(collector):
    url, col = collector
    col.status = 500
    errors = []
    sink = AuditSink.control_plane(
        api_key="mvo_test", identity="sre/v1", endpoint=url, on_error=errors.append
    )
    sink.record("tool.executed", tool="t")
    time.sleep(1.0)
    assert sink.shipper.stats.failed > 0
    assert any("500" in e for e in errors)


def test_queue_drops_oldest_rather_than_growing_without_bound(collector):
    """A long outage must cost the oldest events, not the process."""
    sink = AuditSink.control_plane(
        api_key="mvo_test", identity="sre/v1",
        endpoint="http://127.0.0.1:1", queue_size=10,
    )
    for i in range(200):
        sink.record("tool.executed", tool=f"t{i}")

    assert sink.shipper.stats.dropped > 0
    assert sink.shipper._q.qsize() <= 10


def test_recording_does_not_block_on_a_slow_control_plane(collector):
    url, col = collector
    col.delay = 1.0
    sink = AuditSink.control_plane(api_key="mvo_test", identity="sre/v1", endpoint=url)

    start = time.monotonic()
    for i in range(50):
        sink.record("tool.executed", tool=f"t{i}")
    elapsed = time.monotonic() - start

    assert elapsed < 0.5, f"record() blocked for {elapsed:.2f}s behind a slow collector"


def test_also_file_keeps_a_local_copy_that_verifies(tmp_path, collector):
    url, col = collector
    path = str(tmp_path / "audit.jsonl")
    sink = AuditSink.control_plane(
        api_key="mvo_test", identity="sre/v1", endpoint=url, also_file=path
    )
    for i in range(4):
        sink.record("tool.executed", tool=f"t{i}")
    assert sink.shipper.flush(timeout=5.0)

    ok, msg = AuditSink.verify_file(path)
    assert ok, msg

    with open(path) as fh:
        local = [json.loads(line) for line in fh if line.strip()]
    assert [e["hash"] for e in local] == [e["hash"] for e in events_seen(col)], \
        "the local copy and the shipped copy must be the same chain"


def test_each_process_gets_its_own_session_key(collector):
    """Two agents sharing a key would interleave into an unverifiable chain."""
    url, _ = collector
    a = ControlPlaneShipper(api_key="k", identity="sre/v1", endpoint=url)
    b = ControlPlaneShipper(api_key="k", identity="sre/v1", endpoint=url)
    assert a.session_key != b.session_key
    a.close(timeout=1)
    b.close(timeout=1)


def test_batches_stay_under_the_server_limit(collector):
    url, col = collector
    sink = AuditSink.control_plane(api_key="mvo_test", identity="sre/v1", endpoint=url,
                                   queue_size=5000)
    for i in range(1500):
        sink.record("tool.executed", tool=f"t{i}")
    assert sink.shipper.flush(timeout=15.0)

    for _, body in col.batches:
        assert len(body["events"]) <= 500, "server rejects batches over 500"


# ── heartbeat ────────────────────────────────────────────────────────

def test_an_idle_agent_still_reports_in(collector):
    """A quiet agent is a working agent. Without this the control plane
    cannot tell "idle" from "crashed"."""
    url, col = collector
    sink = AuditSink.control_plane(
        api_key="k", identity="idle/v1", endpoint=url,
        heartbeat_seconds=0.4, flush_seconds=0.1,
    )
    sink.record("session.start")
    assert sink.shipper.flush(timeout=5)

    before = len(col.batches)
    time.sleep(1.6)
    after = len(col.batches)

    assert after > before, "an idle agent sent nothing and would show as dead"


def test_heartbeats_carry_no_events(collector):
    """Otherwise every idle agent fills the feed with noise."""
    url, col = collector
    sink = AuditSink.control_plane(
        api_key="k", identity="idle/v1", endpoint=url,
        heartbeat_seconds=0.4, flush_seconds=0.1,
    )
    sink.record("tool.executed", tool="t")
    assert sink.shipper.flush(timeout=5)
    time.sleep(1.2)

    empties = [b for _, b in col.batches if not b["events"]]
    assert empties, "no empty heartbeat batch was sent"
    for _, b in col.batches:
        if not b["events"]:
            assert b["identity"] == "idle/v1"
            assert b["session_key"] == sink.shipper.session_key


def test_heartbeats_do_not_inflate_the_shipped_count(collector):
    url, col = collector
    sink = AuditSink.control_plane(
        api_key="k", identity="idle/v1", endpoint=url,
        heartbeat_seconds=0.3, flush_seconds=0.1,
    )
    sink.record("tool.executed", tool="t")
    assert sink.shipper.flush(timeout=5)
    shipped = sink.shipper.stats.shipped
    time.sleep(1.2)
    assert sink.shipper.stats.shipped == shipped, "heartbeats were counted as events"


def test_real_traffic_defers_the_heartbeat(collector):
    """Events already refresh last_seen_at; a busy agent should not also
    be sending empty batches."""
    url, col = collector
    sink = AuditSink.control_plane(
        api_key="k", identity="busy/v1", endpoint=url,
        heartbeat_seconds=1.0, flush_seconds=0.05,
    )
    for i in range(8):
        sink.record("tool.executed", tool=f"t{i}")
        time.sleep(0.1)
    assert sink.shipper.flush(timeout=5)

    empties = [b for _, b in col.batches if not b["events"]]
    assert not empties, f"a busy agent sent {len(empties)} needless heartbeats"


def test_heartbeat_can_be_disabled(collector):
    url, col = collector
    sink = AuditSink.control_plane(
        api_key="k", identity="quiet/v1", endpoint=url,
        heartbeat_seconds=0, flush_seconds=0.1,
    )
    sink.record("session.start")
    assert sink.shipper.flush(timeout=5)
    n = len(col.batches)
    time.sleep(1.0)
    assert len(col.batches) == n, "heartbeat ran despite being disabled"


def test_a_down_control_plane_does_not_become_a_hot_loop(collector):
    """Failed contact still counts as contact, or an unreachable endpoint
    would be retried every flush interval forever."""
    errors = []
    sink = AuditSink.control_plane(
        api_key="k", identity="offline/v1", endpoint="http://127.0.0.1:1",
        heartbeat_seconds=0.5, flush_seconds=0.05, timeout=0.3,
        on_error=errors.append,
    )
    time.sleep(2.0)
    # ~4 attempts at a 0.5s heartbeat, not ~40 at the 0.05s flush rate.
    assert len(errors) < 12, f"{len(errors)} attempts in 2s — that is a hot loop"
