"""Standalone audit-chain verifier and trail reader.

    python -m aegrail.verify ./audit.jsonl            # is it intact?
    python -m aegrail.verify ./audit.jsonl --trail    # what happened?

Runs offline. Contacts nothing. An auditor can confirm the chain is
intact without an account, an API key, or trusting MavOps — the proof is
self-contained in the events themselves.

The two questions are different and both get asked. "Is this record
genuine" is the auditor's. "What did the agent actually do, and why" is
the one someone asks at 3am, and a count of event kinds does not answer
it — you need to read the path.

Exit code 0 when the chain verifies, 1 when it does not.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime

from .audit import AuditSink

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
MAGENTA = "\033[35m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

USAGE = "usage: python -m aegrail.verify <audit.jsonl> [--trail] [--no-color]"


def main(argv: "list[str] | None" = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    flags = {a for a in argv if a.startswith("-")}
    paths = [a for a in argv if not a.startswith("-")]

    if not paths or flags - {"--trail", "--no-color", "-t"}:
        print(USAGE, file=sys.stderr)
        return 2

    if "--no-color" in flags or not sys.stdout.isatty():
        _decolour()

    path = paths[0]
    try:
        with open(path, "r", encoding="utf-8") as fh:
            events = [json.loads(line) for line in fh if line.strip()]
    except FileNotFoundError:
        print(f"{RED}no such file: {path}{RESET}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"{RED}malformed JSONL at line {exc.lineno}: {exc.msg}{RESET}", file=sys.stderr)
        return 1

    ok, msg = AuditSink.verify(events)

    print(f"\n{BOLD}aegrail audit verification{RESET}")
    print(f"{DIM}  file    {path}{RESET}")
    print(f"{DIM}  events  {len(events)}{RESET}")
    if events:
        print(f"{DIM}  window  {events[0].get('kind')} → {events[-1].get('kind')}{RESET}")

    if not ok:
        print(f"\n  {RED}{BOLD}✗ TAMPERING DETECTED{RESET}  {msg}\n")
        # The trail is still worth printing on a broken chain. Knowing
        # which events survived is most of what an incident review needs,
        # and withholding it because the record is damaged helps nobody.
        if "--trail" in flags or "-t" in flags:
            _trail(events)
        return 1

    print(f"\n  {GREEN}{BOLD}✓ CHAIN INTACT{RESET}  {msg}\n")

    if "--trail" in flags or "-t" in flags:
        _trail(events)
    else:
        _summarize(events)
        print(f"{DIM}  --trail to read what the agent actually did{RESET}\n")
    return 0


def _decolour() -> None:
    """Strip colour when piped. A log you cannot grep is a log you do not use."""
    g = globals()
    for name in ("GREEN", "RED", "YELLOW", "MAGENTA", "DIM", "BOLD", "RESET"):
        g[name] = ""


def _summarize(events: "list[dict]") -> None:
    counts: "dict[str, int]" = {}
    for e in events:
        counts[e.get("kind", "?")] = counts.get(e.get("kind", "?"), 0) + 1
    print(f"{BOLD}  event breakdown{RESET}")
    for kind, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"    {n:>4}  {kind}")
    print()


def _clock(ts: "float | None") -> str:
    if not ts:
        return "--:--:--"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return "--:--:--"


# How each kind renders: glyph, plus the NAME of a colour constant.
#
# The name, not the value: this table is built at import time, and
# --no-color rebinds the constants afterwards. Capturing the values here
# would leave stripped resets beside unstripped colours — mixed escapes,
# which is worse output than either choice on its own.
#
# Kinds absent from the table still print. An SDK newer than this file
# must not be able to make events invisible.
_MARKS = {
    "session.start":    (" ", "DIM"),
    "session.end":      (" ", "DIM"),
    "tool.executed":    ("·", None),
    "tool.denied":      ("⛔", "RED"),
    "tool.would_deny":  ("◐", "MAGENTA"),
    "tool.would_hitl":  ("◐", "MAGENTA"),
    "hitl.requested":   ("⏸", "YELLOW"),
    "hitl.approved":    ("✓", "GREEN"),
    "hitl.unavailable": ("⛔", "RED"),
    "input.flagged":    ("⚑", "MAGENTA"),
    "agent.reasoned":   ("·", "DIM"),
    "capability.violation": ("⛔", "RED"),
    "agent.halted":     ("■", "RED"),
}


def _trail(events: "list[dict]") -> None:
    """Print the decision path, in order.

    Reads top to bottom as a narrative: what the agent saw, what it made
    of it, what it tried, and what the contract did about it. The reasons
    on a denial are indented under it rather than summarised away —
    a denial that does not name the rule is one that gets argued with.
    """
    print(f"{BOLD}  what happened{RESET}\n")

    prev_seq = 0
    for e in events:
        kind = e.get("kind", "?")
        seq = int(e.get("seq", 0) or 0)

        # A gap means events are missing between two we hold. Say so
        # here rather than leaving a reader to notice the numbering.
        if prev_seq and seq > prev_seq + 1:
            n = seq - prev_seq - 1
            print(f"           {RED}⋮  {n} event{'s' if n != 1 else ''} missing "
                  f"(seq {prev_seq + 1}–{seq - 1}){RESET}")
        prev_seq = seq

        glyph, colour_name = _MARKS.get(kind, ("·", None))
        colour = globals().get(colour_name, "") if colour_name else ""
        when = _clock(e.get("ts"))
        line = _describe(e, kind)
        print(f"  {DIM}{when}{RESET}  {colour}{glyph} {line}{RESET}")

        for reason in e.get("reasons", []) or []:
            print(f"              {DIM}└ {reason}{RESET}")

    print()


def _describe(e: dict, kind: str) -> str:
    tool = e.get("tool", "")

    if kind == "agent.reasoned":
        step = e.get("step") or "note"
        return f"[{step}] {e.get('text', '')}"

    if kind == "input.flagged":
        bits = [e.get("summary", "")]
        if e.get("redacted"):
            bits.append("redacted before the model saw it")
        return "input flagged — " + ", ".join(b for b in bits if b)

    if kind == "hitl.approved":
        who = e.get("decided_by") or "an unrecorded reviewer"
        via = e.get("decided_via")
        return f"{tool}() approved by {who}" + (f" via {via}" if via else "")

    if kind == "hitl.requested":
        return f"{tool}() held for a human"

    if kind in ("tool.would_deny", "tool.would_hitl"):
        verb = "denied" if kind.endswith("deny") else "held"
        return f"{tool}() would have been {verb} — shadow mode, the call ran"

    if kind == "tool.denied":
        return f"{tool}() DENIED"

    if kind == "tool.executed":
        return f"{tool}()"

    if kind == "session.start":
        ident = e.get("identity", "")
        mode = e.get("mode", "")
        src = e.get("capability_source", "")
        tail = " · ".join(x for x in (mode, src) if x)
        return f"session start — {ident}" + (f" ({tail})" if tail else "")

    return kind


if __name__ == "__main__":
    raise SystemExit(main())
