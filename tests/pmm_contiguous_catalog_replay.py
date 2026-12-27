#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the frozen PMM catalog and stateful sequences from saved bytes."""
from __future__ import annotations
import gzip
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved PMM verification requires assertions")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_pmm_contiguous as legacy


def expected_record(index, name, request, reply, state):
    status, after_reply, after_state = legacy.oracle(request, reply, state)
    guards = [(bytes([pattern]) * (2 * legacy.GUARD)).hex()
              for pattern in (0xC3, 0xA5, 0xB7)]
    return dict(index=index, name=name, status=status, expected_status=status,
                request=request.hex(), reply_before=reply.hex(),
                state_before=state.hex(), request_after=request.hex(),
                reply_after=after_reply.hex(), state_after=after_state.hex(),
                guards_ok=True, guards_before=guards, guards_after=guards,
                **{"pass": True})


class CatalogReplay:
    def __init__(self, records):
        self.records = iter(records)
        self.calls = 0
        self.statuses = {str(i): 0 for i in range(8)}
        self.checked_bytes = 0
        self.checked_guard_bytes = 0

    def check(self, name, request, state, reply=bytes([0x5A]) * 24):
        line = next(self.records, None)
        assert line is not None, ("Missing PMM catalog call", self.calls, name)
        observed = json.loads(line)
        expected = expected_record(self.calls, name, request, reply, state)
        assert observed == expected, ("PMM catalog or outcome differs", self.calls, name)
        self.calls += 1
        self.statuses[str(expected["status"])] += 1
        self.checked_bytes += len(request) + len(reply) + len(state)
        self.checked_guard_bytes += 6 * legacy.GUARD
        # Actual saved postimages drive the next stateful request after the
        # independent whole-list oracle has accepted them.
        return bytes.fromhex(observed["reply_after"]), bytes.fromhex(observed["state_after"])

    def finish(self):
        assert next(self.records, None) is None, "Unexpected extra PMM catalog call"
        return dict(status="PASS", native_calls=self.calls, statuses=self.statuses,
                    whole_root_bytes=self.checked_bytes,
                    guard_bytes=self.checked_guard_bytes)


def replay_records(records):
    subject = CatalogReplay(records)
    legacy.campaign(subject)
    return subject.finish()


def replay_trace(path):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        return replay_records(stream)
