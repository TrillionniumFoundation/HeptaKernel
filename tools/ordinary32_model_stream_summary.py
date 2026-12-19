#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded HIAFCASE observations of model expectations; no native transport."""
from __future__ import annotations
import hashlib
import struct

ROOT_BYTES = (160, 4096, 13712)
MAX_CASES = 8192
MAX_ROOT_BYTES = 384 << 20
MAX_WIRE_BYTES = 400 << 20
HEADER_BYTES = 120
BASE_COUNTERS = ("ordinary_calls", "shape_refusals", "frame_refusals",
                 "identity_calls", "exit_calls", "cleanup_refusals", "stopped_refusals")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def count(value, message):
    need(type(value) is int and 0 <= value <= MAX_CASES, message)
    return value


class SummaryStream:
    """One complete expected record per write; no case-root archive is retained."""

    def __init__(self):
        self.cases = 0
        self.root_bytes = 0
        self.wire_bytes = 0
        self.labels = set()
        self.digest = hashlib.sha256()
        self.statuses = {}
        self.sealed = False

    def write(self, payload):
        need(not self.sealed, "model stream already finalized")
        need(type(payload) is bytes, "immutable complete model record")
        need(HEADER_BYTES < len(payload) <= HEADER_BYTES + 256 + 2 * sum(ROOT_BYTES),
             "bounded complete model record length")
        need(payload[:8] == b"HIAFCASE", "exact model record magic")
        version, index, label_bytes, status, one, two, three, roots = struct.unpack_from("<8Q", payload, 8)
        need(version == 1 and index == self.cases and self.cases < MAX_CASES,
             "one contiguous finite model case index")
        need(1 <= label_bytes <= 256 and status < 1 << 32 and roots == 6,
             "bounded label and u32 bridge status, six roots")
        need(all(length <= ROOT_BYTES[i] + 1 for i, length in enumerate((one, two, three))),
             "preserved logical shape-refusal extent")
        extents = struct.unpack_from("<6Q", payload, 72)
        need(extents == ROOT_BYTES + ROOT_BYTES, "six complete physical roots")
        need(len(payload) == HEADER_BYTES + label_bytes + sum(extents), "exact whole-record EOF")
        encoded = payload[HEADER_BYTES:HEADER_BYTES + label_bytes]
        label = encoded.decode("utf-8", "strict")
        need(label.encode("utf-8") == encoded and "\0" not in label and label not in self.labels,
             "unique canonical complete label")
        next_roots = self.root_bytes + sum(extents)
        next_wire = self.wire_bytes + len(payload)
        need(next_roots <= MAX_ROOT_BYTES and next_wire <= MAX_WIRE_BYTES, "whole model-stream budgets")
        self.digest.update(payload)
        self.labels.add(label)
        self.cases += 1
        self.root_bytes = next_roots
        self.wire_bytes = next_wire
        self.statuses[str(status)] = self.statuses.get(str(status), 0) + 1
        return len(payload)

    def finish(self, emitter_report):
        need(not self.sealed, "one model stream terminal")
        self.sealed = True
        need(type(emitter_report) is dict and
             emitter_report.get("schema") == "heptakernel.ordinary32-preserved-model-stream.v1" and
             emitter_report.get("status") == "MODEL_ONLY_EXPECTATIONS", "original emitter terminal")
        need(type(emitter_report.get("cases")) is int and emitter_report["cases"] == self.cases and
             emitter_report.get("expected_before_after_root_bytes") == self.root_bytes and
             emitter_report.get("wire_bytes") == self.wire_bytes and
             emitter_report.get("wire_sha256") == self.digest.hexdigest(),
             "independent complete stream agrees with emitter counters and digest")
        need(self.root_bytes == 2 * sum(ROOT_BYTES) * self.cases and len(self.labels) == self.cases and
             sum(self.statuses.values()) == self.cases, "whole root/case/status accounting")
        counters = emitter_report.get("model_counters")
        need(type(counters) is dict, "original model counters")
        accounted = sum(count(counters.get(name), "base model counter " + name) for name in BASE_COUNTERS)
        accounted += count(counters.get("fstat_calls"), "fstat model count")
        for name in ("path_stat", "newfstatat"):
            need(type(counters.get(name)) is dict, "metadata model counter group")
            accounted += count(counters[name].get("bridge_calls"), name + " bridge model count")
        need(accounted == self.cases and self.cases > 0, "every case belongs to one preserved case family")
        for name in ("native_results_used_as_expectations", "emitter_loads_native_image",
                     "native_execution_observed", "real_VFS_32_objects_qualified", "runtime_qualified"):
            need(emitter_report.get(name) is False, "model-only scope " + name)
        need(emitter_report.get("full_linux_acceptance") == "HOLD", "kernel qualification remains separate")
        return {
            "schema": "heptakernel.ordinary32-model-stream-summary.v1",
            "status": "COMPLETE_MODEL_EXPECTATION_STREAM_ONLY",
            "cases": self.cases, "wire_bytes": self.wire_bytes,
            "expected_before_after_root_bytes": self.root_bytes,
            "wire_sha256": self.digest.hexdigest(), "bridge_status_counts": dict(self.statuses),
            "max_cases": MAX_CASES, "max_root_bytes": MAX_ROOT_BYTES,
            "max_wire_bytes": MAX_WIRE_BYTES, "whole_case_bytes_hashed": True,
            "case_root_archives_written": 0, "native_calls": 0, "gate_calls": 0,
            "guest_calls": 0, "native_qualified": False, "runtime_qualified": False,
            "scope": "Model expectations and complete-format accounting; native graph behavior is unobserved.",
        }
