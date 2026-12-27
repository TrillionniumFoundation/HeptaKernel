#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check deterministic cases, full-state invariants and exact source generation."""
from __future__ import annotations
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_list_partition_v1_cases as model
import author_linux_list_partition_v1 as author


def valid_ring_partition(payload):
    """Read each complete cycle independently from the sequence serializer."""
    count = len(payload) // 16
    visited = set()
    for start in range(count):
        if start in visited:
            continue
        current = start
        cycle = set()
        while current not in cycle:
            assert current not in visited and 0 <= current < count
            cycle.add(current)
            next_at, prev_at = struct.unpack_from("<QQ", payload, current * 16)
            assert next_at % 16 == prev_at % 16 == 0
            assert next_at < len(payload) and prev_at < len(payload)
            assert struct.unpack_from("<Q", payload, next_at + 8)[0] == current * 16
            assert struct.unpack_from("<Q", payload, prev_at)[0] == current * 16
            current = next_at // 16
        assert current == start
        visited.update(cycle)
    assert len(visited) == count


class PartitionListCases(unittest.TestCase):
    def test_source_and_abi(self):
        self.assertEqual(author.source().encode(), (ROOT / "src/linux_list_partition_v1.hepta").read_bytes())
        abi = json.loads((ROOT / "compatibility/native-linux-list-partition-v1-abi.json").read_bytes())
        self.assertEqual(set(abi["exports"]), set(model.EXPORTS.values()))
        self.assertEqual(abi["arena"]["maximum_bytes"], 65536)
        self.assertTrue(abi["failure_preserves_entire_arena"])
        self.assertFalse(abi["concurrency_qualified"])
        self.assertTrue(abi["complete_source_ring_validation"])
        self.assertEqual(abi["maximum_source_ring_visits"], 4096)

    def test_corpus_and_retained_histories(self):
        previous = {}
        counts = {}
        for index, item in enumerate(model.cases()):
            key = item["group"].split("/")[0]
            counts[key] = counts.get(key, 0) + 1
            record = model.expected_record(index, item)
            self.assertEqual(len(bytes.fromhex(record["before"])), len(bytes.fromhex(record["after"])))
            self.assertEqual(len(item["args"]), model.OPS[item["op"]])
            if item["result"] == model.INVALID:
                self.assertEqual(item["before"], item["after"])
            else:
                valid_ring_partition(bytes.fromhex(item["before"]))
                valid_ring_partition(bytes.fromhex(item["after"]))
            if item["group"].startswith("history/"):
                if item["group"] in previous:
                    self.assertEqual(previous[item["group"]], item["before"])
                previous[item["group"]] = item["after"]
        self.assertEqual(counts["history"], 8 * 4 * 64)
        self.assertEqual(len(previous), 32)
        for group in ("prefix", "rotation", "exhaustive-cut", "exhaustive-rotation",
                      "maximum-cut", "maximum-rotation", "source-corrupt",
                      "destination-corrupt", "missing-entry", "corrupt-after-target"):
            self.assertGreater(counts[group], 0)
        self.assertEqual(counts["invalid-offset"], 5 * len(model.BAD_OFFSETS))
        self.assertEqual(counts["invalid-length"], 2 * len(model.BAD_LENGTHS))


if __name__ == "__main__":
    unittest.main()
