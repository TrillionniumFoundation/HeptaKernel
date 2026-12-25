#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Frozen ordered WeightAnd corpus; no semantic model, HIA, or VM imports."""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = (
    ("native_linux_bitmap_weight_and32_v1", 32, "weight_and", True),
    ("native_linux_bitmap_weight_and64_v1", 64, "weight_and", True),
)
CORPUS = "tests/fixtures/linux_bitmap_weight_and_v1/semantic-corpus.json"
CORPUS_IDENTITY = {"bytes":215219,"sha256":"89a6d656bb5541747dec8435e5a79c406fae83f7163ddcb219a248aeb2fa4f6d","git_blob":"65b4ea0a9c00ec8b0a6b4a63c1e333b834dd9571"}


def parse_corpus(text):
    def need(condition, message):
        if not condition:
            raise ValueError(message)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def noninteger(value):
        raise ValueError("floating or non-finite JSON token")
    def decimal(value):
        need(type(value) is str and re.fullmatch(r"0|[1-9][0-9]*", value) is not None,
             "canonical unsigned decimal text")
        number = int(value)
        need(0 <= number <= MASK64, "complete raw u64 range")
        return number
    need(type(text) is str, "complete corpus text")
    obj = json.loads(text, object_pairs_hook=unique, parse_float=noninteger, parse_constant=noninteger)
    need(type(obj) is dict and set(obj) == {
        "schema", "status", "raw_u64_encoding", "rows", "literal_ids",
        "case_count", "manual_literal_count"}, "complete corpus object")
    need(obj["schema"] == "heptakernel.bitmap-weight-and-small-core-corpus.v1" and
         obj["status"] == "PURE_MATH_EXPECTATIONS_NOT_HIA_EXECUTION" and
         type(obj["raw_u64_encoding"]) is str, "frozen corpus schema and expectation scope")
    need(type(obj["case_count"]) is int and obj["case_count"] == 220 and
         type(obj["manual_literal_count"]) is int and obj["manual_literal_count"] == 44,
         "exact corpus counts")
    need(type(obj["rows"]) is list and len(obj["rows"]) == 220 and
         type(obj["literal_ids"]) is list and len(obj["literal_ids"]) == 44,
         "complete ordered rows and literal ids")
    names = {entry for entry, _, _, _ in ENTRIES}
    ids = []
    for ordinal, item in enumerate(obj["rows"]):
        need(type(item) is dict and set(item) == {
            "id", "label", "entry", "data_hex", "raw_nbits", "raw_right_offset", "expected_return"},
            "exact original corpus row")
        need(type(item["id"]) is str and type(item["label"]) is str and
             item["id"] == "%06d/" % ordinal + item["label"], "original ordinal and full label")
        need(type(item["entry"]) is str and item["entry"] in names, "known corpus entry")
        raw = item["data_hex"]
        need(type(raw) is str and len(raw) % 2 == 0 and
             re.fullmatch(r"[0-9a-f]*", raw) is not None, "canonical complete capture")
        decimal(item["raw_nbits"])
        decimal(item["raw_right_offset"])
        result = decimal(item["expected_return"])
        need(result <= 32768 or result == MASK64 - 21, "count or exact refusal result")
        ids.append(item["id"])
    need(len(set(ids)) == len(ids), "unique ordinal ids")
    need(all(type(item) is str and item in ids for item in obj["literal_ids"]) and
         len(set(obj["literal_ids"])) == 44, "exact distinct literal ids")
    need([item["id"] for item in obj["rows"] if item["id"] in obj["literal_ids"]] ==
         obj["literal_ids"], "literal order follows original rows")
    return obj


def frozen_corpus():
    raw = (ROOT / CORPUS).read_bytes()
    actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
              "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}
    if actual != CORPUS_IDENTITY:
        raise ValueError("entire original corpus byte identity")
    return parse_corpus(raw.decode("ascii"))


def row(label, entry, data, count, right=None):
    arguments = (bytearray(data), count) if right is None else (bytearray(data), count, right)
    return {"label": label, "entry": entry, "arguments": arguments}


def selected_cases():
    for item in frozen_corpus()["rows"]:
        yield row(item["id"], item["entry"], bytes.fromhex(item["data_hex"]),
                  int(item["raw_nbits"]), int(item["raw_right_offset"]))


def cloned_arguments(case):
    values = case["arguments"]
    return (bytearray(values[0]),) + values[1:]
