#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Content-change controls for call-binding ELF parse reuse; no code execution."""
from __future__ import annotations
import ast
import hashlib
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools/build_disk_init_runtime.py"


def load_function(source, filesystem, decoder, calls):
    tree = ast.parse(source)
    selected = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name == "call_binding"]
    assert len(selected) == 1
    scope = dict(Path=filesystem, elf=decoder, CALLS=calls, struct=struct,
                 sha=lambda raw: hashlib.sha256(raw).hexdigest())
    module = ast.Module(body=selected, type_ignores=[])
    exec(compile(module, str(SOURCE), "exec"), scope)
    return scope["call_binding"]


class Images:
    def __init__(self, contents, updates=None, failures=None):
        self.contents = dict(contents)
        self.updates = updates or {}
        self.failures = failures or {}
        self.reads = []
        self.per_path = {name: 0 for name in contents}
        self.parses = []

    def path(self, name):
        owner = self

        class Handle:
            def read_bytes(self):
                owner.per_path[name] += 1
                count = owner.per_path[name]
                if (name, count) in owner.updates:
                    owner.contents[name] = owner.updates[name, count]
                owner.reads.append(name)
                if (name, count) in owner.failures:
                    raise owner.failures[name, count]
                # A fresh object with identical content must still reuse parse.
                return bytes(bytearray(owner.contents[name]))

        return Handle()

    def decode(self, raw):
        self.parses.append(hashlib.sha256(raw).hexdigest())
        base = struct.unpack_from("<Q", raw, 1)[0]
        return {"sections": {".text": {"address": base, "data": raw[9:]}}}


class CallBindingParseReuseTests(unittest.TestCase):
    def setUp(self):
        self.source = SOURCE.read_bytes()
        self.calls = {f"call{i}": f"target{i}" for i in range(25)}
        self.symbols = {}
        text = bytearray(b"\x90" * 208)
        for index, (name, target) in enumerate(self.calls.items()):
            site = 0x100000 + index * 8
            end = site + 5
            destination = 0x110000 + index * 16
            self.symbols.update({name + "_call_site": site,
                                 name + "_call_return": end, target: destination})
            text[index * 8:index * 8 + 5] = b"\xe8" + struct.pack("<i", destination - end)
        self.left = b"L" + struct.pack("<Q", 0x100000) + bytes(text)
        # Different section offset and raw format expose cross-image mixups.
        self.right = b"R" + struct.pack("<Q", 0x0ffff0) + b"\x90" * 16 + bytes(text)

    def invoke(self, images, symbols=None):
        function = load_function(self.source, images.path, images.decode, self.calls)
        result = function("left", "right", self.symbols if symbols is None else symbols)
        return function, result

    def changed(self, raw, index, kind):
        base = struct.unpack_from("<Q", raw, 1)[0]
        at = 9 + self.symbols[f"call{index}_call_site"] - base
        changed = bytearray(raw)
        if kind == "opcode":
            changed[at] = 0xe9
        elif kind == "target":
            changed[at + 1] ^= 1
        elif kind == "short":
            del changed[at + 4:]
        else:
            raise AssertionError(kind)
        return bytes(changed)

    def test_all_25_calls_keep_50_reads_and_only_two_parses(self):
        images = Images(dict(left=self.left, right=self.right))
        _, result = self.invoke(images)
        self.assertEqual(list(result), list(self.calls))
        self.assertEqual(images.reads, ["left", "right"] * 25)
        self.assertEqual(len(images.parses), 2)
        for name, row in result.items():
            self.assertEqual(row["target"], self.symbols[self.calls[name]])
            self.assertEqual(row["return_site"], row["call_site"] + 5)
            self.assertEqual(row["bytes_hex"][:2], "e8")

    def test_each_original_call_predicate_rejects_at_each_site(self):
        for index, name in enumerate(self.calls):
            changed_symbols = dict(self.symbols)
            changed_symbols[name + "_call_return"] += 1
            images = Images(dict(left=self.left, right=self.right))
            with self.subTest(index=index, kind="return"), self.assertRaises(AssertionError):
                self.invoke(images, changed_symbols)
            self.assertEqual(len(images.reads), 2 * index)
            for side, original in (("left", self.left), ("right", self.right)):
                for kind in ("opcode", "target", "short"):
                    contents = dict(left=self.left, right=self.right)
                    contents[side] = self.changed(original, index, kind)
                    images = Images(contents)
                    with self.subTest(index=index, side=side, kind=kind), self.assertRaises(AssertionError):
                        self.invoke(images)
                    self.assertEqual(len(images.reads), 2 * index + (1 if side == "left" else 2))

    def test_changed_valid_bytes_are_reparsed_during_one_call(self):
        for side, original in (("left", self.left), ("right", self.right)):
            changed = bytes([original[0] ^ 1]) + original[1:]
            images = Images(dict(left=self.left, right=self.right), {(side, 2): changed})
            with self.subTest(side=side):
                _, result = self.invoke(images)
                self.assertEqual(len(result), 25)
                self.assertEqual(images.reads, ["left", "right"] * 25)
                self.assertEqual(len(images.parses), 3)

    def test_changed_call_bytes_are_not_hidden_by_earlier_parse(self):
        for side, original in (("left", self.left), ("right", self.right)):
            changed = self.changed(original, 1, "target")
            images = Images(dict(left=self.left, right=self.right), {(side, 2): changed})
            with self.subTest(side=side), self.assertRaises(AssertionError):
                self.invoke(images)
            self.assertEqual(images.reads, (["left", "right"] * 2)[:3 if side == "left" else 4])
            self.assertEqual(len(images.parses), 3)

    def test_cache_does_not_survive_an_invocation(self):
        images = Images(dict(left=self.left, right=self.right))
        function, _ = self.invoke(images)
        images.contents["left"] = self.changed(self.left, 0, "opcode")
        with self.assertRaises(AssertionError):
            function("left", "right", self.symbols)
        self.assertEqual(len(images.parses), 3)
        self.assertEqual(len(images.reads), 51)

    def test_read_failure_after_a_cached_parse_still_propagates(self):
        for side in ("left", "right"):
            failure = OSError("scripted second-read failure")
            images = Images(dict(left=self.left, right=self.right),
                            failures={(side, 2): failure})
            with self.subTest(side=side), self.assertRaises(OSError) as caught:
                self.invoke(images)
            self.assertIs(caught.exception, failure)
            self.assertEqual(images.reads, (["left", "right"] * 2)[:3 if side == "left" else 4])
            self.assertEqual(len(images.parses), 2)

    def test_same_path_in_both_arguments_keeps_two_reads_and_slots(self):
        images = Images(dict(shared=self.left))
        function = load_function(self.source, images.path, images.decode, self.calls)
        result = function("shared", "shared", self.symbols)
        self.assertEqual(len(result), 25)
        self.assertEqual(images.reads, ["shared"] * 50)
        self.assertEqual(len(images.parses), 2)

    def test_second_image_is_independently_checked(self):
        images = Images(dict(left=self.left,
                             right=self.changed(self.right, 0, "target")))
        with self.assertRaises(AssertionError):
            self.invoke(images)
        self.assertEqual(images.reads, ["left", "right"])
        self.assertEqual(len(images.parses), 2)


if __name__ == "__main__":
    unittest.main()
