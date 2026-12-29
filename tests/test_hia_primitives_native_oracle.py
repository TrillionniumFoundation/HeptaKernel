#!/usr/bin/env python3
"""Data-only loader admission regressions for an existing GCC oracle library."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_primitives_native as native


class OracleLibraryTests(unittest.TestCase):
    library = None
    exports = ()
    admissions = 0
    refusals = 0

    @classmethod
    def setUpClass(cls):
        if cls.library is None:
            raise unittest.SkipTest("Supply --library and at least one --export")
        cls.raw = cls.library.read_bytes()
        cls.parsed = native.elf(cls.raw)
        cls.sections = cls.parsed["sections"]
        cls.program_at = struct.unpack_from("<Q", cls.raw, 32)[0]
        cls.program_stride, cls.program_count = struct.unpack_from("<HH", cls.raw, 54)
        cls.section_at = struct.unpack_from("<Q", cls.raw, 40)[0]
        cls.programs = [struct.unpack_from("<II6Q", cls.raw, cls.program_at + index * cls.program_stride)
                        for index in range(cls.program_count)]
        cls.loads = [index for index, program in enumerate(cls.programs) if program[0] == 1]
        cls.dynamic_program = next(index for index, program in enumerate(cls.programs) if program[0] == 2)
        cls.executable_program = next(index for index in cls.loads if cls.programs[index][1] & 1)
        cls.required_symbol = next(
            index for index in range(cls.sections[".dynsym"]["size"] // 24)
            if cls.symbol_name(cls.raw, cls.sections, index).decode() in cls.exports)

    def setUp(self):
        for target, name in (
            (native.ctypes, "CDLL"), (native.subprocess, "run"), (native.subprocess, "Popen"),
            (native, "build"), (native, "Loaded"), (native, "compile_twice"), (native, "gate_call"),
        ):
            blocker = patch.object(target, name, side_effect=AssertionError("Oracle tests executed native tools"))
            blocker.start()
            self.addCleanup(blocker.stop)

    @staticmethod
    def symbol_name(payload, sections, symbol_index):
        symbols, strings = sections[".dynsym"], sections[".dynstr"]
        name_offset = struct.unpack_from("<I", payload, symbols["offset"] + 24 * symbol_index)[0]
        start = strings["offset"] + name_offset
        return bytes(payload[start:payload.index(0, start)])

    @staticmethod
    def dynamic_offset(payload, sections, wanted):
        dynamic = sections[".dynamic"]
        for offset in range(dynamic["offset"], dynamic["offset"] + dynamic["size"], 16):
            tag = struct.unpack_from("<q", payload, offset)[0]
            if tag == wanted:
                return offset
            if tag == 0:
                break
        raise AssertionError("Fixture dynamic tag missing: " + str(wanted))

    def inspect(self, payload, exports=None):
        def read_bytes(path):
            self.assertEqual(path, self.library)
            return bytes(payload)
        with patch.object(Path, "read_bytes", read_bytes):
            return native.inspect_oracle_library(self.library, self.exports if exports is None else exports)

    def accept(self, payload):
        parsed = self.inspect(payload)
        self.assertEqual(parsed, native.elf(bytes(payload)))
        type(self).admissions += 1
        return parsed

    def reject(self, payload, message=None, exports=None):
        if message is None:
            with self.assertRaises(ValueError):
                self.inspect(payload, exports)
        else:
            with self.assertRaisesRegex(ValueError, message):
                self.inspect(payload, exports)
        type(self).refusals += 1

    def changed(self, offset, format_string, value, payload=None):
        changed = bytearray(self.raw if payload is None else payload)
        struct.pack_into(format_string, changed, offset, value)
        return changed

    def change_dynamic(self, tag, value, payload=None):
        payload = self.raw if payload is None else payload
        sections = native.elf(bytes(payload))["sections"]
        return self.changed(self.dynamic_offset(payload, sections, tag) + 8, "<Q", value, payload)

    def section_field(self, name, field, value, format_string="<Q"):
        return self.changed(self.section_at + self.sections[name]["index"] * 64 + field, format_string, value)

    def sysv_fixture(self, both=False):
        if ".gnu.hash" not in self.sections or ".comment" not in self.sections:
            self.skipTest("Hash fixture needs GCC GNU-hash and comment sections")
        payload = bytearray(self.raw)
        symbol_count = self.sections[".dynsym"]["size"] // 24
        bucket_count = 7
        buckets = [0] * bucket_count
        chains = [0] * symbol_count
        for symbol_index in range(1, symbol_count):
            encoded = self.symbol_name(payload, self.sections, symbol_index)
            number = 0
            for octet in encoded:
                shifted = ((number << 4) + octet) & 0xffffffff
                number = (shifted ^ ((shifted & 0xf0000000) >> 24)) & 0x0fffffff
            bucket_index = number % bucket_count
            chains[symbol_index] = buckets[bucket_index]
            buckets[bucket_index] = symbol_index
        table = struct.pack("<II", bucket_count, symbol_count)
        table += struct.pack("<" + str(bucket_count + symbol_count) + "I", *buckets, *chains)
        load_index = self.loads[0]
        load = self.programs[load_index]
        table_offset = (load[2] + load[5] + 7) // 8 * 8
        table_address = load[3] + table_offset - load[2]
        table_end = table_offset + len(table)
        next_offset = min(program[2] for program in self.programs if program[0] == 1 and program[2] > load[2])
        self.assertLessEqual(table_end, next_offset)
        for section in self.sections.values():
            if section["type"] != 8 and section["size"]:
                self.assertFalse(section["offset"] < table_end and
                                 table_offset < section["offset"] + section["size"])
        payload[table_offset:table_end] = table
        load_header = self.program_at + load_index * self.program_stride
        struct.pack_into("<QQ", payload, load_header + 32, table_end - load[2], table_end - load[2])
        hash_section = self.sections[".comment"] if both else self.sections[".gnu.hash"]
        gnu_header = self.section_at + self.sections[".gnu.hash"]["index"] * 64
        name_offset = struct.unpack_from("<I", payload, gnu_header)[0] + 4
        struct.pack_into("<IIQQQQIIQQ", payload, self.section_at + hash_section["index"] * 64,
                         name_offset, 5, 2, table_address, table_offset, len(table),
                         self.sections[".dynsym"]["index"], 0, 4, 4)
        dynamic_tag = 16 if both else 0x6ffffef5
        dynamic_offset = self.dynamic_offset(payload, self.sections, dynamic_tag)
        struct.pack_into("<qQ", payload, dynamic_offset, 4, table_address)
        return payload

    def test_actual_library_preserves_parsed_shape(self):
        self.accept(self.raw)

    def test_invalid_expected_exports(self):
        for exports in ([], [self.exports[0], self.exports[0]], [""], ["bad\0name"]):
            with self.subTest(exports=exports):
                self.reject(self.raw, "Invalid oracle export set", exports)

    def test_wrong_elf_identity(self):
        for offset, format_string, value in ((0, "<I", 0), (4, "<B", 1), (5, "<B", 2),
                                              (16, "<H", 1), (18, "<H", 3), (20, "<I", 0)):
            with self.subTest(offset=offset):
                self.reject(self.changed(offset, format_string, value))

    def test_header_dimensions_and_bounds(self):
        for offset, format_string, value in ((52, "<H", 0), (54, "<H", 0), (56, "<H", 0),
                                              (56, "<H", 65535), (58, "<H", 0), (60, "<H", 0),
                                              (60, "<H", 65535), (62, "<H", 65535),
                                              (32, "<Q", len(self.raw)), (40, "<Q", len(self.raw))):
            with self.subTest(offset=offset, value=value):
                self.reject(self.changed(offset, format_string, value))

    def test_truncated_image(self):
        for size in (0, 63, self.section_at + 63, len(self.raw) - 1):
            with self.subTest(size=size):
                self.reject(self.raw[:size])

    def test_section_bounds_names_and_entries(self):
        for payload in (
            self.section_field(".dynsym", 24, len(self.raw)),
            self.section_field(".dynsym", 32, len(self.raw)),
            self.section_field(".dynsym", 56, 8),
            self.section_field(".dynsym", 40, 65535, "<I"),
            self.section_field(".dynsym", 48, 3),
            self.section_field(".dynsym", 0, 0xffffffff, "<I"),
            self.section_field(".dynstr", 0,
                               struct.unpack_from("<I", self.raw,
                                                  self.section_at + self.sections[".dynsym"]["index"] * 64)[0], "<I"),
        ):
            with self.subTest():
                self.reject(payload)

    def test_no_executable_load_segment(self):
        payload = bytearray(self.raw)
        for index in self.loads:
            offset = self.program_at + index * self.program_stride + 4
            flags = struct.unpack_from("<I", payload, offset)[0]
            struct.pack_into("<I", payload, offset, flags & ~1)
        self.reject(payload, "load permissions")

    def test_load_bounds_alignment_and_file_mapping(self):
        header = self.program_at + self.executable_program * self.program_stride
        load = self.programs[self.executable_program]
        for field, value in ((8, load[2] + 1), (32, load[6] + 1), (40, 0),
                             (48, 3), (16, (1 << 64) - 4096)):
            with self.subTest(field=field):
                self.reject(self.changed(header + field, "<Q", value))
        payload = self.changed(header + 8, "<Q", load[2] + 4096)
        self.reject(payload, "file/VA mapping")

    def test_overlapping_load_pages(self):
        header = self.program_at + self.loads[1] * self.program_stride
        first = self.programs[self.loads[0]]
        self.reject(self.changed(header + 16, "<Q", first[3]), "Overlapping")

    def test_missing_and_duplicate_dynamic_segment(self):
        header = self.program_at + self.dynamic_program * self.program_stride
        self.reject(self.changed(header, "<I", 0), "one PT_DYNAMIC")
        payload = bytearray(self.raw)
        spare = next(index for index, program in enumerate(self.programs) if program[0] not in (1, 2))
        offset = self.program_at + spare * self.program_stride
        payload[offset:offset + self.program_stride] = payload[header:header + self.program_stride]
        self.reject(payload, "one PT_DYNAMIC")

    def test_dynamic_segment_disagrees_with_section(self):
        header = self.program_at + self.dynamic_program * self.program_stride
        dynamic = self.programs[self.dynamic_program]
        for field, value in ((8, dynamic[2] + 8), (16, dynamic[3] + 4096),
                             (32, dynamic[5] - 16), (40, dynamic[6] + 16)):
            with self.subTest(field=field):
                self.reject(self.changed(header + field, "<Q", value), "PT_DYNAMIC")

    def test_dynamic_section_is_not_readable(self):
        dynamic_address = self.sections[".dynamic"]["address"]
        index = next(index for index in self.loads
                     if self.programs[index][3] <= dynamic_address <
                     self.programs[index][3] + self.programs[index][5])
        header = self.program_at + index * self.program_stride
        self.reject(self.changed(header + 4, "<I", self.programs[index][1] & ~4), "load permissions")

    def test_disconnected_runtime_symbol_and_string_tables(self):
        for tag, value in ((6, 0), (5, 0), (11, 8), (10, 0),
                           (6, self.sections[".dynsym"]["address"] + 24),
                           (5, self.sections[".dynstr"]["address"] + 1)):
            with self.subTest(tag=tag, value=value):
                self.reject(self.change_dynamic(tag, value), "runtime symbol/string")

    def test_missing_and_duplicate_runtime_tags(self):
        offset = self.dynamic_offset(self.raw, self.sections, 6)
        self.reject(self.changed(offset, "<q", 21), "Missing or duplicate")
        payload = bytearray(self.raw)
        spare = self.dynamic_offset(payload, self.sections, 16)
        struct.pack_into("<qQ", payload, spare, 6, self.sections[".dynsym"]["address"])
        self.reject(payload, "Missing or duplicate")

    def test_unterminated_dynamic_table(self):
        payload = bytearray(self.raw)
        dynamic = self.sections[".dynamic"]
        for offset in range(dynamic["offset"], dynamic["offset"] + dynamic["size"], 16):
            if struct.unpack_from("<q", payload, offset)[0] == 0:
                struct.pack_into("<qQ", payload, offset, 21, 0)
        self.reject(payload, "Unterminated oracle dynamic")

    def test_dynamic_data_after_terminator(self):
        payload = bytearray(self.raw)
        offset = self.dynamic_offset(payload, self.sections, 6)
        struct.pack_into("<qQ", payload, offset, 0, 0)
        self.reject(payload, "follows terminator")

    def test_bad_symbol_string_links(self):
        for payload in (
            self.section_field(".dynsym", 40, 0, "<I"),
            self.section_field(".dynamic", 40, 0, "<I"),
            self.changed(self.sections[".dynstr"]["offset"], "<B", 65),
            self.changed(self.sections[".dynstr"]["offset"] + self.sections[".dynstr"]["size"] - 1, "<B", 65),
        ):
            with self.subTest():
                self.reject(payload)

    def test_export_must_be_defined_global_visible_function(self):
        offset = self.sections[".dynsym"]["offset"] + 24 * self.required_symbol
        for field, format_string, value in ((4, "<B", 17), (4, "<B", 2), (5, "<B", 2),
                                              (6, "<H", 0), (16, "<Q", 0)):
            with self.subTest(field=field, value=value):
                self.reject(self.changed(offset + field, format_string, value), "defined callable")

    def test_export_address_and_extent(self):
        offset = self.sections[".dynsym"]["offset"] + 24 * self.required_symbol
        text_section = self.sections[".text"]
        for field, value in ((8, text_section["address"] - 1),
                             (8, text_section["address"] + text_section["size"]),
                             (16, (1 << 64) - 1)):
            with self.subTest(field=field):
                self.reject(self.changed(offset + field, "<Q", value), "defined callable")

    def test_symbol_names_and_null_entry(self):
        offset = self.sections[".dynsym"]["offset"] + 24 * self.required_symbol
        self.reject(self.changed(offset, "<I", self.sections[".dynstr"]["size"]), "name escapes")
        self.reject(self.changed(self.sections[".dynsym"]["offset"], "<I", 1), "null entry")

    def test_duplicate_required_export(self):
        payload = bytearray(self.raw)
        symbols = self.sections[".dynsym"]
        source = symbols["offset"] + 24 * self.required_symbol
        target_index = 1 if self.required_symbol != 1 else symbols["size"] // 24 - 1
        if target_index == self.required_symbol:
            self.skipTest("Fixture needs another non-null symbol")
        target = symbols["offset"] + 24 * target_index
        payload[target:target + 24] = payload[source:source + 24]
        self.reject(payload, "Duplicate oracle dynamic export")

    def test_no_runtime_hash_table(self):
        payload = bytearray(self.raw)
        for tag in (4, 0x6ffffef5):
            try:
                offset = self.dynamic_offset(payload, self.sections, tag)
            except AssertionError:
                continue
            struct.pack_into("<q", payload, offset, 21)
        self.reject(payload, "no runtime symbol hash")

    def test_disconnected_gnu_hash(self):
        if ".gnu.hash" not in self.sections:
            self.skipTest("GNU hash absent")
        self.reject(self.change_dynamic(0x6ffffef5, 0), "GNU hash link")
        self.reject(self.section_field(".gnu.hash", 40, 0, "<I"), "GNU hash link")

    def test_gnu_hash_dimensions(self):
        if ".gnu.hash" not in self.sections:
            self.skipTest("GNU hash absent")
        offset = self.sections[".gnu.hash"]["offset"]
        for field, value in ((0, 0), (4, 0xffffffff), (8, 0), (8, 3), (12, 32)):
            with self.subTest(field=field, value=value):
                self.reject(self.changed(offset + field, "<I", value), "GNU hash dimensions")

    def test_gnu_bloom_bucket_and_chain_lookup(self):
        if ".gnu.hash" not in self.sections:
            self.skipTest("GNU hash absent")
        hashes = self.sections[".gnu.hash"]
        bucket_count, first_symbol, bloom_count, bloom_shift = struct.unpack_from("<4I", hashes["data"])
        bucket_offset = hashes["offset"] + 16 + 8 * bloom_count
        chain_offset = bucket_offset + 4 * bucket_count
        payload = bytearray(self.raw)
        payload[hashes["offset"] + 16:bucket_offset] = bytes(8 * bloom_count)
        self.reject(payload, "GNU hash content")
        payload = bytearray(self.raw)
        payload[bucket_offset:chain_offset] = bytes(4 * bucket_count)
        self.reject(payload, "Disconnected oracle GNU")
        self.reject(self.changed(bucket_offset, "<I", 0xffffffff), "GNU hash chain")
        chain = struct.unpack_from("<I", self.raw, chain_offset)[0]
        self.reject(self.changed(chain_offset, "<I", chain ^ 2), "GNU hash content")
        last_offset = hashes["offset"] + hashes["size"] - 4
        last_chain = struct.unpack_from("<I", self.raw, last_offset)[0]
        self.reject(self.changed(last_offset, "<I", last_chain & ~1), "GNU hash chain")

    def test_sysv_only_library(self):
        self.accept(self.sysv_fixture())

    def test_gnu_and_sysv_library(self):
        self.accept(self.sysv_fixture(both=True))

    def test_disconnected_sysv_hash(self):
        payload = self.sysv_fixture()
        self.reject(self.change_dynamic(4, 0, payload), "SYSV hash link")

    def test_sysv_hash_dimensions_and_indices(self):
        payload = self.sysv_fixture()
        hashes = native.elf(bytes(payload))["sections"][".hash"]
        for field, value in ((0, 0), (4, 0xffffffff), (8, 0xffffffff)):
            with self.subTest(field=field):
                self.reject(self.changed(hashes["offset"] + field, "<I", value, payload), "SYSV hash")

    def test_sysv_hash_cycle_and_missing_export(self):
        payload = self.sysv_fixture()
        hashes = native.elf(bytes(payload))["sections"][".hash"]
        bucket_count, chain_count = struct.unpack_from("<II", hashes["data"])
        chain_offset = hashes["offset"] + 8 + 4 * bucket_count + 4 * self.required_symbol
        self.reject(self.changed(chain_offset, "<I", self.required_symbol, payload), "Cyclic")
        payload[hashes["offset"] + 8:hashes["offset"] + 8 + 4 * bucket_count] = bytes(4 * bucket_count)
        self.reject(payload, "SYSV lookup misses")

    def test_both_hash_tables_must_admit_exports(self):
        payload = self.sysv_fixture(both=True)
        self.reject(self.change_dynamic(4, 0, payload), "SYSV hash link")
        self.reject(self.change_dynamic(0x6ffffef5, 0, payload), "GNU hash link")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--export", dest="exports", action="append", required=True)
    arguments = parser.parse_args()
    OracleLibraryTests.library = arguments.library.resolve()
    OracleLibraryTests.exports = tuple(arguments.exports)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(OracleLibraryTests))
    print(json.dumps(dict(status="PASS" if result.wasSuccessful() else "FAIL",
                          tests=result.testsRun, successful_admissions=OracleLibraryTests.admissions,
                          rejected_inputs=OracleLibraryTests.refusals, skipped=len(result.skipped),
                          library=str(OracleLibraryTests.library), exports=OracleLibraryTests.exports,
                          new_subject_calls=0, new_subject_compiles=0, new_library_loads=0),
                     sort_keys=True))
    raise SystemExit(not result.wasSuccessful())


if __name__ == "__main__":
    main()
