#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transport controls, with optional controls against a real linked candidate."""
from __future__ import annotations

import argparse
import copy
import fnmatch
import json
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_device_prepare_string_v1_runtime as author
import build_disk_init_device_prepare_string_v1_runtime as candidate
import test_guest_disk_init_device_prepare_string_v1 as guest


class SourceControls(unittest.TestCase):
    def test_complete_one_call_inverse(self):
        result = author.check()
        self.assertEqual(result['assembly_changes'], 1)
        changed = author.BOOT.read_bytes()
        original = (ROOT / 'arch/x86_64/disk_init_callback_dispatch_boot.S').read_bytes()
        self.assertEqual(changed.replace(author.NEW_CALL, author.OLD_CALL, 1), original)
        self.assertEqual(changed.count(author.NEW_CALL), 1)

    def test_exact_descriptor_selection(self):
        actual = author.linker_bytes(17, 173)
        self.assertIn(b'/proc/self/fd/[1][7]"(.hia.abi)', actual)
        paths = ['/proc/self/fd/' + str(i) for i in (1, 7, 17, 173, 217)]
        self.assertEqual([p for p in paths if fnmatch.fnmatchcase(p, author.descriptor_pattern(17))],
                         ['/proc/self/fd/17'])
        for bad in (True, -1, '17'):
            with self.assertRaises(ValueError):
                author.descriptor_pattern(bad)
        with self.assertRaises(ValueError):
            author.linker_bytes(17, 17)

    def test_original_limits_and_separate_metadata(self):
        original = (ROOT / 'arch/x86_64/disk_init_boot.ld').read_bytes()
        derived = author.LINKER.read_bytes()
        self.assertTrue(derived.startswith(original[:-2]))
        self.assertEqual(derived.count(b':NONE'), 4)
        self.assertEqual(derived.count(b'ASSERT('), original.count(b'ASSERT('))
        self.assertEqual(set(author.render()), {author.BOOT, author.LINKER})
        self.assertEqual(author.original_identities()['tools/build_disk_init_runtime.py']['sha256'],
                         '18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4')


class TransportControls(unittest.TestCase):
    def fixture(self, *, old_target=False, changed_argument=False, missing_guard=False):
        base, site = 0x100000, 0x100100
        s = dict(device_prepare_arguments_site=site, device_context_initialize_site=site,
            paging_activate_guard_return=site, exec_fetch_context=0x400070, runtime_state=0x400070,
            CTX=0x5f0000, fatal_status=0x100500)
        s[author.EXPORT] = 0x100800
        s[author.PREDECESSOR] = 0x100900
        s['snapshot'] = 0x100a00
        s['device_prepare_call_site'] = site + 22
        s['device_prepare_call_return'] = site + 27
        snapshot = site + 36
        for name in ('device_prepare_guard_return', 'device_context_initialize_return', 'snapshot_arguments_site'):
            s[name] = snapshot
        s['snapshot_call_site'], s['snapshot_call_return'] = snapshot + 23, snapshot + 28
        text = bytearray(4096)
        args = b'\x48\x8d\x3d' + struct.pack('<i', s['exec_fetch_context'] - site - 7)
        args += b'\xbe' + struct.pack('<I', 511 if changed_argument else 512)
        args += b'\xba' + struct.pack('<I', 0x5f0000) + b'\xb9' + struct.pack('<I', 256)
        target = s[author.PREDECESSOR if old_target else author.EXPORT]
        call = b'\xe8' + struct.pack('<i', target - s['device_prepare_call_return'])
        guard = b'\x48\x85\xc0\x0f\x85' + struct.pack('<i', s['fatal_status'] - site - 36)
        if missing_guard:
            guard = bytes(len(guard))
        following = b'\xbf' + struct.pack('<I', 0x800000) + b'\xbe' + struct.pack('<I', 4194304)
        following += b'\x31\xd2\xb9' + struct.pack('<I', 8192) + b'\x41\xb8' + struct.pack('<I', 1000000)
        following += b'\xe8' + struct.pack('<i', s['snapshot'] - s['snapshot_call_return'])
        payload = args + call + guard + following
        text[site - base:site - base + len(payload)] = payload
        parsed = dict(symbols={k: dict(value=v) for k, v in s.items()},
                      sections={'.text': dict(address=base, size=len(text), data=bytes(text))})
        return s, parsed

    def invoke(self, **changes):
        symbols, parsed = self.fixture(**changes)
        runtime = types.SimpleNamespace(elf=lambda raw: parsed,
            paging_activate_binding=lambda *args: {'native_export': 'paging'})
        native = types.SimpleNamespace(EXPORTS={'snapshot': 'snapshot'})
        with mock.patch.object(candidate, 'runtime', runtime, create=True), \
                mock.patch.object(candidate, 'native', native, create=True), \
                mock.patch.object(Path, 'read_bytes', return_value=b'fixture'):
            return candidate.device_prepare_binding('linked', 'image', symbols)

    def test_new_target_and_complete_arguments(self):
        row = self.invoke()
        self.assertEqual(row['native_export'], author.EXPORT)
        self.assertEqual(row['root_bytes'], [512, 256])
        self.assertEqual(row['external_component_imports'], 1)
        self.assertEqual(row['imported_provider'], 'native_linux_memset_v1')

    def test_old_target_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.invoke(old_target=True)

    def test_short_root_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.invoke(changed_argument=True)

    def test_missing_publication_guard_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.invoke(missing_guard=True)


class MatrixControls(unittest.TestCase):
    def test_complete_original34_matrix(self):
        rows = guest.cases()
        self.assertEqual(len(rows), 34)
        self.assertEqual(len({row['name'] for row in rows}), 34)
        self.assertEqual({group: sum(row['group'] == group for row in rows)
                          for group in ('writable', 'readonly', 'process', 'timer')},
                         dict(writable=12, readonly=12, process=6, timer=4))
        self.assertTrue(all(row['readonly'] == (row['group'] == 'readonly') for row in rows))
        process = {(row['board'], row['number'], row['exit_status'])
                   for row in rows if row['group'] == 'process'}
        self.assertEqual(process, {(board, number, status) for board in ('pc', 'q35')
                                   for number, status in ((60, 0), (60, 257), (231, -1))})

    def test_case_filters_do_not_promote(self):
        self.assertEqual(len(guest.cases(['readonly-pc-a'])), 1)
        self.assertNotEqual(guest.cases(['readonly-pc-a']), guest.cases())
        for selected in ([], ['pc-a'], ['readonly-pc-a', 'readonly-pc-a']):
            with self.assertRaises(ValueError):
                guest.cases(selected)

    def test_timer_counts_do_not_double_count_snapshots(self):
        result = dict(actual_syscalls=66, completed_returns=66,
                      observations=[{'runtime': {'actual_syscalls': 66}}] * 2)
        self.assertEqual(guest.execution_counts({'group': 'timer'}, result), (66, 66))
        self.assertEqual(guest.execution_counts({'group': 'process'},
            {'observations': dict(actual_syscalls=25, completed_returns=24)}), (25, 24))


def extra_allocated_section(raw):
    """Add a real section header owning one original RX padding byte."""
    result = bytearray(raw)
    bits = {1: 32, 2: 64}[raw[4]]
    if bits == 64:
        shoff = struct.unpack_from('<Q', raw, 40)[0]
        stride, count, strings_index = struct.unpack_from('<3H', raw, 58)
        fmt = '<IIQQQQIIQQ'
    else:
        shoff = struct.unpack_from('<I', raw, 32)[0]
        stride, count, strings_index = struct.unpack_from('<3H', raw, 46)
        fmt = '<10I'
    rows = [list(struct.unpack_from(fmt, raw, shoff + i * stride)) for i in range(count)]
    strings_row = rows[strings_index]
    strings = raw[strings_row[4]:strings_row[4] + strings_row[5]]
    names = {strings[row[0]:].split(b'\0', 1)[0].decode(): row for row in rows}
    first, next_section = names['.multiboot'], names['.text']
    if first[3] + first[5] >= next_section[3]:
        raise AssertionError('Expected original multiboot/text alignment padding')
    name_at = len(strings)
    strings += b'.unexpected_allocated\0'
    strings_row[4], strings_row[5] = len(result), len(strings)
    result.extend(strings)
    result.extend(bytes((-len(result)) % (8 if bits == 64 else 4)))
    new_shoff = len(result)
    rows.append([name_at, 1, 6, first[3] + first[5], first[4] + first[5], 1, 0, 0, 1, 0])
    for row in rows:
        result.extend(struct.pack(fmt, *row))
    struct.pack_into('<Q' if bits == 64 else '<I', result, 40 if bits == 64 else 32, new_shoff)
    struct.pack_into('<H', result, 60 if bits == 64 else 48, count + 1)
    return bytes(result)


def actual_image_controls(report):
    built = candidate.verify(report)
    paths, hashes = built['component']['object_paths'], built['component']['object_sha256']
    linked, image = built['executable']['linked']['path'], built['executable']['image']['path']
    expected = built['executable']['executable_binding']
    if candidate.native_image_binding(paths, hashes, linked, image) != expected:
        raise AssertionError('Complete candidate image binding differs')
    raw = Path(linked).read_bytes()
    parsed = candidate.runtime.elf(raw)
    controls = []
    for label, section in (('native-text', '.text'), ('caller-abi', author.CALLER_SECTION),
                           ('provider-abi', author.PROVIDER_SECTION)):
        changed = bytearray(raw)
        row = parsed['sections'][section]
        if label == 'native-text':
            caller = expected['images'][0]['native'][101]
            at = row['offset'] + caller['text_base'] - row['address']
        else:
            at = row['offset']
        changed[at] ^= 1
        with tempfile.TemporaryDirectory(prefix='runtime103-control-') as temp:
            path = Path(temp) / 'mutated.elf'
            path.write_bytes(changed)
            try:
                candidate.native_image_binding(paths, hashes, path, image)
            except (ValueError, AssertionError, KeyError, struct.error):
                controls.append(label)
            else:
                raise AssertionError('Changed image accepted: ' + label)
    for label, selected_paths, selected_hashes in (
            ('missing-provider', paths[:-1], hashes[:-1]),
            ('object-reordered', paths[:101] + list(reversed(paths[101:])),
             hashes[:101] + list(reversed(hashes[101:])))):
        try:
            candidate.native_image_binding(selected_paths, selected_hashes, linked, image)
        except (ValueError, AssertionError, KeyError):
            controls.append(label)
        else:
            raise AssertionError('Changed object inventory accepted: ' + label)
    with tempfile.TemporaryDirectory(prefix='runtime103-extra-allocated-') as temp:
        changed = []
        for source, name in ((linked, 'guest.elf'), (image, 'guest32.elf')):
            target = Path(temp) / name
            target.write_bytes(extra_allocated_section(Path(source).read_bytes()))
            if '.unexpected_allocated' not in candidate.runtime.elf(target.read_bytes())['sections']:
                raise AssertionError('Extra-allocated control did not change the real ELF')
            changed.append(target)
        try:
            candidate.native_image_binding(paths, hashes, *changed)
        except (ValueError, AssertionError, KeyError):
            controls.append('same-extra-allocated-section-in-both-images')
        else:
            raise AssertionError('Extra allocated section accepted in both actual images')
    return dict(status='PASS', controls=controls, control_count=len(controls), new_native_calls=0,
                new_guest_executions=0, original_candidate_files_changed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path)
    args = parser.parse_args(argv)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if not result.wasSuccessful():
        raise SystemExit(1)
    if args.runtime_report:
        print(json.dumps(actual_image_controls(args.runtime_report), sort_keys=True))


if __name__ == '__main__':
    main()
