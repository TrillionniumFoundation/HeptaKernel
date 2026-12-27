#!/usr/bin/env python3
"""Independent pure reference for the bounded loader-alias lifetime.

No production source, builder, or observer is imported. The command-line runner
checks the declared public range against independent model constants; the ABI
never supplies expected results. All executions are Python model calls.
The scalar native ABI has no buffer lengths: resident root
extents/provenance and exclusive BSP ownership are caller preconditions. Python
shape checks are harness errors, never claimed native refusals. All low/high
alias users, including NMI/reentrant users, must be excluded during retirement.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys
import unittest

U64 = (1 << 64) - 1
NX, PAGE = 1 << 63, 4096
ROOT_BYTES = (320, 24576, 64)
ROOT_ALIGNMENTS = (8, PAGE, 8)
IMAGE_LOW, IMAGE_HIGH = 0x100000, 0x5df000
POOL_LOW, POOL_HIGH = 0xc01000, 0x4000000
LOADER_ALIAS, HIGH_ALIAS = 0x610000, 0xffff800000610000
CLAIM_MAGIC = int.from_bytes(b'HKUSR001', 'little')
RECEIPT_MAGIC = int.from_bytes(b'HKLDR001', 'little')
PARENTS = frozenset((0, 256, 512, 513, 1027, 2048))
RETIRED = tuple(range(1552, 1557))
COUNTS: Counter = Counter()


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def _claim_valid(q):
    fixed = {0: CLAIM_MAGIC, 1: 1, 2: 6, 3: PAGE, 8: 1, 9: 2,
             10: POOL_LOW, 11: POOL_HIGH, 12: 0x40002000,
             13: 0x40000000, 14: 0x40004000, 15: LOADER_ALIAS,
             28: 0, 29: 0, 30: 0, 31: 0}
    if any(q[i] != value for i, value in fixed.items()):
        return False
    if not (105 <= q[4] <= PAGE and 1 <= q[5] <= 32
            and 6 <= q[6] <= 13311 and q[7] == q[6] - 6):
        return False
    pages = q[16:22]
    return (len(set(pages)) == 6
            and all(POOL_LOW <= p < POOL_HIGH and p % PAGE == 0 for p in pages)
            and all(arena < q[5] for arena in q[22:28]))


def _entries(request):
    """Author the complete topology without using actual observed PTEs."""
    q = struct.unpack('<40Q', request)
    base, copy = q[3], q[7]
    stack, code, *data = q[24:30]
    e = [0] * 3072
    e[0], e[256] = (base + PAGE) | 7, (base + PAGE) | 3
    e[512], e[513] = (base + 2 * PAGE) | 7, (base + 4 * PAGE) | 7
    for i in range(512):
        e[1024 + i] = (i * 0x200000) | 0x83
    e[1027] = (base + 3 * PAGE) | 7
    e[1536], e[1537] = copy | NX | 7, (copy + PAGE) | NX | 7
    e[2047] = 0x7ff000 | NX | 3
    e[2048] = (base + 5 * PAGE) | 7
    e[2560], e[2562] = code | 5, stack | NX | 7
    for i, pa in enumerate(data):
        e[2564 + i] = pa | NX | 7
    for i, pa in enumerate((code, *data)):
        e[1552 + i] = pa | NX | 3
    return e


def hardware_mask(index, expected):
    return 0 if expected == 0 else (0x20 if index in PARENTS else 0x60)


def initial_tables(request, *, accessed=(), dirty=()):
    """Construct pre-retirement bytes with independently selected A/D bits."""
    if len(request) != ROOT_BYTES[0]:
        raise ValueError('reference request must contain exactly 320 bytes')
    e = _entries(bytes(request))
    for indices, bit in ((accessed, 0x20), (dirty, 0x40)):
        for index in indices:
            if not 0 <= index < len(e) or not hardware_mask(index, e[index]) & bit:
                raise ValueError('A/D is not allowed at this table entry')
            e[index] |= bit
    return words(*e)


def _extent(base, size, alignment):
    return IMAGE_LOW <= base <= IMAGE_HIGH - size and base % alignment == 0


def _disjoint(a, na, b, nb):
    return a + na <= b or b + nb <= a


def model(request, tables, receipt, *, addresses, cpu):
    """Predict a call using entry-time rfl/cr0/cr3/cr4/efer, not final user IF.

    ``retired`` records this call's action, not the history of refused inputs.
    CR3 reload is modeled only. Native execution is always false.
    """
    roots = tuple(bytes(x) for x in (request, tables, receipt))
    if tuple(map(len, roots)) != ROOT_BYTES:
        raise ValueError('pointed storage extents are caller/harness preconditions')
    if len(addresses) != 3 or any(type(x) is not int or not 0 <= x <= U64 for x in addresses):
        raise ValueError('three uint64 scalar addresses are required')
    required = ('rfl', 'cr0', 'cr3', 'cr4', 'efer')
    if any(k not in cpu or type(cpu[k]) is not int or not 0 <= cpu[k] <= U64 for k in required):
        raise ValueError('call-time CPU values must be uint64 scalars')
    request, tables, receipt = roots
    tp = addresses[1]

    def result(status, *, after_tables=tables, after_receipt=receipt):
        return dict(status=status, request=request, tables=after_tables,
                    receipt=after_receipt, cr3=cpu['cr3'], retired=status == 0,
                    modeled_cr3_reload=status == 0, native_execution=False,
                    global_wx_qualified=False)

    if cpu['rfl'] & 0x200:
        return result(16)
    if (cpu['cr0'] & 0x80010001 != 0x80010001
            or cpu['cr4'] & 0x21020 != 0x20
            or cpu['efer'] & 0xd00 != 0xd00):
        return result(6)
    if (not all(_extent(a, n, align) for a, n, align in zip(addresses, ROOT_BYTES, ROOT_ALIGNMENTS))
            or not all(_disjoint(addresses[i], ROOT_BYTES[i], addresses[j], ROOT_BYTES[j])
                       for i, j in itertools.combinations(range(3), 2))):
        return result(6)
    q = struct.unpack('<40Q', request)
    end, copy = q[2], q[7]
    if (q[0] != 3 or q[1] != IMAGE_LOW or not IMAGE_LOW < end <= IMAGE_HIGH
            or end % PAGE or q[3] != tp or any(q[4:7]) or not _claim_valid(q[8:])
            or not _extent(copy, 8192, PAGE)
            or any(a + n > end for a, n in zip(addresses, ROOT_BYTES))
            or copy + 8192 > end
            or not all(_disjoint(copy, 8192, a, n) for a, n in zip(addresses, ROOT_BYTES))):
        return result(6)
    if any(receipt):
        return result(17)
    if cpu['cr3'] != tp:
        return result(9)
    want = _entries(request)
    actual = struct.unpack('<3072Q', tables)
    if any(actual[i] & (U64 ^ 0x20) != want[i] for i in PARENTS):
        return result(9)
    if any((v & (U64 ^ hardware_mask(i, expected))) != expected
           for i, (v, expected) in enumerate(zip(actual, want))):
        return result(10)
    changed = bytearray(tables)
    for i in RETIRED:
        struct.pack_into('<Q', changed, 8 * i, 0)
    out = words(RECEIPT_MAGIC, 1, tp, LOADER_ALIAS, 5, tp, tp, 0)
    return result(0, after_tables=bytes(changed), after_receipt=out)


def fixture(*, table_pa=0x200000, request_pa=0x110000, receipt_pa=0x111000,
            copy_pa=0x208000, kernel_end=0x350000, physical_pages=None):
    """Author six one-page arenas, deliberately noncontiguous."""
    pages = tuple(physical_pages or (POOL_LOW + i * 3 * PAGE for i in range(6)))
    if len(pages) != 6:
        raise ValueError('fixture needs six physical pages')
    claim = words(CLAIM_MAGIC, 1, 6, PAGE, 470, 6, 6, 0, 1, 2,
                  POOL_LOW, POOL_HIGH, 0x40002000, 0x40000000, 0x40004000,
                  LOADER_ALIAS, *pages, *range(6), 0, 0, 0, 0)
    request = words(3, IMAGE_LOW, kernel_end, table_pa, 0, 0, 0, copy_pa) + claim
    return dict(request=request, tables=initial_tables(request), receipt=bytes(64),
                addresses=(request_pa, table_pa, receipt_pa),
                cpu=dict(rfl=2, cr0=0x80010011, cr3=table_pa, cr4=0x20, efer=0xd01))


def changed_word(data, index, value):
    out = bytearray(data)
    struct.pack_into('<Q', out, 8 * index, value)
    return bytes(out)


def translate(tables, table_pa, virtual):
    """Independent four-level walk used only for lifetime/scope assertions."""
    entries = struct.unpack('<3072Q', tables)
    base = table_pa
    user, writable, executable = True, True, True
    for shift in (39, 30, 21, 12):
        if base < table_pa or base + PAGE > table_pa + len(tables):
            raise ValueError('walk escaped the resident six-page table slab')
        index = (base - table_pa) // 8 + ((virtual >> shift) & 511)
        pte = entries[index]
        if not pte & 1:
            return None
        user &= bool(pte & 4)
        writable &= bool(pte & 2)
        executable &= not bool(pte & NX)
        if shift == 12 or pte & 0x80:
            offset_mask = (1 << shift) - 1
            physical = (pte & 0x000ffffffffff000 & ~offset_mask) | (virtual & offset_mask)
            return physical, user, writable, executable
        base = pte & 0x000ffffffffff000
    raise AssertionError('unreachable page walk')


class ReferenceTests(unittest.TestCase):
    def evaluate(self, supplied, status):
        out = model(**supplied)
        COUNTS['model_calls'] += 1
        COUNTS[f'status_{out["status"]}'] += 1
        self.assertEqual(out['status'], status)
        self.assertEqual(out['request'], supplied['request'])
        if status:
            self.assertEqual(out['tables'], supplied['tables'])
            self.assertEqual(out['receipt'], supplied['receipt'])
            self.assertFalse(out['modeled_cr3_reload'])
        self.assertEqual(out['cr3'], supplied['cpu']['cr3'])
        self.assertFalse(out['native_execution'])
        return out

    def test_success_preserves_every_other_word_and_scoped_hardware_bits(self):
        f = fixture()
        expected = _entries(f['request'])
        present = [i for i, e in enumerate(expected) if e]
        leaves = [i for i in present if i not in PARENTS]
        for accessed, dirty in (((), ()), (present, ()), (present, leaves)):
            with self.subTest(accessed=len(accessed), dirty=len(dirty)):
                f['tables'] = initial_tables(f['request'], accessed=accessed, dirty=dirty)
                out = self.evaluate(f, 0)
                before = struct.unpack('<3072Q', f['tables'])
                after = struct.unpack('<3072Q', out['tables'])
                self.assertEqual(tuple(i for i, pair in enumerate(zip(before, after)) if pair[0] != pair[1]), RETIRED)
                self.assertTrue(all(after[i] == 0 for i in RETIRED))
                self.assertEqual(before[2560:], after[2560:])
                tp = f['addresses'][1]
                self.assertEqual(out['receipt'], words(RECEIPT_MAGIC, 1, tp, LOADER_ALIAS, 5, tp, tp, 0))

    def test_all_table_words_and_parent_precedence(self):
        f = fixture()
        before = struct.unpack('<3072Q', f['tables'])
        for i, value in enumerate(before):
            with self.subTest(index=i):
                self.evaluate(dict(f, tables=changed_word(f['tables'], i, value ^ 1)), 9 if i in PARENTS else 10)
        broken = changed_word(f['tables'], 1, 1)
        broken = changed_word(broken, 2048, 0)
        self.evaluate(dict(f, tables=broken), 9)

    def test_absent_entries_and_parent_dirty_bits_are_not_masked(self):
        f = fixture()
        before = struct.unpack('<3072Q', f['tables'])
        for i in PARENTS:
            self.evaluate(dict(f, tables=changed_word(f['tables'], i, before[i] | 0x40)), 9)
        for i in (1, 255, 257, 511, 514, 1023, 1538, 1551, 1557, 2046, 2049, 2559, 2561, 2563, 3071):
            self.assertEqual(before[i], 0)
            for bit in (0x20, 0x40):
                self.evaluate(dict(f, tables=changed_word(f['tables'], i, bit)), 10)

    def test_all_claim_and_header_words_and_duplicate_pairs(self):
        f = fixture()
        for i in range(40):
            self.evaluate(dict(f, request=changed_word(f['request'], i, U64)), 6)
        q = struct.unpack('<40Q', f['request'])
        for i, j in itertools.combinations(range(6), 2):
            self.evaluate(dict(f, request=changed_word(f['request'], 24 + j, q[24 + i])), 6)

    def test_numeric_geometry_and_declared_image_bounds(self):
        f = fixture()
        for i, (size, alignment) in enumerate(zip(ROOT_BYTES, ROOT_ALIGNMENTS)):
            for value in (0, IMAGE_LOW - alignment, f['addresses'][i] + 1,
                          IMAGE_HIGH - size + alignment, U64):
                addresses = list(f['addresses'])
                addresses[i] = value
                self.evaluate(dict(f, addresses=addresses), 6)
        for i, j in itertools.combinations(range(3), 2):
            addresses = list(f['addresses'])
            addresses[i] = addresses[j]
            self.evaluate(dict(f, addresses=addresses), 6)
        self.evaluate(dict(f, request=changed_word(f['request'], 2, 0x205000)), 6)
        for address in f['addresses']:
            self.evaluate(dict(f, request=changed_word(f['request'], 7, address)), 6)
        self.evaluate(fixture(table_pa=IMAGE_HIGH - ROOT_BYTES[1], kernel_end=IMAGE_HIGH), 0)


    def test_expanded_arena_and_each_exact_end_boundary(self):
        # All pointed roots and copy storage lie above the old 0x3ff000 cap.
        expanded = fixture(request_pa=0x400000, receipt_pa=0x401000,
                           table_pa=0x402000, copy_pa=0x408000,
                           kernel_end=0x40a000)
        self.evaluate(expanded, 0)
        self.evaluate(dict(expanded, request=changed_word(
            expanded['request'], 2, 0x408000)), 6)

        # A complete extent may end at the literal cap. The next aligned base
        # must refuse before reading any pointed storage, even if the supplied
        # byte strings are otherwise valid.
        for keyword, size, alignment in zip(
                ('request_pa', 'table_pa', 'receipt_pa'),
                ROOT_BYTES, ROOT_ALIGNMENTS):
            with self.subTest(root=keyword):
                last = IMAGE_HIGH - size
                self.evaluate(fixture(kernel_end=IMAGE_HIGH,
                                      **{keyword: last}), 0)
                self.evaluate(fixture(kernel_end=IMAGE_HIGH,
                                      **{keyword: last + alignment}), 6)
        self.evaluate(fixture(copy_pa=IMAGE_HIGH - 8192,
                              kernel_end=IMAGE_HIGH), 0)
        self.evaluate(fixture(copy_pa=IMAGE_HIGH - 8192 + PAGE,
                              kernel_end=IMAGE_HIGH), 6)
        self.evaluate(fixture(kernel_end=IMAGE_HIGH + PAGE), 6)

    def test_cpu_and_refusal_precedence(self):
        f = fixture()
        for register, bits in (('cr0', (1, 0x10000, 0x80000000)),
                               ('cr4', (0x20,)), ('efer', (0x100, 0x400, 0x800))):
            for bit in bits:
                self.evaluate(dict(f, cpu=dict(f['cpu'], **{register: f['cpu'][register] & ~bit})), 6)
        for bit in (0x1000, 0x20000):
            self.evaluate(dict(f, cpu=dict(f['cpu'], cr4=f['cpu']['cr4'] | bit)), 6)
        for extra in (0x80, 0x300080):
            self.evaluate(dict(f, cpu=dict(f['cpu'], cr4=f['cpu']['cr4'] | extra)), 0)
        self.evaluate(dict(f, cpu=dict(f['cpu'], rfl=0x202, cr0=0), addresses=(0, 0, 0)), 16)
        self.evaluate(dict(f, cpu=dict(f['cpu'], cr3=f['cpu']['cr3'] + PAGE)), 9)
        busy = b'\x01' + bytes(63)
        self.evaluate(dict(f, receipt=busy, cpu=dict(f['cpu'], cr3=0)), 17)
        self.evaluate(dict(f, receipt=busy, request=changed_word(f['request'], 0, 2)), 6)

    def test_every_receipt_byte_and_repeated_call(self):
        f = fixture()
        for i in range(64):
            receipt = bytearray(64)
            receipt[i] = 1
            self.evaluate(dict(f, receipt=receipt), 17)
        first = self.evaluate(f, 0)
        self.evaluate(dict(f, tables=first['tables'], receipt=first['receipt']), 17)
        self.evaluate(dict(f, tables=first['tables']), 10)

    def test_alias_lifetime_preserves_user_and_direct_maps(self):
        f = fixture()
        out = self.evaluate(f, 0)
        tp = f['addresses'][1]
        pages = struct.unpack('<40Q', f['request'])[24:30]
        for i, pa in enumerate(pages[1:]):
            for alias in (LOADER_ALIAS, HIGH_ALIAS):
                self.assertEqual(translate(f['tables'], tp, alias + i * PAGE), (pa, False, True, False))
                self.assertIsNone(translate(out['tables'], tp, alias + i * PAGE))
        for pa in pages:
            for virtual in (pa, 0xffff800000000000 + pa):
                self.assertEqual(translate(out['tables'], tp, virtual), (pa, False, True, True))
        user_virtuals = (0x40002000, 0x40000000, 0x40004000, 0x40005000, 0x40006000, 0x40007000)
        for i, (virtual, pa) in enumerate(zip(user_virtuals, pages)):
            want = (pa, True, i != 1, i == 1)
            self.assertEqual(translate(f['tables'], tp, virtual), want)
            self.assertEqual(translate(out['tables'], tp, virtual), want)
        self.assertFalse(out['global_wx_qualified'])

    def test_python_shape_errors_are_not_native_refusals(self):
        f = fixture()
        for root, size in zip(('request', 'tables', 'receipt'), ROOT_BYTES):
            for replacement in (bytes(size - 1), bytes(size + 1)):
                with self.assertRaises(ValueError):
                    model(**dict(f, **{root: replacement}))
                COUNTS['harness_shape_rejections'] += 1



def check_public_profile():
    """Check independent constants without deriving the reference from native code."""
    path = Path(__file__).resolve().parents[1] / 'compatibility/disk-init-loader-alias-retire-abi.json'
    raw = path.read_bytes()
    contract = json.loads(raw)
    if (contract.get('schema') != 'heptakernel.disk-init-loader-alias-retire-abi.v1'
            or contract.get('literal_kernel_range') != [IMAGE_LOW, IMAGE_HIGH]):
        raise ValueError('public loader-alias profile differs from independent reference limits')
    return dict(path=str(path), sha256=hashlib.sha256(raw).hexdigest(),
                literal_kernel_range=[IMAGE_LOW, IMAGE_HIGH])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='new directory for the pure-model report')
    args = parser.parse_args()
    public_profile = check_public_profile()
    if args.output is not None:
        args.output.mkdir(parents=True, exist_ok=False)
    COUNTS.clear()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ReferenceTests))
    report = dict(schema='heptakernel.disk-init-loader-alias-retire-reference.v1',
                  status='PASS' if result.wasSuccessful() else 'FAIL',
                  unit_tests=result.testsRun, counts=dict(sorted(COUNTS.items())),
                  source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  independent_from_production_imports=True,
                  public_profile=public_profile,
                  native_calls=0, privileged_guest_executions=0,
                  scalar_pointed_storage_is_caller_precondition=True,
                  call_time_cpu_required=True, modeled_cr3_reload_only=True,
                  table_entries=3072, retired_leaf_indices=list(RETIRED),
                  supervisor_identity_aliases_retained=True,
                  global_wx_qualified=False, atomic_multiword_publication=False,
                  concurrent_or_nmi_alias_use_qualified=False,
                  physical_frame_reclamation=False, full_linux_acceptance='HOLD')
    if args.output is not None:
        (args.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(report, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main())
