#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original bitmap function/macro provenance controls; no compiler or target calls."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / 'tools')]
import linux_bitmap_value_v1_reference as reference


class BitmapValueReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='bitmap-value-reference-provenance-')
        self.root = Path(self.temporary.name)

    def tearDown(self): self.temporary.cleanup()

    def original_copy(self):
        result = self.root / 'originals'
        names = [reference.common.LOCK, reference.EXTRA_LOCK, *reference.original_sources()['files']]
        for name in names:
            copied = result / name; copied.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(reference.ROOT / name, copied)
        return result

    def test_every_original_function_and_macro_region_is_unchanged(self):
        unit, regions = reference.original_definitions()
        self.assertEqual(len(regions), 12)
        self.assertEqual(sum(row['bytes'] for row in regions), 3781)
        self.assertEqual(sum(row['bytes'] for row in regions if row['name'] in ('bitmap_read', 'bitmap_write')), 1294)
        for row in regions:
            parent = (reference.ROOT / row['parent_path']).read_bytes()
            raw = parent[row['original_offset']:row['original_offset'] + row['bytes']]
            self.assertEqual(reference.sha(raw), row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset'] + row['bytes']], raw)
        self.assertIn(b'value_high = map[index + 1] & BITMAP_LAST_WORD_MASK(start + nbits);', unit)
        self.assertIn(b'map[index + 1] &= BITMAP_FIRST_WORD_MASK(start + nbits);', unit)
        self.assertIn(b'# define unlikely(x)\t__builtin_expect(!!(x), 0)', unit)
        self.assertIn(b'#if defined(CONFIG_TRACE_BRANCH_PROFILING)', unit)

    def test_wrappers_invoke_the_original_functions_and_get_set_macros(self):
        wrappers = reference.WRAPPERS
        for call in (b'return bitmap_read(map, start, nbits);', b'bitmap_write(map, value, start, nbits);',
                     b'return bitmap_get_value8(map, start);', b'bitmap_set_value8(map, value, start);'):
            self.assertEqual(wrappers.count(call), 1)
        self.assertNotIn(b'map[', wrappers)
        self.assertNotIn(b'>>', wrappers)
        self.assertNotIn(b'<<', wrappers)
        signatures = reference.c_signatures()
        self.assertEqual(signatures['oracle_bitmap_read']['result'], 'unsigned-long64')
        self.assertEqual(signatures['oracle_bitmap_get_value8']['result'], 'unsigned-long64')
        self.assertEqual(signatures['oracle_bitmap_write']['result'], 'void')
        self.assertEqual(signatures['oracle_bitmap_set_value8']['result'], 'void')
        self.assertEqual(signatures['oracle_bitmap_set_value8']['parameters'],
                         ['ulong-pointer', 'unsigned-long64', 'unsigned-long64'])

    def test_complete_bitmap_source_is_bound_outside_the_selected_functions(self):
        root = self.original_copy(); path = root / reference.BITMAP; raw = path.read_bytes()
        self.assertTrue(raw.startswith(b'/* SPDX-License-Identifier: GPL-2.0 */'))
        path.write_bytes(raw.replace(b'SPDX-License-Identifier', b'SPDX-License-IdentifieR', 1))
        with self.assertRaisesRegex(ValueError, 'Complete pinned source differs'):
            reference.original_definitions(root)

    def test_complete_compiler_dependency_and_its_lock_are_binding(self):
        root = self.original_copy(); path = root / reference.COMPILER; raw = path.read_bytes()
        path.write_bytes(raw + b'\n')
        with self.assertRaisesRegex(ValueError, 'Complete original dependency differs'):
            reference.original_sources(root)
        path.write_bytes(raw)
        lock = root / reference.EXTRA_LOCK; lock.write_bytes(lock.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'Pinned dependency source lock changed'):
            reference.original_sources(root)

    def test_explicit_le64_and_unprofiled_original_branches(self):
        flags = reference.compile_argv('/usr/bin/gcc', self.root, 1)
        for flag in ('-DCONFIG_64BIT=1', '-UCONFIG_TRACE_BRANCH_PROFILING', '-UCONFIG_PROFILE_ALL_BRANCHES',
                     '-nostdinc', '-nostdlib', '-fno-builtin', '-Wl,--no-undefined', '-MD'):
            self.assertIn(flag, flags)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__', reference.PREAMBLE)
        self.assertIn(b'sizeof(unsigned long) == 8', reference.PREAMBLE)
        self.assertIn(b'CONFIG_64BIT != 1', reference.PREAMBLE)
        self.assertEqual(reference.profile()['original_public_macro_bytes'], 178)
        self.assertEqual(reference.original_sources()['file_count'], 25)

    def test_generated_unit_is_the_only_actual_compiler_dependency(self):
        source = self.root / 'bitmap-value-reference.c'; source.write_bytes(reference.original_definitions()[0])
        depfile = self.root / 'reference.d'; depfile.write_text('reference.so: ' + str(source) + '\n')
        observed = reference.common.dependency_binding(depfile, source, self.root)
        self.assertEqual(observed['count'], 1)
        self.assertEqual(observed['inputs'], {source.name: reference.identity(source)})
        added = self.root / 'replacement-mask.h'; added.write_text('#define BIT_WORD(x) 0\n')
        depfile.write_text('reference.so: ' + str(source) + ' ' + str(added) + '\n')
        with self.assertRaises(ValueError): reference.common.dependency_binding(depfile, source, self.root)

    def test_source_closure_retains_original_dependency_and_shared_verifier_bytes(self):
        paths = set(reference.source_paths())
        for name in (reference.BITMAP, reference.COMPILER, reference.ATTRIBUTES, reference.EXTRA_LOCK,
                     reference.common.LOCK, 'tests/linux_bcmp_v1_reference.py',
                     'tests/test_linux_bitmap_value_v1_reference.py', 'tests/linux_bitmap_value_v1_reference.py'):
            self.assertIn(reference.ROOT / name, paths)


if __name__ == '__main__': unittest.main()
