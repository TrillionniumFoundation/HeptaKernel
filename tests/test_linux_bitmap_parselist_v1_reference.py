#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original parser/dependency provenance controls; no compilation or target calls."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / 'tools')]
import linux_bitmap_parselist_v1_reference as reference


class BitmapParselistReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='bitmap-parselist-reference-provenance-')
        self.root = Path(self.temporary.name)

    def tearDown(self): self.temporary.cleanup()

    def original_copy(self):
        result = self.root / 'originals'; lock = reference.checked_lock()
        names = [reference.LOCK, *[row['path'] for row in lock['source_locks']], *[row['local_path'] for row in lock['files']]]
        for name in names:
            copied = result / name; copied.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(reference.ROOT / name, copied)
        return result

    def test_every_original_definition_table_and_macro_is_unchanged(self):
        unit, regions = reference.original_definitions()
        self.assertEqual(len(regions), 107)
        self.assertEqual(sum(row['bytes'] for row in regions), 20068)
        self.assertEqual(sum(row['kind']=='definition' for row in regions), 22)
        self.assertEqual([row['name'] for row in regions if row['kind']=='data'], ['_ctype'])
        for row in regions:
            original = (reference.ROOT / row['parent_path']).read_bytes()
            raw = original[row['original_offset']:row['original_offset'] + row['bytes']]
            self.assertEqual(reference.sha(raw), row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset'] + row['bytes']], raw)
        self.assertEqual(sum(row['bytes'] for row in regions if row['kind']=='definition'), 5923)
        for exact in (b'for (start = r->start; start <= r->end; start += r->group_len)',
                      b'bitmap_set(bitmap, start, min(r->end - start + 1, r->off));',
                      b'if (r->start > r->end || r->group_len == 0 || r->off > r->group_len)',
                      b'bitmap_zero(maskp, r.nbits);', b'if (!strncasecmp(str, "all", 3))',
                      b'return bitmap_getnum(str + 1, &r->group_len, lastbit);',
                      b'_S|_SP,_P,_P,_P,_P,_P,_P,_P'):
            self.assertIn(exact, unit)

    def test_wrapper_only_invokes_original_and_preserves_prototype_widths(self):
        self.assertEqual(reference.EXPORTS, ('oracle_bitmap_parselist',))
        self.assertEqual(reference.WRAPPERS.count(b'return bitmap_parselist(buf, maskp, nmaskbits);'), 1)
        for forbidden in (b'maskp[', b'buf[', b'while (', b'for (', b'_parse_integer(', b'bitmap_set(', b'bitmap_zero('):
            self.assertNotIn(forbidden, reference.WRAPPERS)
        self.assertEqual(reference.c_signatures(), {'oracle_bitmap_parselist': dict(result='signed-int32',
                         parameters=['const-char-pointer', 'ulong-pointer', 'signed-int32'])})

    def test_complete_parser_file_is_bound_outside_selected_regions(self):
        root = self.original_copy(); path = root / reference.PARSE; raw = path.read_bytes()
        path.write_bytes(raw.replace(b'SPDX-License-Identifier', b'SPDX-License-IdentifieR', 1))
        with self.assertRaisesRegex(ValueError, 'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_new_err_header_and_existing_ancestral_lock_are_both_binding(self):
        root = self.original_copy(); path = root / 'tests/linux_reference/bitmap_parse_locked/include/linux/err.h'; raw = path.read_bytes()
        path.write_bytes(raw + b'\n')
        with self.assertRaisesRegex(ValueError, 'Complete pinned original differs'):
            reference.original_sources(root)
        path.write_bytes(raw)
        ancestor = root / reference.checked_lock()['source_locks'][0]['path']
        ancestor.write_bytes(ancestor.read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'Ancestral source lock differs'):
            reference.original_sources(root)

    def test_source_lock_and_complete_macro_dependency_cannot_be_substituted(self):
        root = self.original_copy(); lock = root / reference.LOCK; raw = lock.read_bytes()
        lock.write_bytes(raw + b'\n')
        with self.assertRaisesRegex(ValueError, 'Pinned bitmap parselist source lock changed'):
            reference.original_definitions(root)
        lock.write_bytes(raw)
        path = root / 'tests/linux_reference/find_bit_locked/include/linux/minmax.h'
        path.write_bytes(path.read_bytes().replace(b'SPDX-License-Identifier', b'SPDX-License-IdentifieR', 1))
        with self.assertRaisesRegex(ValueError, 'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_original_kernel_compiler_profile_is_explicit_and_bound(self):
        flags = reference.compile_argv('/usr/bin/gcc', self.root, 1)
        for flag in ('-DCONFIG_64BIT=1', '-D__LITTLE_ENDIAN=1', '-U__BIG_ENDIAN', '-U__CHECKER__',
                     '-U__HAVE_ARCH_STRNCASECMP', '-U__HAVE_ARCH_MEMSET', '-fno-strict-aliasing',
                     '-fno-strict-overflow', '-fvisibility=hidden', '-nostdinc', '-nostdlib',
                     '-fno-builtin', '-ffreestanding', '-Wl,--no-undefined', '-MD'):
            self.assertIn(flag, flags)
        self.assertIn(b'sizeof(unsigned int) == 4 && sizeof(int) == 4', reference.PREAMBLE)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__', reference.PREAMBLE)
        config = reference.checked_lock()['configuration_regions']
        self.assertEqual([row['parent_path'] for row in config], [reference.MAKEFILE]*2)
        self.assertEqual(config[0]['text'].strip(), 'KBUILD_CFLAGS += -fno-strict-aliasing')
        self.assertEqual(config[1]['text'].split(), ['KBUILD_CFLAGS', '+=', '-fno-strict-overflow'])
        self.assertEqual(reference.original_sources()['file_count'], 32)

    def test_only_exact_generated_unit_is_admitted_as_actual_dependency(self):
        source = self.root / 'bitmap-parselist-reference.c'; source.write_bytes(reference.original_definitions()[0])
        depfile = self.root / 'reference.d'; depfile.write_text('reference.so: ' + str(source) + '\n')
        observed = reference.common.dependency_binding(depfile, source, self.root)
        self.assertEqual(observed['inputs'], {source.name:reference.identity(source)})
        substitute = self.root / 'err-substitute.h'; substitute.write_text('#define IS_ERR(x) 0\n')
        depfile.write_text('reference.so: ' + str(source) + ' ' + str(substitute) + '\n')
        with self.assertRaises(ValueError): reference.common.dependency_binding(depfile, source, self.root)

    def test_source_closure_contains_all_originals_locks_and_verifiers(self):
        paths = set(reference.source_paths()); lock = reference.checked_lock()
        expected = [reference.LOCK, *[row['path'] for row in lock['source_locks']],
                    *[row['local_path'] for row in lock['files']], 'tests/linux_bcmp_v1_reference.py',
                    'tests/linux_bitmap_parselist_v1_reference.py', 'tests/test_linux_bitmap_parselist_v1_reference.py',
                    'tests/hia_primitives_native.py', 'tools/runtime_build_processes.py']
        for name in expected: self.assertIn(reference.ROOT / name, paths)


    def test_integer_parser_keeps_original_macro_dispatch_and_overflow_detection(self):
        unit, regions = reference.original_definitions()
        names = {row['name'] for row in regions}
        self.assertTrue({'_parse_integer_limit','_parse_integer','_parse_integer0','_parse_integer1','_parse_integer2',
                         '__COUNT_ARGS','COUNT_ARGS','__CONCAT','CONCATENATE','__must_check_overflow',
                         'check_mul_overflow','check_add_overflow','INT_MAX','ULLONG_MAX','KSTRTOX_OVERFLOW'} <= names)
        for exact in (b'_parse_integer_limit(s, base, res, INT_MAX, 0)',
                      b'check_mul_overflow(res, base, &res)', b'check_add_overflow(res, val, &res)',
                      b'res = ULLONG_MAX;', b'if (len & KSTRTOX_OVERFLOW || n != (unsigned int)n)'):
            self.assertIn(exact, unit)
        paths=set(reference.source_paths())
        for name in ('tests/linux_bitmap_parselist_v1_cases.py','tests/test_linux_bitmap_parselist_v1_cases.py',
                     'tools/author_linux_bitmap_parselist_v1.py','src/linux_bitmap_parselist_v1.hepta',
                     'tests/test_linux_bitmap_parselist_v1_native.py'):
            self.assertNotIn(reference.ROOT/name,paths)
        profile=reference.profile()
        self.assertEqual(profile['source_text_alignment'],1)
        self.assertEqual(profile['caller_word_alignment'],8)
        self.assertTrue(profile['requires_captured_NUL_before_first_destination_store'])
        self.assertTrue(profile['uint32_group_iteration_wrap_preserved'])


if __name__ == '__main__': unittest.main()
