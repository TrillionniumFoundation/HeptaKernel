#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original parser/dependency provenance controls; no compilation or target calls."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1] / 'tools')]
import linux_bitmap_parse_v1_reference as reference


class BitmapParseReferenceProvenance(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='bitmap-parse-reference-provenance-')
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
        self.assertEqual(len(regions), 84)
        self.assertEqual(sum(row['bytes'] for row in regions), 17866)
        self.assertEqual(sum(row['kind']=='definition' for row in regions), 16)
        self.assertEqual([row['name'] for row in regions if row['kind']=='data'], ['_ctype'])
        for row in regions:
            original = (reference.ROOT / row['parent_path']).read_bytes()
            raw = original[row['original_offset']:row['original_offset'] + row['bytes']]
            self.assertEqual(reference.sha(raw), row['sha256'])
            self.assertEqual(unit[row['translation_unit_offset']:row['translation_unit_offset'] + row['bytes']], raw)
        for exact in (b"if (hex_to_bin(*end--) >= 0)", b"ret |= c << i;", b"*num = ret;",
                      b"const char *end = strnchrnul(start, buflen, '\\n') - 1;",
                      b"bitmap_clear(maskp, unset_bit, nmaskbits - unset_bit);",
                      b"find_next_bit(maskp, unset_bit, nmaskbits)", b"_S|_SP,_P,_P,_P,_P,_P,_P,_P"):
            self.assertIn(exact, unit)

    def test_wrapper_only_invokes_original_and_preserves_prototype_widths(self):
        self.assertEqual(reference.EXPORTS, ('oracle_bitmap_parse',))
        self.assertEqual(reference.WRAPPERS.count(b'return bitmap_parse(start, buflen, maskp, nmaskbits);'), 1)
        for forbidden in (b'maskp[', b'start[', b'while (', b'for (', b'hex_to_bin(', b'bitmap_clear('):
            self.assertNotIn(forbidden, reference.WRAPPERS)
        self.assertEqual(reference.c_signatures(), {'oracle_bitmap_parse': dict(result='signed-int32',
                         parameters=['const-char-pointer', 'unsigned-int32', 'ulong-pointer', 'signed-int32'])})

    def test_complete_parser_file_is_bound_outside_selected_regions(self):
        root = self.original_copy(); path = root / reference.PARSE; raw = path.read_bytes()
        path.write_bytes(raw.replace(b'SPDX-License-Identifier', b'SPDX-License-IdentifieR', 1))
        with self.assertRaisesRegex(ValueError, 'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_new_err_header_and_existing_ancestral_lock_are_both_binding(self):
        root = self.original_copy(); path = root / reference.ERR; raw = path.read_bytes()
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
        with self.assertRaisesRegex(ValueError, 'Pinned bitmap parse source lock changed'):
            reference.original_definitions(root)
        lock.write_bytes(raw)
        path = root / 'tests/linux_reference/find_bit_locked/include/linux/minmax.h'
        path.write_bytes(path.read_bytes().replace(b'SPDX-License-Identifier', b'SPDX-License-IdentifieR', 1))
        with self.assertRaisesRegex(ValueError, 'Complete pinned original differs'):
            reference.original_definitions(root)

    def test_original_kernel_compiler_profile_is_explicit_and_bound(self):
        flags = reference.compile_argv('/usr/bin/gcc', self.root, 1)
        for flag in ('-DCONFIG_64BIT=1', '-D__LITTLE_ENDIAN=1', '-U__BIG_ENDIAN', '-U__CHECKER__',
                     '-U__HAVE_ARCH___FFS', '-U__HAVE_ARCH_MEMSET', '-fno-strict-aliasing',
                     '-fno-strict-overflow', '-fvisibility=hidden', '-nostdinc', '-nostdlib',
                     '-fno-builtin', '-ffreestanding', '-Wl,--no-undefined', '-MD'):
            self.assertIn(flag, flags)
        self.assertIn(b'sizeof(unsigned int) == 4 && sizeof(int) == 4', reference.PREAMBLE)
        self.assertIn(b'__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__', reference.PREAMBLE)
        config = reference.checked_lock()['configuration_regions']
        self.assertEqual([row['parent_path'] for row in config], [reference.MAKEFILE]*2)
        self.assertEqual(config[0]['text'].strip(), 'KBUILD_CFLAGS += -fno-strict-aliasing')
        self.assertEqual(config[1]['text'].split(), ['KBUILD_CFLAGS', '+=', '-fno-strict-overflow'])
        self.assertEqual(reference.original_sources()['file_count'], 33)

    def test_only_exact_generated_unit_is_admitted_as_actual_dependency(self):
        source = self.root / 'bitmap-parse-reference.c'; source.write_bytes(reference.original_definitions()[0])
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
                    'tests/linux_bitmap_parse_v1_reference.py', 'tests/test_linux_bitmap_parse_v1_reference.py',
                    'tests/hia_primitives_native.py', 'tools/runtime_build_processes.py']
        for name in expected: self.assertIn(reference.ROOT / name, paths)


if __name__ == '__main__': unittest.main()
