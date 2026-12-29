#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,unittest,struct
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import linux_uapi_syscall_inventory as inv
class MacroContracts(unittest.TestCase):
    def test_names_functions_and_metadata(self):
        raw=b'#define __NR_read 0\n#define __X32_SYSCALL_BIT 0x40000000\n#define __NR_example(x) (x)\n#define __ARM_NR_breakpoint 1\n#define __NR3264_stat 79\n#define OTHER 4\n'
        constants,functions=inv.macro_roster(raw);self.assertEqual(set(constants),{'__NR_read','__X32_SYSCALL_BIT','__ARM_NR_breakpoint','__NR3264_stat'});self.assertIn('__NR_example',functions);self.assertTrue(inv.metadata_name('__X32_SYSCALL_BIT'));self.assertFalse(inv.metadata_name('__NR_read'))
    def test_duplicate_and_missing_read_refused(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):
            inv.macro_roster(b'#define __NR_read 0\n#define __NR_read 1\n')
        with self.assertRaisesRegex(ValueError,'roster missing'):
            inv.macro_roster(b'#define __NR_other 1\n')
    def test_original_table_row_and_compat_fields(self):
        row=inv.parse_tbl(b'# comment\n512 x32 rt_sigaction compat_sys_rt_sigaction\n')[0]
        self.assertEqual(row,{'line':2,'number':512,'abi':'x32','name':'rt_sigaction','entry_fields':['compat_sys_rt_sigaction']})
        with self.assertRaisesRegex(ValueError,'unparsed'):
            inv.parse_tbl(b'not-an-original-table-row\n')
    def test_nonelf_or_invalid_section_refused(self):
        with self.assertRaises(ValueError):inv.section_values(b'not ELF',(62,1,1,1),3)
        raw=bytearray(64);raw[:4]=b'\x7fELF';raw[4:7]=bytes([2,1,1]);struct.pack_into('<HH',raw,16,1,62)
        with self.assertRaisesRegex(ValueError,'section table'):inv.section_values(bytes(raw),(62,2,1,1),3)
    def test_actual_generator_command_options_and_rejections(self):
        raw=b'sh <LINUX>/scripts/syscallhdr.sh --emit-nr --abis common,64 --offset __NR_Linux <LINUX>/scripts/syscall.tbl arch/a/include/generated/uapi/asm/unistd_64.h\n'
        row=next(iter(inv.generator_commands(raw).values()))
        self.assertEqual(row['source_table_path'],'scripts/syscall.tbl')
        self.assertEqual(row['options'],{'--emit-nr':True,'--abis':'common,64','--offset':'__NR_Linux'})
        with self.assertRaisesRegex(ValueError,'unknown/duplicate'):
            inv.generator_commands(raw.replace(b'--emit-nr',b'--magic'))
        with self.assertRaisesRegex(ValueError,'duplicate'):
            inv.generator_commands(raw+raw)
        with self.assertRaisesRegex(ValueError,'escaped'):
            inv.generator_commands(raw.replace(b'<LINUX>/scripts/syscall.tbl',b'/external/syscall.tbl'))

    def test_explicit_wrapper_rename_requires_exact_include_undef_number(self):
        path='asm/unistd.h';raw=b'#include <asm/unistd_32.h>\n#define __NR_sync_file_range2 84\n#undef __NR_sync_file_range\n'
        rows={path:{'source_kind':'tracked_uapi','input_path':'arch/csky/include/uapi/asm/unistd.h','input_git_blob':'fixture'}}
        values={'__NR_sync_file_range2':84};local={'__NR_sync_file_range':84}
        got=inv.explicit_visible_rename('__NR_sync_file_range',84,local,values,{path:raw},{path},rows,'asm/unistd_32.h')
        self.assertEqual(got['visible_macro'],'__NR_sync_file_range2')
        for bad in (raw.replace(b'#undef __NR_sync_file_range\n',b''),raw.replace(b'<asm/unistd_32.h>',b'<asm/other.h>')):
            with self.assertRaisesRegex(ValueError,'missing explicit unique'):
                inv.explicit_visible_rename('__NR_sync_file_range',84,local,values,{path:bad},{path},rows,'asm/unistd_32.h')
        with self.assertRaisesRegex(ValueError,'missing explicit unique'):
            inv.explicit_visible_rename('__NR_sync_file_range',84,local,{'__NR_sync_file_range2':85},{path:raw},{path},rows,'asm/unistd_32.h')
        with self.assertRaisesRegex(ValueError,'mismatched existing'):
            inv.explicit_visible_rename('__NR_sync_file_range',84,local,{'__NR_sync_file_range':85,'__NR_sync_file_range2':84},{path:raw},{path},rows,'asm/unistd_32.h')

if __name__=='__main__':unittest.main()
