#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import linux_uapi_export_evaluated as uapi
import linux_kconfig_evaluated as fixed


class TraceTests(unittest.TestCase):
    def fixture(self, td):
        d=Path(td);src=d/'src';build=d/'build';install=d/'install'
        for p in (src/'scripts',src/'include/uapi/linux',build/'include/generated/uapi/linux',build/'usr/include/linux',install/'include/linux'):
            p.mkdir(parents=True)
        (src/'scripts/headers_install.sh').write_bytes(b'')
        physical='include/uapi/linux/a.h';generated='include/generated/uapi/linux/b.h'
        (src/physical).write_bytes(b'physical input');(build/generated).write_bytes(b'generated input')
        for path,raw in [('linux/a.h',b'physical output'),('linux/b.h',b'generated output')]:
            (build/'usr/include'/path).write_bytes(raw);(install/'include'/path).write_bytes(raw)
        script=src/'scripts/headers_install.sh';tracked={physical:('100644','blob',fixed.blob(b'physical input'))}
        cmd=f'sh {script} {src/physical} usr/include/linux/a.h\nsh {script} {generated} usr/include/linux/b.h\n'.encode()
        return src,build,install,tracked,cmd

    def test_physical_and_generated_original_sources_bound(self):
        with tempfile.TemporaryDirectory() as td:
            s,b,i,t,cmd=self.fixture(td);rows=uapi.parse_trace(cmd,s,b,i,'x86_64',t)
            self.assertEqual(len(rows),2)
            self.assertEqual(rows[0]['source_kind'],'tracked_uapi')
            self.assertEqual(rows[0]['input_git_blob'],t['include/uapi/linux/a.h'][2])
            self.assertEqual(rows[1]['source_kind'],'kbuild_generated_uapi')
            self.assertIsNone(rows[1]['input_git_blob'])
            self.assertEqual(rows[1]['input_sha256'],fixed.digest(b'generated input'))

    def test_missing_duplicate_and_unpinned_trace_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            s,b,i,t,cmd=self.fixture(td);one=cmd.splitlines()[0]+b'\n'
            with self.assertRaisesRegex(ValueError,'does not account'):
                uapi.parse_trace(one,s,b,i,'x86_64',t)
            with self.assertRaisesRegex(ValueError,'duplicate'):
                uapi.parse_trace(cmd+one,s,b,i,'x86_64',t)
            with self.assertRaisesRegex(ValueError,'not regular pinned'):
                uapi.parse_trace(cmd,s,b,i,'x86_64',{})
            with self.assertRaisesRegex(ValueError,'escaped pinned source'):
                uapi.parse_trace(cmd.replace(str(s/'include/uapi/linux/a.h').encode(),b'/external/a.h'),s,b,i,'x86_64',t)

    def test_actual_install_and_generated_input_safety(self):
        with tempfile.TemporaryDirectory() as td:
            s,b,i,t,cmd=self.fixture(td)
            f=i/'include/linux/a.h';f.write_bytes(b'wrong rsync')
            with self.assertRaisesRegex(ValueError,'rsync installed headers differ'):
                uapi.parse_trace(cmd,s,b,i,'x86_64',t)
            f.write_bytes(b'physical output');(i/'include/linux/extra').write_bytes(b'nonheader')
            with self.assertRaisesRegex(ValueError,'nonheader'):
                uapi.parse_trace(cmd,s,b,i,'x86_64',t)
            (i/'include/linux/extra').unlink();f.unlink();f.symlink_to(b/'usr/include/linux/a.h')
            with self.assertRaisesRegex(ValueError,'symlink'):
                uapi.parse_trace(cmd,s,b,i,'x86_64',t)

    def test_generated_unsafe_path_and_modified_original_refused(self):
        with tempfile.TemporaryDirectory() as td:
            s,b,i,t,cmd=self.fixture(td)
            with self.assertRaisesRegex(ValueError,'noncanonical'):
                uapi.parse_trace(cmd.replace(b'include/generated/uapi/linux/b.h',b'../b.h'),s,b,i,'x86_64',t)
            (s/'include/uapi/linux/a.h').write_bytes(b'mutated')
            with self.assertRaisesRegex(ValueError,'blob identity differs'):
                uapi.parse_trace(cmd,s,b,i,'x86_64',t)

    def test_wrong_arch_cli_and_missing_host_tool(self):
        p=subprocess.run([sys.executable,uapi.__file__,'--source','/nonexistent','--out','/nonexistent','--arch','unsupported'],capture_output=True)
        self.assertEqual(p.returncode,2)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError,'missing host UAPI tool'):
                uapi.environment(td,Path(td),None)

if __name__=='__main__':unittest.main()
