#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise exact guest-tool selection without compiling or booting a guest."""
from __future__ import annotations
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_wait4_nochild_guest as guest


class QualifiedGuestEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='heptakernel-wait4-tools-')
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.python_dir=self.root/'python/bin'
        self.system_dir=self.root/'system/bin'
        self.fixture_dir=self.root/'portable-e2fs/bin'
        for directory in (self.python_dir,self.system_dir,self.fixture_dir):
            directory.mkdir(parents=True)
        python=self.tool(self.python_dir,'python3.12','qualified Python')
        (self.python_dir/'python3').symlink_to(python.name)
        host={'python':guest.identity(python)}
        for name in ('as','ld','objdump'):
            executable=self.tool(self.system_dir,'target-'+name,'qualified '+name)
            (self.system_dir/name).symlink_to(executable.name)
            host[name]=guest.identity(executable)
        fixtures={name:guest.identity(self.tool(self.fixture_dir,name,'qualified '+name))
                  for name in guest.E2FS_TOOLS}
        # These real, executable alternatives demonstrate that selection does
        # not accidentally revert to the system Python or e2fs tools.
        self.tool(self.system_dir,'python3','unqualified system Python')
        for name in guest.E2FS_TOOLS:
            self.tool(self.system_dir,name,'unqualified system '+name)
        self.image={'tools':host};self.qualification={'e2fs':fixtures}

    def tool(self,directory,name,body):
        path=directory/name
        path.write_text('#!/bin/sh\n# '+body+'\nexit 0\n')
        path.chmod(0o755)
        return path

    def selected(self):
        return guest.qualified_guest_environment(self.image,self.qualification)

    def test_portable_directories_select_all_qualified_executables(self):
        selected=self.selected()
        self.assertEqual(selected['environment'],{
            'PATH':os.pathsep.join(map(str,(self.python_dir,self.fixture_dir,self.system_dir))),
            'LC_ALL':'C','MKE2FS_CONFIG':'/dev/null'})
        self.assertEqual(set(selected['executables']),
                         {'python3','as','ld','objdump','mke2fs','debugfs','e2fsck'})
        self.assertEqual(selected['executables']['python3'],self.image['tools']['python'])
        for name,row in self.qualification['e2fs'].items():
            self.assertEqual(selected['executables'][name],row)

    def test_inherited_path_cannot_select_different_tools(self):
        expected=self.selected()
        with patch.dict(os.environ,{'PATH':str(self.system_dir)}):
            self.assertEqual(self.selected(),expected)

    def test_missing_python_alias_is_refused_despite_system_fallback(self):
        (self.python_dir/'python3').unlink()
        with self.assertRaisesRegex(ValueError,'shadowed or changed: python3'):
            self.selected()

    def test_conflicting_alias_is_refused_instead_of_reordering_tools(self):
        self.tool(self.python_dir,'mke2fs','conflicting executable')
        with self.assertRaisesRegex(ValueError,'shadowed or changed: mke2fs'):
            self.selected()

    def test_changed_qualified_bytes_are_refused(self):
        path=Path(self.qualification['e2fs']['debugfs']['path'])
        path.write_text(path.read_text()+'# changed after qualification\n')
        with self.assertRaisesRegex(ValueError,'Receipt bytes changed'):
            self.selected()

    def test_nonexecutable_qualified_tool_cannot_fall_back_to_system(self):
        Path(self.qualification['e2fs']['e2fsck']['path']).chmod(0o644)
        with self.assertRaisesRegex(ValueError,'shadowed or changed: e2fsck'):
            self.selected()

    def test_same_bytes_at_another_path_do_not_impersonate_the_qualified_tool(self):
        source=Path(self.image['tools']['as']['path'])
        duplicate=self.python_dir/'as'
        duplicate.write_bytes(source.read_bytes());duplicate.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'shadowed or changed: as'):
            self.selected()

    def test_fixture_tool_inventory_cannot_be_filtered_or_expanded(self):
        for name in ('missing','extra'):
            with self.subTest(change=name):
                fixtures=dict(self.qualification['e2fs'])
                if name=='missing':fixtures.pop('debugfs')
                else:fixtures['other']=fixtures['debugfs']
                with self.assertRaisesRegex(ValueError,'Fixture tool inventory differs'):
                    guest.qualified_guest_environment(self.image,{'e2fs':fixtures})

    def test_active_environment_is_verified_before_execution(self):
        selected=self.selected()
        with patch.dict(os.environ,selected['environment']):
            guest.active_guest_environment(self.image,self.qualification,selected)
            os.environ['PATH']=str(self.system_dir)
            with self.assertRaisesRegex(ValueError,'Active guest tool environment changed'):
                guest.active_guest_environment(self.image,self.qualification,selected)

    def test_saved_environment_must_match_current_qualified_selection(self):
        selected=self.selected()
        altered=dict(selected,environment=dict(selected['environment'],LC_ALL='unrecorded'))
        with patch.dict(os.environ,selected['environment']):
            with self.assertRaisesRegex(ValueError,'Qualified guest tool selection changed'):
                guest.active_guest_environment(self.image,self.qualification,altered)


if __name__=='__main__':
    unittest.main()
