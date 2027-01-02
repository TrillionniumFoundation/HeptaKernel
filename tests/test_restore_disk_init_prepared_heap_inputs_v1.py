#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure data tests: no restored source, compiler, native subject or guest runs."""
from __future__ import annotations
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('restore_inputs',ROOT/'tools/restore_disk_init_prepared_heap_inputs_v1.py')
R=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(R)

def packed(rows):
    output=io.BytesIO()
    with tarfile.open(fileobj=output,mode='w:xz',format=tarfile.PAX_FORMAT) as archive:
        for name,data,mode,kind in rows:
            member=tarfile.TarInfo(name);member.mode=mode;member.type=kind
            member.size=len(data) if kind in (tarfile.REGTYPE,tarfile.AREGTYPE,tarfile.GNUTYPE_SPARSE) else 0
            if kind in (tarfile.SYMTYPE,tarfile.LNKTYPE):member.linkname='/untrusted/absolute'
            archive.addfile(member,io.BytesIO(data) if member.size else None)
    return output.getvalue()

def ident(data,mode=0o640):
    return {'bytes':len(data),'mode':mode,'sha256':R.sha(data)}

def digest(data):
    return {'bytes':len(data),'sha256':R.sha(data)}

class ArchiveContractTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.checkout=self.root/'checkout'
        (self.checkout/'tests').mkdir(parents=True)
        self.overlay=b'new ordinary Python source; not executed\n'
        (self.checkout/'tests/heap.py').write_bytes(self.overlay)
        (self.checkout/'tests/heap.py').chmod(0o644)
        self.base=b'frozen source\x00last-word';self.base_rows=[
            ('repo',b'',0o700,tarfile.DIRTYPE),('repo/tests',b'',0o700,tarfile.DIRTYPE),
            ('repo/tests/base.py',self.base,0o640,tarfile.REGTYPE)]
        self.source=packed(self.base_rows)
        self.selected={
            'build_report':('roots/tmp/original/build-report.json','inputs/build-report.json',b'{"absolute":"/tmp/original/no-rewrite"}\n'),
            'linked':('roots/tmp/original/guest.elf','inputs/guest.elf',b'\x7fELF-original-linked\xff'),
            'image':('roots/tmp/original/guest32.elf','inputs/guest32.elf',b'\x7fELF-original-multiboot\xfe')}
        self.evidence_rows=[(member,raw,0o644,tarfile.REGTYPE) for member,_,raw in self.selected.values()]
        self.evidence_rows.append(('roots/tmp/original/unselected.bin',b'all bytes also verified',0o600,tarfile.REGTYPE))
        manifest={'schema':'heptakernel.prepared-runtime-stack-recovery-evidence.v1','files':[
            dict(ident(raw,mode),member=name,path='/'+name[len('roots/'):]) for name,raw,mode,_ in self.evidence_rows]}
        self.manifest=R.encoded(manifest);self.evidence=packed(self.evidence_rows)
        self.contract={
            'base_files':{'tests/base.py':ident(self.base)},
            'overlay_files':{'tests/heap.py':ident(self.overlay,0o600)},
            'overlay_transport_modes':[0o600,0o644],
            'source_archive':digest(self.source),'evidence_archive':digest(self.evidence),
            'evidence_manifest':digest(self.manifest),
            'source_directories':{'repo':0o700,'repo/tests':0o700},
            'evidence_directories':{},'evidence_files':4,
            'evidence_unpacked_bytes':sum(len(row[1]) for row in self.evidence_rows),
            'inputs':{key:dict(ident(raw,0o644),member=member,target=target,original_path='/'+member[len('roots/'):])
                      for key,(member,target,raw) in self.selected.items()}}
        self.contract_raw=R.encoded(self.contract);self.output=self.root/'restored'
        self.paths=[]
        for name,raw in [('source.tar.xz',self.source),('evidence.tar.xz',self.evidence),('manifest.json',self.manifest)]:
            path=self.root/name;path.write_bytes(raw);self.paths.append(path)

    def restore(self):
        return R.restore(*self.paths,self.checkout,self.output,self.contract,self.contract_raw)

    def verify(self):
        return R.verify_restored(self.output,self.contract,self.contract_raw)

    def check_archive(self,rows,expected=None,directories=None):
        if expected is None:expected={'repo/tests/base.py':ident(self.base)}
        if directories is None:directories={'repo':0o700,'repo/tests':0o700}
        return R.verify_archive(packed(rows),expected,directories,set(expected))

    def test_real_contract_preserves_exact_611_and_10(self):
        contract,_=R.load_contract(R.DEFAULT_CONTRACT)
        self.assertEqual(len(contract['base_files']),611)
        self.assertEqual(len(contract['overlay_files']),10)
        self.assertFalse(set(contract['base_files'])&set(contract['overlay_files']))
        self.assertEqual(sum(v['bytes'] for v in contract['overlay_files'].values()),100957)
        self.assertEqual(set(contract['inputs']),{'build_report','linked','image'})

    def test_path_traversal_and_noncanonical_names_are_rejected(self):
        for name in ('','.', '/absolute','//absolute','../escape','a/../escape','./a',
                     'a/./b','a//b','a/','a\\b','a\x00b','a/'+'b'*256):
            with self.subTest(name=repr(name)),self.assertRaises(ValueError):R.safe_name(name)

    def test_member_duplicate_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):self.check_archive(self.base_rows+[self.base_rows[-1]])

    def test_directory_duplicate_is_rejected_after_tar_normalization(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):
            self.check_archive(self.base_rows+[('repo/',b'',0o700,tarfile.DIRTYPE)])

    def test_links_devices_fifo_and_sparse_are_rejected(self):
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE,tarfile.FIFOTYPE,tarfile.CHRTYPE,tarfile.BLKTYPE,
                     tarfile.GNUTYPE_SPARSE,tarfile.CONTTYPE):
            rows=self.base_rows[:-1]+[('repo/tests/base.py',self.base,0o640,kind)]
            with self.subTest(kind=repr(kind)),self.assertRaises((ValueError,tarfile.TarError)):
                self.check_archive(rows)

    def test_unexpected_and_missing_members_are_rejected(self):
        for rows in (self.base_rows[:-1],self.base_rows+[('repo/unexpected',b'x',0o644,tarfile.REGTYPE)]):
            with self.subTest(count=len(rows)),self.assertRaises(ValueError):self.check_archive(rows)

    def test_file_and_directory_special_permission_bits_are_rejected(self):
        for index,bits in ((0,0o1700),(2,0o4640),(2,0o2640)):
            rows=list(self.base_rows);name,raw,_,kind=rows[index];rows[index]=(name,raw,bits,kind)
            with self.subTest(bits=oct(bits)),self.assertRaises(ValueError):self.check_archive(rows)

    def test_permission_size_and_last_byte_mismatches_are_rejected(self):
        for raw,mode in ((self.base,0o600),(self.base[:-1],0o640),(self.base[:-1]+b'X',0o640)):
            rows=self.base_rows[:-1]+[('repo/tests/base.py',raw,mode,tarfile.REGTYPE)]
            with self.subTest(size=len(raw),mode=mode),self.assertRaises(ValueError):self.check_archive(rows)

    def test_manifest_duplicate_keys_and_members_are_rejected(self):
        with self.assertRaisesRegex(ValueError,'duplicate JSON'):R.decoded(b'{"files":{},"files":{}}')
        manifest=json.loads(self.manifest);manifest['files'].append(manifest['files'][0])
        with self.assertRaisesRegex(ValueError,'duplicate evidence'):R.manifest_files(R.encoded(manifest))

    def test_manifest_original_path_must_match_member(self):
        manifest=json.loads(self.manifest);manifest['files'][0]['path']='/different/provenance'
        with self.assertRaisesRegex(ValueError,'provenance'):R.manifest_files(R.encoded(manifest))

    def test_archive_digest_corruption_leaves_output_absent(self):
        self.paths[0].write_bytes(self.source[:-1]+bytes([self.source[-1]^1]))
        with self.assertRaisesRegex(ValueError,'size/SHA256'):self.restore()
        self.assertFalse(os.path.lexists(self.output))

    def test_unselected_evidence_is_fully_verified_before_output(self):
        changed=list(self.evidence_rows);name,data,mode,kind=changed[-1]
        changed[-1]=(name,data[:-1]+b'!',mode,kind);raw=packed(changed)
        self.paths[1].write_bytes(raw);self.contract['evidence_archive']=digest(raw)
        with self.assertRaisesRegex(ValueError,'byte identity'):self.restore()
        self.assertFalse(os.path.lexists(self.output))

    def test_checkout_0644_becomes_original_0600_and_base_mode_is_preserved(self):
        result=self.restore();self.assertEqual(result['status'],'PASS')
        self.assertEqual(stat.S_IMODE((self.output/'source/tests/heap.py').stat().st_mode),0o600)
        self.assertEqual(stat.S_IMODE((self.output/'source/tests/base.py').stat().st_mode),0o640)
        report=json.loads((self.output/'report.json').read_bytes())
        self.assertEqual(report['overlay_checkout_files']['tests/heap.py']['mode'],0o644)
        self.assertEqual(report['overlay_restored_files']['tests/heap.py']['mode'],0o600)
        for _,target,original in self.selected.values():self.assertEqual((self.output/target).read_bytes(),original)
        self.assertEqual(result['new_guest_executions'],0)
        self.assertEqual(result['new_native_subject_calls'],0)
        self.assertEqual(result['new_hia_compiler_invocations'],0)

    def test_checkout_0600_remains_0600(self):
        (self.checkout/'tests/heap.py').chmod(0o600);self.restore()
        report=json.loads((self.output/'report.json').read_bytes())
        self.assertEqual(report['overlay_checkout_files']['tests/heap.py']['mode'],0o600)
        self.assertEqual(self.verify()['status'],'PASS')

    def test_overlay_executable_mode_or_wrong_bytes_is_rejected(self):
        path=self.checkout/'tests/heap.py'
        path.chmod(0o755)
        with self.assertRaisesRegex(ValueError,'checkout mode'):self.restore()
        path.chmod(0o644);path.write_bytes(self.overlay[:-1]+b'!')
        with self.assertRaisesRegex(ValueError,'checkout byte'):self.restore()
        self.assertFalse(os.path.lexists(self.output))

    def test_overlay_symlink_hardlink_and_symlink_parent_are_rejected(self):
        path=self.checkout/'tests/heap.py';path.unlink()
        original=self.root/'ordinary';original.write_bytes(self.overlay)
        path.symlink_to(original)
        with self.assertRaisesRegex(ValueError,'non-link'):self.restore()
        path.unlink();os.link(original,path)
        with self.assertRaisesRegex(ValueError,'hard-linked'):self.restore()
        path.unlink();(self.checkout/'tests').rmdir()
        (self.root/'linked').mkdir();(self.root/'linked/heap.py').write_bytes(self.overlay)
        (self.checkout/'tests').symlink_to(self.root/'linked',target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'ancestor'):self.restore()
        self.assertFalse(os.path.lexists(self.output))

    def test_occupied_output_and_dangling_output_link_are_never_overwritten(self):
        self.output.mkdir();sentinel=self.output/'keep';sentinel.write_bytes(b'unchanged')
        with self.assertRaisesRegex(ValueError,'already exists'):self.restore()
        self.assertEqual(sentinel.read_bytes(),b'unchanged')
        sentinel.unlink();self.output.rmdir();self.output.symlink_to(self.root/'does-not-exist')
        with self.assertRaisesRegex(ValueError,'already exists'):self.restore()
        self.assertTrue(self.output.is_symlink())

    def test_overlays_cannot_replace_frozen_source(self):
        self.contract['overlay_files']={'tests/base.py':ident(self.overlay,0o600)}
        (self.checkout/'tests/base.py').write_bytes(self.overlay)
        with self.assertRaisesRegex(ValueError,'collision'):self.restore()
        self.assertFalse(os.path.lexists(self.output))

    def test_metadata_type_bool_and_special_mode_are_rejected(self):
        for change in ({'bytes':True},{'mode':True},{'mode':0o4644},{'sha256':'F'*64},{'extra':1}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                R.check_identity(dict(ident(b'x'),**change))

    def test_restored_root_can_be_relocated_and_verified_without_old_paths(self):
        self.restore();moved=self.root/'moved';self.output.rename(moved);self.output=moved
        self.assertEqual(self.verify()['status'],'PASS')
        self.assertFalse((self.root/'tmp/original').exists())

    def test_readonly_verification_rejects_last_byte_source_corruption(self):
        self.restore();path=self.output/'source/tests/base.py'
        path.write_bytes(path.read_bytes()[:-1]+b'!')
        before=(self.output/'report.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'inventory/bytes/modes'):self.verify()
        self.assertEqual((self.output/'report.json').read_bytes(),before)

    def test_readonly_verification_rejects_original_input_corruption(self):
        self.restore();path=self.output/'inputs/guest32.elf'
        path.write_bytes(path.read_bytes()[:-1]+b'!')
        with self.assertRaisesRegex(ValueError,'inventory/bytes/modes'):self.verify()

    def test_readonly_verification_rejects_mode_changes(self):
        self.restore();(self.output/'source/tests/base.py').chmod(0o600)
        with self.assertRaisesRegex(ValueError,'inventory/bytes/modes'):self.verify()

    def test_readonly_verification_rejects_extra_files_and_directories(self):
        self.restore();extra=self.output/'source/unexpected';extra.write_bytes(b'not listed')
        with self.assertRaisesRegex(ValueError,'inventory/bytes/modes'):self.verify()
        extra.unlink();extra.mkdir()
        with self.assertRaisesRegex(ValueError,'directory inventory'):self.verify()

    def test_readonly_verification_rejects_symlinks_and_hardlinks(self):
        self.restore();path=self.output/'source/tests/base.py';saved=self.root/'base-copy'
        saved.write_bytes(path.read_bytes());path.unlink();path.symlink_to(saved)
        with self.assertRaisesRegex(ValueError,'non-link'):self.verify()
        path.unlink();os.link(saved,path)
        with self.assertRaisesRegex(ValueError,'hard-linked'):self.verify()

    def test_readonly_verification_rejects_directory_mode_changes(self):
        self.restore();(self.output/'source/tests').chmod(0o755)
        with self.assertRaisesRegex(ValueError,'directory inventory/modes'):self.verify()

    def test_readonly_verification_rejects_changed_trusted_contract_copy(self):
        self.restore();path=self.output/'contract.json';path.write_bytes(path.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError,'trusted contract'):self.verify()

    def test_readonly_verification_rejects_report_identity_and_noncanonical_encoding(self):
        self.restore();path=self.output/'report.json';raw=path.read_bytes()
        path.write_bytes(raw+b' ')
        with self.assertRaisesRegex(ValueError,'report identity'):self.verify()
        report=json.loads(raw);report['source_files']+=1;path.write_bytes(R.encoded(report))
        with self.assertRaisesRegex(ValueError,'report identity'):self.verify()

    def test_readonly_verification_rechecks_all_archived_members(self):
        self.restore();path=self.output/'archives/native-evidence.tar.xz'
        raw=path.read_bytes();path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaisesRegex(ValueError,'size/SHA256'):self.verify()

    def test_production_contract_rejects_forged_overlay_path_and_base_inventory(self):
        contract,_=R.load_contract(R.DEFAULT_CONTRACT)
        for mutation in ('overlay','base','archive'):
            changed=copy.deepcopy(contract)
            if mutation=='overlay':changed['overlay_files']['tests/foreign.py']=changed['overlay_files'].pop(R.OVERLAY_PATHS[0])
            elif mutation=='base':next(iter(changed['base_files'].values()))['sha256']='0'*64
            else:changed['source_archive']['sha256']='0'*64
            path=self.root/('bad-'+mutation+'.json');path.write_bytes(R.encoded(changed))
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):R.load_contract(path)

if __name__=='__main__':unittest.main()
