#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent root stat/lstat oracle, source checks, and opt-in native execution."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import platform
import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root path-stat qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_x86_vfs_path_stat_root as author
import test_x86_vfs_path_stat as old
from vfs_path_stat_root_source_walk import SourceWalk
BASE,PAGE,STAT_BYTES,MASK=old.BASE,old.PAGE_BYTES,old.STAT_BYTES,old.MASK


def root_stat_bytes():
    raw=bytearray(STAT_BYTES)
    for offset,value in ((0,1),(8,3),(16,2),(40,0),(48,96),(56,PAGE),(64,0)):
        struct.pack_into('<Q',raw,offset,value)
    struct.pack_into('<I',raw,24,0o40755)
    return bytes(raw)


def expected(q,user,state):
    """Resolve names and serialize records without consulting HIA or its output."""
    before=tuple(map(bytes,(q,user,state)))
    def refuse(code,phase):
        return dict(status=code&MASK,signed_status=code,after=before,phase=phase,publication=False)
    if tuple(map(len,before))!=(224,PAGE,9024):return refuse(-22,'shape')
    if old.word(q,0)&0xffffffff not in (4,6):return refuse(-38,'number')
    code,name=old.capture_name(user,old.word(q,24))
    if not old.graph_valid(state):return refuse(-5,'graph')
    if code:return refuse(code,'capture')
    rows=old.namespace_rows(q[128:])
    if rows is None:return refuse(-5,'namespace')
    absolute=name.startswith(b'/')
    component=name.lstrip(b'/') if absolute else name
    if absolute and not component:
        inode,size,record=3,96,root_stat_bytes()
    else:
        if not component or b'/' in component or component in (b'.',b'..'):
            return refuse(-95,'component')
        inode=next((inode for inode,entry in rows if entry==component),None)
        if inode is None:return refuse(-2,'lookup')
        size=old.word(state,768+4112*(inode-1)+8)
        record=old.stat_bytes(inode,size)
    if not old.pin_valid(state) or old.active_writer(state):return refuse(-5,'execution-pin')
    address=old.word(q,32)
    if not BASE<=address<=BASE+PAGE-STAT_BYTES:return refuse(-14,'output')
    offset=address-BASE
    after=(before[0],before[1][:offset]+record+before[1][offset+STAT_BYTES:],before[2])
    return dict(status=0,signed_status=0,after=after,phase='root' if inode==3 else 'file',
                publication=True,inode=inode,size=size,output_offset=offset)


def fixtures():
    for nr in (4,6):
        for length in range(1,64):
            for index,offset in enumerate((0,256,PAGE-length-1)):
                yield old.fixture('root-length',f'{nr}-{length}-{index}',nr=nr,name=b'/'*length+b'\0',
                    offset=offset,output=BASE+(0,17,PAGE-STAT_BYTES)[index],known_status=0,known_inode=3)
        for name,code,inode in ((b'alpha\0',0,1),(b'/beta\0',0,2),(b'//alpha\0',0,1),
            (b'/'*58+b'alpha\0',0,1),(b'/'*59+b'alpha\0',-36,None),
            (b'\0',-2,None),(b'missing\0',-2,None),(b'//missing\0',-2,None),
            (b'alpha/\0',-95,None),(b'//.\0',-95,None),(b'..\0',-95,None),
            (b'a'*64,-36,None),(b'/'*64,-36,None)):
            yield old.fixture('names',f'{nr}-{name.hex()}',nr=nr,name=name,known_status=code,known_inode=inode)
        for pointer in (0,BASE-1,BASE+PAGE,(1<<32)|BASE,MASK):
            yield old.fixture('path-pointer',f'{nr}-{pointer}',nr=nr,name=None,pointer=pointer,known_status=-14)
        for offset,name,code in ((PAGE-1,b'/\0',-14),(PAGE-1,b'\0',-2),
                                 (PAGE-63,b'/'*63,-14),(PAGE-64,b'/'*64,-36)):
            yield old.fixture('capture-edge',f'{nr}-{offset}-{name.hex()}',nr=nr,name=name,offset=offset,known_status=code)
        for output in (0,BASE-1,BASE+PAGE-STAT_BYTES+1,BASE+PAGE,(1<<32)|BASE,MASK):
            yield old.fixture('output-pointer',f'{nr}-{output}',nr=nr,name=b'///\0',output=output,known_status=-14)
            yield old.fixture('lookup-before-output',f'{nr}-{output}',nr=nr,name=b'missing\0',output=output,known_status=-2)
        for output in (BASE+255,BASE+256,BASE+258):
            yield old.fixture('overlap',f'{nr}-{output}',nr=nr,name=b'////\0',output=output,known_status=0,known_inode=3)
        bad_graph=old.with_word(old.state_of(old.Model()),0,0)
        for name,pointer in ((b'/\0',None),(b'\0',None),(None,0)):
            yield old.fixture('graph-precedence',f'{nr}-{name!r}-{pointer}',nr=nr,name=name,pointer=pointer,
                              state=bad_graph,known_status=-5)
        bad_namespace=old.catalog(((1,b''),(2,b'beta')))
        yield old.fixture('namespace',f'{nr}-bad',nr=nr,name=b'/\0',namespace=bad_namespace,known_status=-5)
        yield old.fixture('capture-before-namespace',f'{nr}-null',nr=nr,name=None,pointer=0,
                          namespace=bad_namespace,known_status=-14)
        for high in (1,0x7fffffff,0x80000000,0xffffffff):
            yield old.fixture('number-width',f'{nr}-{high}',nr=high<<32|nr,name=b'//\0',known_status=0,known_inode=3)
        for at in range(0,128,8):
            if at in (0,24,32):continue
            case=old.fixture('ignored-register',f'{nr}-{at}',nr=nr,name=b'/\0',known_status=0,known_inode=3)
            q,user,state=case.before
            yield old.Case(case.group,case.label,(old.with_word(q,at,MASK),user,state),0,3)
    normal=old.fixture('shape','base',name=b'/\0').before
    for index,lengths in enumerate(((223,4096,9024),(225,4096,9024),(224,4095,9024),
                                   (224,4097,9024),(224,4096,9023),(224,4096,9025),(0,0,0))):
        before=tuple(raw[:length].ljust(length,b'\0') for raw,length in zip(normal,lengths))
        yield old.Case('shape',str(index),before,-22,None)
    for nr in (0,5,79,262,332,0xffffffff,(1<<32)|262):
        yield old.fixture('unsupported-number',str(nr),nr=nr,name=b'/\0',known_status=-38)
    for size in (0,1,63,4095,4096):
        model=old.Model()
        for inode in model.inodes:inode[1]=size
        for nr in (4,6):
            for name,inode in ((b'alpha\0',1),(b'///beta\0',2)):
                yield old.fixture('file-sizes',f'{size}-{nr}-{inode}',nr=nr,name=name,
                                  state=old.state_of(model),known_status=0,known_inode=inode)


def require_known(case,wanted):
    if case.known_status is not None:
        author.require(wanted['signed_status']==case.known_status,'Independent expected errno differs: '+case.label)
    if case.known_inode is not None:
        author.require(wanted.get('inode')==case.known_inode,'Independent inode differs: '+case.label)


class RootStatSourceTests(unittest.TestCase):
    maxDiff=1200
    @classmethod
    def setUpClass(cls):
        cls.source,cls.contract=author.compose()
        cls.cases=tuple(fixtures());cls.walker=SourceWalk(cls.source)

    def test_complete_author_inverse_and_original_default_unchanged(self):
        self.assertEqual(author.check(),self.contract)
        self.assertEqual(author.undo(self.source),author.prior.SOURCE.read_bytes())
        self.assertEqual(hashlib.sha256(old.ROOT.joinpath('src/x86_vfs_path_stat.hepta').read_bytes()).hexdigest(),
                         '50f20db8d2b603d8c49c237c76117e7edac6d97dff703c7460f021639a26ccf0')
        self.assertEqual(self.contract['shape']['functions'],28)
        self.assertEqual(self.contract['expected_native_record']['parameters'],[6,7,6])
        for mutation in (self.source.replace(b'"value":96',b'"value":97',1),
                         self.source.replace(author.AFTER,author.BEFORE,1),self.source+b'\n'):
            with self.assertRaises(ValueError):author.undo(mutation)

    def test_all_fixtures_match_actual_hia_source_and_full_roots(self):
        self.assertEqual(len({(case.group,case.label) for case in self.cases}),len(self.cases))
        for case in self.cases:
            with self.subTest(group=case.group,label=case.label):
                wanted=expected(*case.before);require_known(case,wanted)
                observed=self.walker.run(case.before)
                self.assertEqual(observed['status'],wanted['status'])
                self.assertEqual(observed['after'],wanted['after'])
                self.assertTrue(observed['canaries_unchanged'])
                self.assertEqual(observed['native_calls'],0)
                # The retained file emitter clears 144 bytes, then stores seven
                # words. The root emitter stores each of its 18 words once.
                self.assertEqual(observed['writes'],
                                 {'root':144,'file':200}.get(wanted['phase'],0))

    def test_root_record_is_independently_serialized(self):
        raw=root_stat_bytes()
        self.assertEqual(len(raw),144)
        self.assertEqual(struct.unpack_from('<QQQIIIIQqqq',raw),(1,3,2,0o40755,0,0,0,0,96,4096,0))
        self.assertEqual(raw[72:],bytes(72))

    def test_legacy_profile_and_owned_route_difference_is_explicit(self):
        import disk_init_owned_stat_runtime_support as owned
        for nr in (4,6):
            for name in (b'/\0',b'///\0',b'//alpha\0'):
                case=old.fixture('profile-gap',f'{nr}-{name.hex()}',nr=nr,name=name)
                self.assertEqual(old.expected(*case.before)['signed_status'],-95)
                adapted=owned.owned_metadata_reference(case.before[0])
                self.assertEqual(owned.at_reference.expected(adapted,*case.before[1:])['signed_status'],0)
                self.assertEqual(expected(*case.before)['signed_status'],0)

    def test_newfstatat_equivalence_uses_linux_stat_and_lstat_arguments(self):
        import test_x86_vfs_newfstatat as at
        for case in self.cases:
            q,user,state=case.before
            if len(q)!=224 or old.word(q,0)&0xffffffff not in (4,6):continue
            adapted=bytearray(q);nr=old.word(q,0)&0xffffffff
            for offset,value in ((0,262),(24,0xffffff9c),(32,old.word(q,24)),
                                 (40,old.word(q,32)),(64,0 if nr==4 else 256)):
                struct.pack_into('<Q',adapted,offset,value)
            wanted=expected(q,user,state);converted=at.expected(bytes(adapted),user,state)
            self.assertEqual(wanted['status'],converted['status'],case.label)
            self.assertEqual(wanted['after'][1:],converted['after'][1:],case.label)

    def test_mutated_pointer_adapter_is_detected_by_complete_output(self):
        broken=self.source.replace(b'block output_value(output_q:readbuf)\n  output_actual:u64 = const() {"value":32}',
                                   b'block output_value(output_q:readbuf)\n  output_actual:u64 = const() {"value":24}',1)
        self.assertNotEqual(broken,self.source)
        case=old.fixture('mutation','output',name=b'/\0')
        self.assertNotEqual(SourceWalk(broken).run(case.before)['after'],expected(*case.before)['after'])

    def test_finite_step_budget_refuses_incomplete_execution(self):
        case=old.fixture('budget','root',name=b'/\0')
        with self.assertRaisesRegex(ValueError,'budget'):
            self.walker.run(case.before,step_budget=10)


def replay_trace(path):
    """Recompute every saved fixture with the same oracle; execute no native code."""
    cases=iter(fixtures());groups=Counter();statuses=Counter();publications=compared=count=0
    guards=[bytes(range(32)).hex(),bytes(range(224,256)).hex()]*3
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for index,line in enumerate(stream):
            case=next(cases,None)
            author.require(case is not None,'Extra saved native call')
            row=json.loads(line)
            author.require((row['index'],row['group'],row['label'])==(index,case.group,case.label),
                           'Saved call order differs from the fixture inventory')
            before=tuple(bytes.fromhex(raw) for raw in row['before'])
            after=tuple(bytes.fromhex(raw) for raw in row['after'])
            author.require(before==case.before,'Saved input differs from the authored fixture')
            wanted=expected(*before);require_known(case,wanted)
            author.require(row['actual_result']==row['expected_result']==wanted['status'],
                           'Saved native return differs')
            author.require(after==wanted['after'],'Saved complete roots differ')
            author.require(row['canaries_before']==row['canaries_after']==guards and
                           row['canaries_unchanged'] is True,'Saved canary bytes differ')
            publications+=int(wanted['publication']);compared+=sum(map(len,after));count+=1
            groups[row['group']]+=1;statuses[str(old.signed(row['actual_result']))]+=1
    author.require(next(cases,None) is None,'Saved trace omits authored fixtures')
    return dict(status='PASS',records=count,publications=publications,refusals=count-publications,
        groups=dict(groups),statuses=dict(statuses),complete_root_bytes_compared=compared,
        canary_bytes_compared=count*192,same_oracle_saved_trace_replay=True,additional_native_calls=0)


@contextmanager
def load_frozen_library(library_path,object_path,*,expected_library_sha256):
    """Keep a sealed complete ELF and its loaded library alive for the call scope."""
    import errno
    import fcntl
    import os
    import _ctypes
    author.require(platform.system()=='Linux','Sealed native loading requires Linux')
    original=old.elf(Path(object_path).read_bytes())
    library_bytes=Path(library_path).read_bytes()
    author.require(hashlib.sha256(library_bytes).hexdigest()==expected_library_sha256,
                   'Library bytes differ from the verified build before loading')
    linked=old.elf(library_bytes)
    text=original['sections']['.text']['data'];section=linked['sections']['.text']
    author.require(section['data']==text,'Link changed ordinary native text')
    descriptor=None;library=None;function=None
    observed=dict(expected_sha256=expected_library_sha256,bytes=len(library_bytes),
                  descriptor_closed=False,dlclose_completed=False)
    try:
        descriptor=os.memfd_create('hepta-path-stat-root',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        written=0
        while written<len(library_bytes):
            count=os.write(descriptor,memoryview(library_bytes)[written:])
            author.require(count>0,'Incomplete sealed-library write')
            written+=count
        required=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
        fcntl.fcntl(descriptor,fcntl.F_ADD_SEALS,required)
        actual=fcntl.fcntl(descriptor,fcntl.F_GET_SEALS)
        author.require(actual&required==required,'Required library seals were not applied')
        observed.update(descriptor=descriptor,proc_path=f'/proc/self/fd/{descriptor}',
            memfd_link=os.readlink(f'/proc/self/fd/{descriptor}'),
            required_seals=required,actual_seals=actual,
            seal_bits={name:getattr(fcntl,name) for name in
                       ('F_SEAL_WRITE','F_SEAL_GROW','F_SEAL_SHRINK','F_SEAL_SEAL')})

        def verify_sealed():
            info=os.fstat(descriptor)
            author.require(info.st_size==len(library_bytes),'Sealed library size changed')
            chunks=[];offset=0
            while offset<len(library_bytes):
                chunk=os.pread(descriptor,min(65536,len(library_bytes)-offset),offset)
                author.require(bool(chunk),'Short sealed-library readback')
                chunks.append(chunk);offset+=len(chunk)
            captured=b''.join(chunks)
            author.require(captured==library_bytes and os.pread(descriptor,1,offset)==b'',
                           'Complete sealed-library bytes changed')
            seals=fcntl.fcntl(descriptor,fcntl.F_GET_SEALS)
            author.require(seals==actual,'Sealed-library seal mask changed')
            return dict(bytes=len(captured),sha256=hashlib.sha256(captured).hexdigest(),
                        actual_seals=seals,device=info.st_dev,inode=info.st_ino)

        observed['before_probes']=verify_sealed()
        probes=[]
        for name,operation,details in (
            ('write',lambda:os.pwrite(descriptor,library_bytes[:1],0),dict(offset=0,bytes=1)),
            ('shrink',lambda:os.ftruncate(descriptor,len(library_bytes)-1),
             dict(requested_bytes=len(library_bytes)-1)),
            ('grow',lambda:os.ftruncate(descriptor,len(library_bytes)+1),
             dict(requested_bytes=len(library_bytes)+1))):
            try:operation()
            except OSError as error:
                probes.append(dict(operation=name,errno=error.errno,
                                   errno_name=errno.errorcode.get(error.errno),**details))
                author.require(error.errno==errno.EPERM,'Unexpected sealed-library probe error')
            else:raise ValueError('Sealed-library '+name+' unexpectedly succeeded')
        observed['rejected_mutations']=probes
        observed['before_load']=verify_sealed()
        library=C.CDLL(observed['proc_path']);function=getattr(library,author.EXPORT)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        function.library=library
        address=C.cast(function,C.c_void_p).value
        text_address=address-linked['symbols'][author.EXPORT]['value']+section['address']
        loaded=C.string_at(text_address,len(text))
        author.require(loaded==text,'Loaded complete native text differs')
        function.loaded_text=(text_address,text)
        function.loaded_text_before=loaded
        function.sealed_library=observed
        function.verify_sealed_library=verify_sealed
        yield function
    finally:
        try:
            if library is not None:
                _ctypes.dlclose(library._handle)
                library._handle=0
                observed['dlclose_completed']=True
            if function is not None:function.library=None
        finally:
            if descriptor is not None:
                os.close(descriptor)
                try:os.fstat(descriptor)
                except OSError as error:
                    author.require(error.errno==errno.EBADF,'Unexpected closed-descriptor observation')
                    observed.update(descriptor_closed=True,closed_descriptor_errno=error.errno)
                else:raise ValueError('Sealed-library descriptor remained open')


def run_native(build_report,output):
    """Execute only the fully verified compiled HIA owner on guarded host arrays."""
    import vfs_path_stat_root_build_support as build
    author.require(platform.machine().lower() in ('x86_64','amd64'),'Native host must be x86-64')
    report_path=Path(build_report).resolve();raw=report_path.read_bytes();built=json.loads(raw)
    author.require(built.get('status')=='COMPILED','Expected completed native build')
    build.verify(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    sources=old.snapshot_inputs(output,old.input_paths(build))
    report=dict(schema='heptakernel.native-vfs-path-stat-root-host.v1',status='FAIL',
        build_report=build.identity(report_path),source_inputs=sources,output=str(output),native_calls=0,
        guest_executions=0,privileged_executions=0,runtime_integrated=False,full_linux_acceptance='HOLD')
    publications=0;statuses=Counter();groups=Counter();compared=0
    try:
        frozen_report=output/'frozen-build-report.json';frozen_report.write_bytes(raw)
        originals=dict(object=build.identity(built['objects']['path_stat_root']['path']),
                       library=built['shared_library'])
        copies=dict(object=output/'path-stat-root.o',library=output/'path-stat-root.so')
        for name,item in originals.items():
            copies[name].write_bytes(Path(item['path']).read_bytes())
            copied=build.identity(copies[name])
            author.require((copied['bytes'],copied['sha256'])==(item['bytes'],item['sha256']),
                           'Frozen native file differs')
        report['frozen_native_files']={name:build.identity(path) for name,path in copies.items()}
        report['original_native_files']=originals
        with load_frozen_library(copies['library'],copies['object'],
                                 expected_library_sha256=originals['library']['sha256']) as function:
            text_address,text=function.loaded_text
            report['sealed_library']=function.sealed_library
            before_text=output/'loaded-text-before.bin';before_text.write_bytes(function.loaded_text_before)
            report['executed_native']=dict(export=author.EXPORT,text_bytes=len(text),
                text_sha256=hashlib.sha256(text).hexdigest(),object_linked_loaded_text_equal=True,
                loaded_text_before=build.identity(before_text))
            with (output/'calls.jsonl.gz').open('wb') as raw_trace,gzip.GzipFile(fileobj=raw_trace,mode='wb',mtime=0) as trace:
                for index,case in enumerate(fixtures()):
                    wanted=expected(*case.before);require_known(case,wanted)
                    arrays=[];arguments=[];prefix=bytes(range(32));suffix=bytes(range(224,256))
                    for payload in case.before:
                        guarded=prefix+payload+suffix
                        array=(C.c_ubyte*len(guarded)).from_buffer_copy(guarded);arrays.append(array)
                        arguments.extend((C.addressof(array)+32,len(payload)))
                    result=int(function(*arguments));report['native_calls']+=1
                    images=tuple(bytes(a) for a in arrays)
                    after=tuple(image[32:-32] for image in images)
                    canaries=all(image[:32]==prefix and image[-32:]==suffix for image in images)
                    trace.write((json.dumps(dict(index=index,group=case.group,label=case.label,
                        actual_result=result,expected_result=wanted['status'],canaries_unchanged=canaries,
                        canaries_before=[item.hex() for _ in images for item in (prefix,suffix)],
                        canaries_after=[item.hex() for image in images for item in (image[:32],image[-32:])],
                        before=[x.hex() for x in case.before],after=[x.hex() for x in after]),sort_keys=True)+'\n').encode())
                    author.require(canaries and result==wanted['status'] and after==wanted['after'],
                                   'Native result or complete root mismatch: '+case.group+'/'+case.label)
                    publications+=int(wanted['publication']);statuses[str(old.signed(result))]+=1;groups[case.group]+=1
                    compared+=sum(map(len,after))
            build.verify(built)
            author.require(report_path.read_bytes()==raw,'Build report changed during native calls')
            author.require(frozen_report.read_bytes()==raw,'Frozen build report changed')
            old.reread_inputs(output,sources)
            for item in (*originals.values(),*report['frozen_native_files'].values()):
                author.require(build.identity(item['path'])==item,'Native object or library changed')
            loaded_after=C.string_at(text_address,len(text))
            after_text=output/'loaded-text-after.bin';after_text.write_bytes(loaded_after)
            author.require(loaded_after==text,'Loaded native text changed during calls')
            report['executed_native']['loaded_text_after']=build.identity(after_text)
            report['sealed_library']['after_calls']=function.verify_sealed_library()
            replay=replay_trace(output/'calls.jsonl.gz')
            author.require(replay['records']==report['native_calls'] and replay['publications']==publications
                           and replay['complete_root_bytes_compared']==compared
                           and replay['groups']==dict(groups) and replay['statuses']==dict(statuses),
                           'Saved trace totals differ from the native campaign')
            report.update(status='PASS',publications=publications,refusals=report['native_calls']-publications,
                statuses=dict(statuses),groups=dict(groups),complete_root_bytes_compared=compared,
                canary_bytes_compared=report['native_calls']*192,trace=build.identity(output/'calls.jsonl.gz'),
                trace_replay=replay,complete_native_text_bound=True,complete_loaded_text_reread=True,
                all_source_inputs_reread=True,complete_roots_and_canaries_compared=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:build.write_json(output/'report.json',report)
    print(json.dumps(report,sort_keys=True));return report


if __name__=='__main__':
    if '--native-report' in sys.argv:
        parser=argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--native-report',type=Path,required=True)
        parser.add_argument('--output',type=Path,required=True)
        args=parser.parse_args();run_native(args.native_report,args.output)
    else:unittest.main()
