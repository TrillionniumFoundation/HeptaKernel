#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent normalized-open semantics over the retained complete memory oracle.

The original memory simulation is reused with one private globals dictionary:
only its expected_open function differs.  No historical module, oracle globals,
native result, guest observation or allocator receipt constructs an expectation.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import struct
import sys
from types import FunctionType
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized-open memory qualification requires Python assertions')
import disk_init_owned_open_runtime_support as retained
from disk_init_owned_open_runtime_support import (
    PAGE,ANON,MASK,HIGH,PRIVATE_REQUEST,PLANNER_REQUEST,PLAN,PATH_REQUEST,PATH_PLAN,
    PATH_BYTES,ROOT,words,sha,Memory,owned_path_start,STAT_BYTES,GUARD,SNAPSHOT_BYTES,
    support,rw,paths,path_reference,open_reference)
PREDECESSOR_ORACLE_SHA256='b54d8034b5288ca9b8f02752f0578a06eb7be96c8279b38894e9a14b55cee53e'
O_CREAT,O_DIRECTORY=64,65536
FLAG_PROFILE=dict(supported_mask=591363,tested_create_directory_combination=65600,
    standalone_create_supported=False,opath_supported=False,tmpfile_supported=False,
    outside_profile_linux_errno_equivalence=False)


def expected_open(q,user,state):
    """Bounded resident namespace semantics, independent of the HIA control flow."""
    q,user,state=bytes(q),bytes(user),bytes(state)
    def result(value,after=state,phase='refusal'):
        return dict(status=value&MASK,signed_status=value,after=(q,user,after),phase=phase)
    if (len(q),len(user),len(state))!=(224,PAGE,9024):return result(-5,phase='shape')
    nr=struct.unpack_from('<Q',q)[0]
    if nr not in (2,257):return result(-38,phase='number')
    pointer=struct.unpack_from('<Q',q,24 if nr==2 else 32)[0]
    flags=struct.unpack_from('<Q',q,32 if nr==2 else 40)[0]&0xffffffff
    if flags&(O_CREAT|O_DIRECTORY)==O_CREAT|O_DIRECTORY:
        return result(-22,phase='create-directory-flags')
    directory=(-100)&0xffffffff if nr==2 else struct.unpack_from('<Q',q,24)[0]&0xffffffff
    captured,name=path_reference.capture_name(user,pointer)
    if not path_reference.graph_valid(state):return result(-5,phase='canonical-graph')
    model=rw.decode_file_state(state)
    fd=next((i for i,row in enumerate(model.fds) if row[1] is None),None)
    obj=next((i for i,row in enumerate(model.ofds) if row[1] is None),None)
    if fd is None or obj is None:return result(-24,phase='descriptor-capacity')
    if model.fds[fd][0]==MASK or model.ofds[obj][0]==MASK:return result(-75,phase='descriptor-generation')
    if captured:return result(captured,phase='capture')
    catalog=path_reference.namespace_rows(q[128:])
    if catalog is None:return result(-5,phase='namespace')
    if flags&3==3:return result(-22,phase='access-flags')
    if flags&~591363:return result(-95,phase='unsupported-flags')
    absolute=name.startswith(b'/')
    if not absolute and directory!=((-100)&0xffffffff):return result(-95,phase='directory')
    relative=name.lstrip(b'/') if absolute else name
    component,separator,_=relative.partition(b'/')
    if not component or component in (b'.',b'..'):return result(-95,phase='component')
    inode=next((inode for inode,label in catalog if label==component),None)
    if inode is None:return result(-2,phase='lookup')
    if separator or flags&O_DIRECTORY:return result(-20,phase='regular-file-directory')
    if not path_reference.pin_valid(state) or path_reference.active_writer(state):return result(-5,phase='execution-pin')
    active=struct.unpack_from('<Q',state,9008)[0]
    code=open_reference.expected_open(model,inode,flags,active)
    return result(code,model.encode()+state[8992:],phase='publish' if code>=0 else 'open-gate')


def plan(variant):
    rows=[];snapshot_slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0,path=None,wanted=None):
        nonlocal snapshot_slot
        assert 0<=fill<=SNAPSHOT_BYTES and 0<=snapshot<=SNAPSHOT_BYTES
        slot=snapshot_slot if snapshot else 0
        if snapshot:snapshot_slot+=1
        row=dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,r10=r10&MASK,
            r8=r8&MASK,r9=r9&MASK,action=fill|(snapshot<<16)|(slot<<24),fill_count=fill,
            snapshot_count=snapshot,snapshot_slot=slot,guard_bytes=GUARD)
        if path is not None:row['path_hex']=path.hex()
        if wanted is not None:row['expected_result']=wanted
        rows.append(row)
    def opening(label,nr,address,flags=2,*,directory=-100,path=None,wanted=None,high=False):
        if nr==2:add(label,nr|(HIGH if high else 0),address,flags,0x1166223388554477,0x9abcde00aa55bb66,
            path=path,wanted=wanted)
        else:add(label,nr|(HIGH if high else 0),directory,address,flags,0x1166223388554477,
            path=path,wanted=wanted)
    def seek(label,fd,offset=0,whence=0,wanted=None):add(label,8,fd,offset,whence,wanted=wanted)
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE,wanted=0)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights,wanted=0)
    if variant=='a':
        opening('normalized-initial-alpha',2,support.DATA+12800,HIGH|2|524288,path=b'////alpha\0',wanted=0,high=True)
        add('read-normalized-alpha',0,0,support.DATA+9000,64,fill=96,snapshot=96,wanted=64)
        seek('seek-alpha-before-write',0,wanted=0)
        add('write-normalized-alpha',HIGH|1,HIGH,support.DATA+9000,47,fill=96,snapshot=96,wanted=47)
        seek('seek-alpha-after-write',0,wanted=0)
        add('read-back-normalized-alpha',0,0,support.DATA+9000,64,fill=96,snapshot=96,wanted=64)
        mmap('map-three',3);unmap('release-middle-owner',1,1);mmap('map-noncontiguous-pair',2)
        cross=ANON+4*PAGE-3;normal=ANON+3*PAGE+512
        opening('normalized-noncontiguous-beta-truncate',257,cross,HIGH|2|512|524288,path=b'////beta\0',wanted=1,high=True)
        add('write-normalized-beta',1,1,ANON+3*PAGE+128,37,fill=96,snapshot=96,wanted=37)
        seek('seek-beta-to-start',1,wanted=0)
        add('read-back-normalized-beta',0,1,ANON+3*PAGE+256,64,fill=96,snapshot=96,wanted=37)
        protect('readonly-second-path-page',4,1,1)
        opening('normalized-readonly-beta-append',2,cross,2|1024,wanted=2)
        add('append-through-normalized-description',1,2,ANON+3*PAGE+128,11,fill=64,snapshot=64,wanted=11)
        seek('original-beta-cursor',1,0,1,wanted=37);seek('append-description-cursor',2,0,1,wanted=48)
        add('close-append-description',3,2,wanted=0)
        opening('regular-file-trailing-slash',257,normal,path=b'alpha/\0',wanted=-20)
        opening('regular-file-repeated-trailing-slashes',2,normal,path=b'alpha//\0',wanted=-20)
        opening('regular-file-intermediate-component',257,normal,path=b'alpha/child\0',wanted=-20)
        opening('missing-first-component-before-suffix',2,normal,path=b'missing//\0',wanted=-2)
        opening('directory-flag-existing-regular',257,normal,2|O_DIRECTORY,path=b'alpha\0',wanted=-20)
        opening('directory-flag-missing',2,normal,O_DIRECTORY,path=b'missing\0',wanted=-2)
        opening('standalone-create-remains-unsupported',257,normal,O_CREAT,wanted=-95)
        add('close-beta',3,1,wanted=0);unmap('release-all-anonymous',0,5)
        add('close-alpha',3,0,wanted=0)
        opening('legacy-double-leading-slash',2,support.COPY+30,wanted=0)
        add('read-legacy-normalized-alpha',0,0,support.DATA+9000,19,fill=64,snapshot=64,wanted=19)
        add('close-legacy-alpha',3,0,wanted=0);add('final-getpid',39,wanted=1)
    else:
        assert variant=='b';mmap('map-two',2)
        edge=ANON+2*PAGE-5;normal=ANON+PAGE+100;first=ANON+100
        opening('create-directory-existing',257,normal,O_CREAT|O_DIRECTORY,path=b'alpha\0',wanted=-22)
        opening('create-directory-unmapped',2,ANON+4*PAGE,O_CREAT|O_DIRECTORY,wanted=-22)
        opening('create-directory-short-unterminated',257,edge,HIGH|O_CREAT|O_DIRECTORY,path=b'alpha',wanted=-22,high=True)
        opening('directory-existing',2,normal,O_DIRECTORY,path=b'alpha\0',wanted=-20)
        opening('directory-missing',257,normal,O_DIRECTORY,path=b'missing\0',wanted=-2)
        opening('prime-first-owned-page',2,first,path=b'///alpha\0',wanted=0)
        add('close-priming-description',3,0,wanted=0);protect('protect-first-page-none',0,1,0)
        opening('create-directory-protected-none',257,first,O_CREAT|O_DIRECTORY,wanted=-22)
        opening('plain-protected-none',2,first,wanted=-14);protect('restore-first-page-rights',0,1,3)
        for fd in range(8):
            opening('fill-descriptor-'+str(fd),2 if fd%2 else 257,normal,HIGH|2,
                path=b'///alpha\0',wanted=fd,high=bool(fd%2))
        opening('capacity-before-unmapped-path',2,ANON+4*PAGE,wanted=-24)
        opening('create-directory-before-capacity-unmapped',257,ANON+4*PAGE,O_CREAT|O_DIRECTORY,wanted=-22)
        opening('create-directory-before-capacity-full64',2,normal,O_CREAT|O_DIRECTORY,path=b'x'*64,wanted=-22)
        opening('create-directory-before-capacity-empty',257,normal,O_CREAT|O_DIRECTORY,path=b'\0',wanted=-22)
        add('close-all-descriptors',436,0,7,0,wanted=0)
        opening('full64-with-capacity-available',257,normal,path=b'x'*64,wanted=-36)
        opening('short-prefix-with-capacity-available',2,edge,path=b'alpha',wanted=-14)
        opening('empty-with-capacity-available',257,normal,path=b'\0',wanted=-2)
        unmap('release-two',0,2);add('final-getpid',39,wanted=1)
    for row in rows:
        number=row['nr']&0xffffffff
        if number in (2,257):
            flags=row['rsi' if number==2 else 'rdx']&0xffffffff
            assert flags&~(FLAG_PROFILE['supported_mask']|O_CREAT)==0
    assert len(rows)<=42 and snapshot_slot*SNAPSHOT_BYTES<3500
    assert support.RESULT_OFFSET+len(rows)*160<8192
    return rows


def user_program(output,frozen,variant):
    assert variant in ('a','b')
    result=paths.user_program(output,frozen,variant,rows=plan(variant))
    result['variant']='normalized-'+variant
    support.write_json(Path(output)/'program.json',result)
    return result


def memory_oracle_binding():
    raw=Path(retained.__file__).resolve().read_bytes()
    assert hashlib.sha256(raw).hexdigest()==PREDECESSOR_ORACLE_SHA256
    assert retained.expected_open is _original_expected_open
    return dict(predecessor=support.identity(Path(retained.__file__).resolve()),
        complete_memory_function_identical=True,private_semantics_binding=True,
        historical_module_globals_unchanged=True,observations_construct_expectations=False)


_original_expected_open=retained.expected_open
_memory_globals=dict(vars(retained),expected_open=expected_open)
_memory_expected=FunctionType(retained.expected.__code__,_memory_globals,'normalized_complete_memory_expected')


def expected(fixture,initial,claimed):
    memory_oracle_binding()
    result=_memory_expected(fixture,initial,claimed)
    rows={row['label']:row for row in result['rows']}
    if fixture['program']['variant']=='normalized-a':
        for label in ('normalized-noncontiguous-beta-truncate','normalized-readonly-beta-append'):
            segments=rows[label]['path_segments']
            assert len(segments)==2 and segments[1][1]!=segments[0][1]+PAGE
    else:
        assert fixture['program']['variant']=='normalized-b'
        early=[row for label,row in rows.items() if label.startswith('create-directory-')]
        assert len(early)==7
        for row in early:
            assert row['signed_result']==-22 and row['state_before']==row['state_after']
            assert row['legacy_before']==row['legacy_after']
        assert rows['capacity-before-unmapped-path']['signed_result']==-24
        assert rows['plain-protected-none']['signed_result']==-14
    return result
