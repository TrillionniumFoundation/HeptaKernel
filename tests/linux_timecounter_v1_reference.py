#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""File-only provenance and ABI contract for original Linux timecounter C.

This source preparation module does not compile or load a library. The future
native campaign must provide separately captured compiler and target evidence.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LOCK='compatibility/native-linux-timecounter-v1-linux-source-lock.json'
LOCK_SHA256='ab47e26b9777b9b87080293b9bd4e0f64b9a6009f0c24020cd686dc907bf2c58'
SOURCE='tests/linux_timecounter_v1_reference.c'
COMMIT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
EXPORTS=('oracle_timecounter_init','oracle_timecounter_read','oracle_timecounter_cyc2time')
BUILD_FLAGS=('-std=gnu11','-O2','-fPIC','-shared','-fvisibility=hidden',
             '-fno-builtin','-fno-stack-protector','-fno-ident',
             '-fno-strict-aliasing','-fno-strict-overflow',
             '-fno-asynchronous-unwind-tables','-fno-unwind-tables',
             '-Wl,--no-undefined','-Wl,-z,defs','-Wl,--build-id=none')
REGIONS=('__u32','__u64','u32','u64','unlikely','cyclecounter','timecounter',
         'cyclecounter_cyc2ns','cc_cyc2ns_backwards','timecounter_cyc2time',
         'timecounter_init','timecounter_read_delta','timecounter_read')

def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def _same(raw,expected):
    actual=identity(raw)
    if any(actual[k]!=expected[k] for k in actual):
        raise ValueError(('original-C identity',actual,expected))

def load_lock(root=ROOT):
    raw=(Path(root)/LOCK).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=LOCK_SHA256:
        raise ValueError('The frozen original-C source lock changed')
    result=json.loads(raw)
    if result['repository']!='gregkh/linux' or result['commit']!=COMMIT:
        raise ValueError('Original stable Linux provenance')
    return result

def source_paths(root=ROOT):
    lock=load_lock(root)
    return sorted({LOCK,SOURCE,'tests/linux_timecounter_v1_reference.py',
                   'tests/test_linux_timecounter_v1_reference.py',
                   *(x['local_path'] for x in lock['files'])})

def c_signatures():
    return {
        EXPORTS[0]:{'parameters':['const-void-pointer','void-pointer','void-pointer'],'result':'void'},
        EXPORTS[1]:{'parameters':['void-pointer','unsigned-long-long64','void-pointer'],'result':'unsigned-long-long64'},
        EXPORTS[2]:{'parameters':['const-void-pointer','unsigned-long-long64','void-pointer'],'result':'unsigned-long-long64'},
    }

def reference_source(root=ROOT):
    root=Path(root); lock=load_lock(root); originals={}
    if len(lock['files'])!=15 or tuple(x['name'] for x in lock['definitions'])!=REGIONS:
        raise ValueError('Original source closure inventory')
    for item in lock['files']:
        raw=(root/item['local_path']).read_bytes(); _same(raw,item)
        originals[item['local_path']]=raw
    raw=lock['preamble']['utf8'].encode(); _same(raw,lock['preamble'])
    for item in lock['definitions']:
        original=originals[item['local_path']]
        region=item['utf8'].encode(); _same(region,item)
        start=item['byte_offset']
        if original[start:start+len(region)]!=region or original[:start].count(b'\n')+1!=item['first_line']:
            raise ValueError(('Original region location',item['name']))
        raw+=('\n/* Exact original region: '+item['name']+' */\n').encode()
        if len(raw)!=item['translation_unit_offset']:
            raise ValueError('Original region TU offset')
        raw+=region+b'\n'
    bridge=lock['wrappers']['utf8'].encode(); _same(bridge,lock['wrappers'])
    raw+=b'\n'+bridge
    _same(raw,lock['translation_unit'])
    if (root/SOURCE).read_bytes()!=raw:
        raise ValueError('Exact retained translation unit changed')
    return raw

def check(root=ROOT):
    lock=load_lock(root); raw=reference_source(root)
    return {'status':'SOURCE_PROVENANCE_ONLY','translation_unit':identity(raw),
            'whole_original_files':15,'original_regions':13,
            'original_region_bytes':sum(x['bytes'] for x in lock['definitions']),
            'exports':c_signatures(),'actual_C_compilations':0,'actual_C_calls':0,
            'actual_HIA_calls':0,'actual_guest_boots':0}
