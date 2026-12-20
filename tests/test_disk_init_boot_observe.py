#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the real boot-observation owner against an independent byte oracle.

Every ordinary view owns its complete declared extent and tight sentinel guards.
Invalid raw-ABI probes reserve PROT_NONE extents in isolated processes. Compiled
source variants must return normally with an observed semantic difference; two
separate instrumented variants must fault before returning.
"""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot observation qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_observe_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
GUARD=64
SOURCE_SHA256='389fdcea37e8d7c82efc9898f1101659bf9bd1c59ccdf52fd4969957c4dce38d'
EVENTS=(0,1,2)
COUNTERS=(0,1,0xff,0x100,0xffff,0x10000,0x7fffffff,0x80000000,
          0xffffffff,1<<32,(1<<32)+1,(1<<63)-1,1<<63,MASK-1,MASK,0x0123456789abcdef)
VALUES=(0,1,1<<32,MASK)

def word(raw,at):
    return struct.unpack_from('<Q',raw,at)[0]


def put(raw,at,value):
    struct.pack_into('<Q',raw,at,value&MASK)


class Root:
    def __init__(self,raw):
        self.owner=C.create_string_buffer(self.guarded(raw),len(raw)+2*GUARD)
        self.pointer=C.addressof(self.owner)+GUARD
    @staticmethod
    def guarded(raw):
        return b'\x69'*GUARD+bytes(raw)+b'\xb7'*GUARD
    def read(self):
        raw=self.owner.raw
        assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
        return raw[GUARD:-GUARD]


def admitted(lengths,event):
    return tuple(lengths)==((512,) if event==2 else (16,)) and event in EVENTS


def prediction(before,lengths,event,value):
    """Independent byte oracle; neither HIA source nor native output is read."""
    assert len(before)==len(lengths)==1 and 0<=event<=MASK and 0<=value<=MASK
    assert 0<=lengths[0]<=len(before[0])
    if not admitted(lengths,event):
        return MASK-21,list(map(bytes,before))
    result=bytearray(before[0])
    if event==0:
        count=int.from_bytes(before[0][0:8],'little')
        result[0:8]=((count+1)&MASK).to_bytes(8,'little')
        status=0
    elif event==1:
        result[8:16]=value.to_bytes(8,'little');status=value
    else:
        result[232:240]=value.to_bytes(8,'little');status=0
    return status,[bytes(result)]


def preserved_regions(event):
    return {0:((8,8),),1:((0,8),),2:((0,232),(240,272))}[event]


def assert_preserved(before,after,lengths,event):
    if not admitted(lengths,event):
        assert after==before
    else:
        assert all(after[0][at:at+size]==before[0][at:at+size]
                   for at,size in preserved_regions(event))
        assert after[0][lengths[0]:]==before[0][lengths[0]:]


def seeded_roots(seed,name,count,status,*,lengths):
    size=max(16,lengths[0])
    raw=bytearray(hashlib.shake_256(seed+name.encode()+b'root').digest(size))
    put(raw,0,count);put(raw,8,status)
    return [bytes(raw)]


def unknown_events():
    values={3,4,14,255,MASK}
    values.update((1<<bit)+event for bit in (32,47,63) for event in EVENTS)
    assert not values&set(EVENTS)
    return sorted(values)


def shape_cases(event):
    return [(n,) for n in (0,1,8,15,16,17,231,232,239,240,511,512,513)
            if not admitted((n,),event)]


def planned_cases(seed):
    rows=[]
    def add(name,category,event,value,count,status,*,before=None,lengths=None,replay_of=None):
        if lengths is None:lengths=(512,) if event==2 else (16,)
        if before is None:before=seeded_roots(seed,name,count,status,lengths=lengths)
        rows.append(dict(name=name,category=category,event=event,value=value,
            before=list(map(bytes,before)),lengths=tuple(lengths),replay_of=replay_of))
    for ci,count in enumerate(COUNTERS):
        for si,status in enumerate(VALUES):
            for vi,value in enumerate(VALUES):
                add(f'begin-boundary-{ci}-{si}-{vi}','counter-boundary',0,value,count,status)
    for event in (1,2):
        for vi,value in enumerate(COUNTERS):
            for ci,count in enumerate(VALUES):
                add(f'value-boundary-{event}-{vi}-{ci}','value-boundary',event,value,count,MASK^value)
    for event in EVENTS:
        for bit in range(64):
            add(f'single-bit-{event}-{bit}','single-bit',event,1<<bit,1<<bit,MASK^(1<<bit))
    for index in range(96):
        data=hashlib.shake_256(seed+b'random-'+str(index).encode()).digest(24)
        add(f'random-{index}','random',EVENTS[index%3],word(data,0),word(data,8),word(data,16))
    for event in EVENTS:
        for name,fill in (('zero',0),('ones',255),('walking',None)):
            size=512 if event==2 else 16
            raw=bytes([fill])*size if fill is not None else bytes((i*37)&255 for i in range(size))
            add(f'pattern-{event}-{name}','pattern',event,MASK,0,0,before=[raw])
    indexed={row['name']:row for row in rows}
    for ci in (0,1,13,14):
        previous=f'begin-boundary-{ci}-0-0'
        for step,event in enumerate((0,1,0,1,1,0)):
            prior=indexed[previous]
            before=prediction(prior['before'],prior['lengths'],prior['event'],prior['value'])[1]
            name=f'repeat-{ci}-{step}'
            add(name,'repeat',event,COUNTERS[step],0,0,before=before,replay_of=previous)
            indexed[name]=rows[-1];previous=name
    previous='value-boundary-2-0-0'
    for step,value in enumerate(VALUES):
        prior=indexed[previous]
        before=prediction(prior['before'],prior['lengths'],prior['event'],prior['value'])[1]
        name=f'rsp-repeat-{step}'
        add(name,'repeat',2,value,0,0,before=before,replay_of=previous)
        indexed[name]=rows[-1];previous=name
    for length in (16,512):
        for event in unknown_events():
            add(f'unknown-{length}-{event}','unknown-event',event,MASK,0x81234567ffffffff,
                0xfedcba9876543210,lengths=(length,))
    for event in EVENTS:
        for lengths in shape_cases(event):
            add(f'shape-{event}-{lengths[0]}','shape',event,0x9e78654321abcdf0,
                0x81234567ffffffff,0xfedcba9876543210,lengths=lengths)
    assert len(rows)==len({row['name'] for row in rows})
    assert sum(row['replay_of'] is not None for row in rows)==28
    return rows


def control_case(seed,name,lengths,event,value):
    roots=seeded_roots(seed,'witness-'+name,0x81234567ffffffff,
        0x9e78654321abcdf0,lengths=lengths)
    if len(roots[0])>=512:
        raw=bytearray(roots[0]);raw[511]=0x9d;roots=[bytes(raw)]
    return dict(name='witness-'+name,category='control-witness',event=event,value=value,
                before=roots,lengths=tuple(lengths),replay_of=None)


CONTROL_ROWS = [
  {
    "name": "wrong-small-shape",
    "function": "native_disk_init_boot_observe",
    "old": "small_bytes:usize = const() {\"value\":16}",
    "new": "small_bytes:usize = const() {\"value\":17}",
    "event": 0,
    "lengths": [
      17
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-runtime-shape",
    "function": "native_disk_init_boot_observe",
    "old": "runtime_bytes:usize = const() {\"value\":512}",
    "new": "runtime_bytes:usize = const() {\"value\":513}",
    "event": 2,
    "lengths": [
      513
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-refusal-result",
    "function": "native_disk_init_boot_observe",
    "old": "invalid_result:u64 = const() {\"value\":18446744073709551594}",
    "new": "invalid_result:u64 = const() {\"value\":0}",
    "event": 3,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "truncate-event-to-u32",
    "function": "native_disk_init_boot_observe",
    "old": "  branch small small_begin(view,event,value) large_shape(view,event,value,root_bytes)",
    "new": "  low_event:u32 = int.cast(event) {\"mode\":\"wrap\"}\n  narrowed_event:u64 = int.cast(low_event) {\"mode\":\"wrap\"}\n  branch small small_begin(view,narrowed_event,value) large_shape(view,narrowed_event,value,root_bytes)",
    "event": 4294967298,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "accept-unknown-begin",
    "function": "native_disk_init_boot_observe",
    "old": "begin_selector:u64 = const() {\"value\":0}",
    "new": "begin_selector:u64 = const() {\"value\":3}",
    "event": 3,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "accept-unknown-status",
    "function": "native_disk_init_boot_observe",
    "old": "finish_selector:u64 = const() {\"value\":1}",
    "new": "finish_selector:u64 = const() {\"value\":4}",
    "event": 4,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "accept-unknown-rsp",
    "function": "native_disk_init_boot_observe",
    "old": "rsp_selector:u64 = const() {\"value\":2}",
    "new": "rsp_selector:u64 = const() {\"value\":14}",
    "event": 14,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "omit-count-publication",
    "function": "native_disk_init_boot_observe",
    "old": "count_saved:u32 = call(count_view,count_at,next_count) {\"function\":\"boot_observe_write_word\"}",
    "new": "count_saved:u32 = const() {\"value\":0}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "count-writes-status",
    "function": "native_disk_init_boot_observe",
    "old": "count_at:usize = const() {\"value\":0}",
    "new": "count_at:usize = const() {\"value\":8}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "increment-count-twice",
    "function": "native_disk_init_boot_observe",
    "old": "count_one:u64 = const() {\"value\":1}",
    "new": "count_one:u64 = const() {\"value\":2}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "truncate-prior-count",
    "function": "native_disk_init_boot_observe",
    "old": "prior_count:u64 = call(count_view,count_at) {\"function\":\"boot_observe_root_word\"}",
    "new": "full_count:u64 = call(count_view,count_at) {\"function\":\"boot_observe_root_word\"}\n  low_count:u32 = int.cast(full_count) {\"mode\":\"wrap\"}\n  prior_count:u64 = int.cast(low_count) {\"mode\":\"wrap\"}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-begin-result",
    "function": "native_disk_init_boot_observe",
    "old": "count_result:u64 = const() {\"value\":0}",
    "new": "count_result:u64 = const() {\"value\":1}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "begin-clobbers-status",
    "function": "native_disk_init_boot_observe",
    "old": "  count_result:u64 = const() {\"value\":0}",
    "new": "  forbidden_at:usize = const() {\"value\":8}\n  forbidden_zero:u64 = const() {\"value\":0}\n  forbidden_saved:u32 = call(count_view,forbidden_at,forbidden_zero) {\"function\":\"boot_observe_write_word\"}\n  count_result:u64 = const() {\"value\":0}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "omit-status-publication",
    "function": "native_disk_init_boot_observe",
    "old": "status_saved:u32 = call(status_view,status_at,status_value) {\"function\":\"boot_observe_write_word\"}",
    "new": "status_saved:u32 = const() {\"value\":0}",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "status-writes-count",
    "function": "native_disk_init_boot_observe",
    "old": "status_at:usize = const() {\"value\":8}",
    "new": "status_at:usize = const() {\"value\":0}",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "truncate-status-publication",
    "function": "native_disk_init_boot_observe",
    "old": "status_saved:u32 = call(status_view,status_at,status_value) {\"function\":\"boot_observe_write_word\"}",
    "new": "low_status:u32 = int.cast(status_value) {\"mode\":\"wrap\"}\n  narrow_status:u64 = int.cast(low_status) {\"mode\":\"wrap\"}\n  status_saved:u32 = call(status_view,status_at,narrow_status) {\"function\":\"boot_observe_write_word\"}",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "truncate-status-return",
    "function": "native_disk_init_boot_observe",
    "old": "  ret(status_value)",
    "new": "  low_result:u32 = int.cast(status_value) {\"mode\":\"wrap\"}\n  narrow_result:u64 = int.cast(low_result) {\"mode\":\"wrap\"}\n  ret(narrow_result)",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-status-return",
    "function": "native_disk_init_boot_observe",
    "old": "  ret(status_value)",
    "new": "  zero_result:u64 = const() {\"value\":0}\n  ret(zero_result)",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "status-clobbers-count",
    "function": "native_disk_init_boot_observe",
    "old": "  ret(status_value)",
    "new": "  forbidden_at:usize = const() {\"value\":0}\n  forbidden_zero:u64 = const() {\"value\":0}\n  forbidden_saved:u32 = call(status_view,forbidden_at,forbidden_zero) {\"function\":\"boot_observe_write_word\"}\n  ret(status_value)",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "omit-rsp-publication",
    "function": "native_disk_init_boot_observe",
    "old": "rsp_saved:u32 = call(runtime_view,rsp_at,runtime_value) {\"function\":\"boot_observe_write_word\"}",
    "new": "rsp_saved:u32 = const() {\"value\":0}",
    "event": 2,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-rsp-offset",
    "function": "native_disk_init_boot_observe",
    "old": "rsp_at:usize = const() {\"value\":232}",
    "new": "rsp_at:usize = const() {\"value\":224}",
    "event": 2,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "truncate-rsp-value",
    "function": "native_disk_init_boot_observe",
    "old": "rsp_saved:u32 = call(runtime_view,rsp_at,runtime_value) {\"function\":\"boot_observe_write_word\"}",
    "new": "low_rsp:u32 = int.cast(runtime_value) {\"mode\":\"wrap\"}\n  narrow_rsp:u64 = int.cast(low_rsp) {\"mode\":\"wrap\"}\n  rsp_saved:u32 = call(runtime_view,rsp_at,narrow_rsp) {\"function\":\"boot_observe_write_word\"}",
    "event": 2,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-rsp-return",
    "function": "native_disk_init_boot_observe",
    "old": "rsp_result:u64 = const() {\"value\":0}",
    "new": "rsp_result:u64 = const() {\"value\":1}",
    "event": 2,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "rsp-clobbers-runtime-tail",
    "function": "native_disk_init_boot_observe",
    "old": "  rsp_result:u64 = const() {\"value\":0}",
    "new": "  forbidden_at:usize = const() {\"value\":511}\n  forbidden_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(runtime_view,forbidden_at,forbidden_zero)\n  rsp_result:u64 = const() {\"value\":0}",
    "event": 2,
    "lengths": [
      512
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "skip-first-count-byte",
    "function": "boot_observe_root_word",
    "old": "boot_observe_v147:usize = const() {\"value\":0}",
    "new": "boot_observe_v147:usize = const() {\"value\":1}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "skip-last-count-byte",
    "function": "boot_observe_root_word",
    "old": "boot_observe_v149:usize = const() {\"value\":8}",
    "new": "boot_observe_v149:usize = const() {\"value\":7}",
    "event": 0,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "skip-first-status-byte",
    "function": "boot_observe_write_word",
    "old": "boot_observe_v161:usize = const() {\"value\":0}",
    "new": "boot_observe_v161:usize = const() {\"value\":1}",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "skip-last-status-byte",
    "function": "boot_observe_write_word",
    "old": "boot_observe_v162:usize = const() {\"value\":8}",
    "new": "boot_observe_v162:usize = const() {\"value\":7}",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  },
  {
    "name": "wrong-write-byte-shift",
    "function": "boot_observe_write_word",
    "old": "boot_observe_v165:usize = const() {\"value\":8}",
    "new": "boot_observe_v165:usize = const() {\"value\":7}",
    "event": 1,
    "lengths": [
      16
    ],
    "value": "18364758544493064720"
  }
]


def controls():
    assert len(CONTROL_ROWS)==len({row['name'] for row in CONTROL_ROWS})==29
    return [dict(row,value=int(row['value'])) for row in CONTROL_ROWS]


def changed_source(source,control):
    start=re.search(rb'^fn '+re.escape(control['function'].encode())+rb'\(',source,re.M)
    assert start is not None,control['name']
    end=source.index(b'\nend\n',start.start())+5
    body=source[start.start():end]
    old,new=control['old'].encode(),control['new'].encode()
    assert old!=new and body.count(old)==1,control['name']
    return source[:start.start()]+body.replace(old,new,1)+source[end:]


def inspect_caller(row):
    """Inspect every loaded source variant without invoking the original-source pin."""
    raw=Path(row['path']).read_bytes()
    assert sha(raw)==row['object_sha256']
    assert struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);text=parsed['sections']['.text']
    assert (len(text['data']),sha(text['data']))==(row['text_bytes'],row['text_sha256'])
    assert row['empty_PATH_identical_compiles']==2
    assert native.abi_records(Path(row['path']))==row['abi']
    assert len(row['abi'])==1
    expected=dict(kind=2,name=native.EXPORT,parameters=[7,1,1],result=1,
                  effects=14,register_words=4,calls=0,contract=1)
    assert {key:row['abi'][0][key] for key in expected}==expected
    exports={name for name,value in parsed['symbols'].items()
             if value['info']==18 and value['section']==text['index']}
    assert exports=={native.EXPORT}
    assert all(not value['size'] for value in parsed['sections'].values() if value['type'] in (4,9))
    metadata=parsed['sections']['.hia.abi']['data']
    assert len(metadata)==352 and metadata[:8]==b'HIALVW01'
    return raw


def compile_control(directory,compiler,source):
    row=native.unified.strict.compile_twice(Path(compiler),Path(directory),'control',source)
    inspect_caller(row)
    assert row['source_sha256']==sha(source)
    assert Path(row['path']).with_suffix('.hepta').read_bytes()==source
    return row


def inventory(seed):
    result=[]
    def add(case,kind,key,difference=False):
        result.append(dict(id=key,name=case['name'],kind=kind,category=case['category'],
            lengths=list(case['lengths']),event=case['event'],value=case['value'],
            allocation_bytes=list(map(len,case['before'])),before_sha256=list(map(sha,case['before'])),
            expected_difference=difference,replay_of=case['replay_of']))
    for case in planned_cases(seed):add(case,'original',case['name'])
    for control in controls():
        case=control_case(seed,control['name'],control['lengths'],control['event'],control['value'])
        add(case,'control-witness','witness/'+control['name'])
        add(case,'compiled-control','control/'+control['name'],True)
    assert len(result)==len({row['id'] for row in result})==len(planned_cases(seed))+2*len(controls())
    return result

def load_function(path):
    path=Path(path);library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64];function.restype=C.c_uint64
    parsed=elf(path.read_bytes());section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    digest=sha(path.read_bytes())
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread


def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-boot-observe.md',*native.source_paths()}
    pending,seen=[Path(__file__).resolve()],set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)




def verify_saved(path):
    """Replay complete owned roots and their call journal without native calls."""
    path=Path(path);seed=path.with_name('seed.bin').read_bytes();assert len(seed)==32
    recorded=json.loads(path.with_name('case-inventory.json').read_bytes())
    assert recorded==inventory(seed)
    expected_rows={row['id']:row for row in recorded}
    planned={case['name']:case for case in planned_cases(seed)}
    for control in controls():
        case=control_case(seed,control['name'],control['lengths'],control['event'],control['value'])
        planned['witness/'+control['name']]=case
        planned['control/'+control['name']]=case
    seen=set();outputs={};counts=dict(original=0,witness=0,control=0);categories={}
    refusals=repeats=payload_bytes=guard_bytes=0
    with gzip.open(path,'rt',encoding='utf-8') as stream, path.with_name('attempts.jsonl').open() as journal:
        for line in stream:
            row=json.loads(line);key=row['id'];assert key not in seen;seen.add(key)
            wanted=expected_rows[key];case=planned[key]
            assert {field:row[field] for field in wanted}==wanted and row['normal_return'] is True
            before_guarded=[bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==1
            for raw,size in zip(before_guarded+after_guarded,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=[raw[GUARD:-GUARD] for raw in before_guarded]
            after=[raw[GUARD:-GUARD] for raw in after_guarded]
            assert before==case['before'] and list(map(sha,before))==wanted['before_sha256']
            expected_result,expected=prediction(before,row['lengths'],row['event'],row['value'])
            assert row['expected_result']==expected_result
            equal=row['actual']==expected_result and after==expected
            assert equal is not row['expected_difference']
            begin=json.loads(next(journal));returned=json.loads(next(journal))
            assert begin==dict(wanted,stage='before_call',expected_result=expected_result)
            assert returned==dict(wanted,stage='returned',actual=row['actual'],
                                  after_guarded_sha256=list(map(sha,after_guarded)))
            ranges=row['allocation_ranges']
            assert len(ranges)==1 and ranges==sorted(ranges)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            assert sorted([address-GUARD,address+size+GUARD] for address,size in
                zip(row['addresses'],wanted['allocation_bytes'],strict=True))==ranges
            if row['kind']=='original':
                counts['original']+=1
                categories[row['category']]=categories.get(row['category'],0)+1
                if row['replay_of'] is not None:
                    previous=outputs[row['replay_of']]
                    assert before==previous['bodies'] and row['addresses']==previous['addresses']
                    repeats+=1
                outputs[key]=dict(bodies=after,addresses=row['addresses'])
            elif row['kind']=='control-witness':
                counts['witness']+=1
            else:
                assert row['kind']=='compiled-control';counts['control']+=1
            if row['kind']!='compiled-control':
                refusals+=not admitted(row['lengths'],row['event'])
                assert_preserved(before,after,row['lengths'],row['event'])
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=2*GUARD
        assert next(journal,None) is None
    assert seen==set(planned)==set(expected_rows)
    assert counts==dict(original=len(planned_cases(seed)),witness=len(controls()),control=len(controls()))
    assert repeats==28 and refusals==sum(not admitted(row['lengths'],row['event']) for row in planned_cases(seed))+sum(not admitted(c['lengths'],c['event']) for c in controls())
    return dict(original_campaign_calls=counts['original'],original_control_witness_calls=counts['witness'],
        compiled_control_calls=counts['control'],normal_return_calls=sum(counts.values()),
        original_refusal_calls=refusals,repeated_same_allocation_calls=repeats,
        original_campaign_categories=categories,complete_owned_payload_bytes_replayed=payload_bytes,
        complete_guard_bytes_replayed=guard_bytes,exact_seeded_inventory_replayed=True,
        complete_attempt_and_return_journal_replayed=True,native_calls_added=0)




def protected_shapes():
    rows=[]
    for event in EVENTS:
        for lengths in shape_cases(event):
            rows.append(dict(name=f'shape-{event}-{lengths[0]}',lengths=list(lengths),event=event,value=MASK))
        for bit in (32,40):
            size=512 if event==2 else 16
            rows.append(dict(name=f'high-length-{event}-{bit}',lengths=[(1<<bit)+size],event=event,value=MASK))
    for length in (16,512):
        for event in unknown_events():
            rows.append(dict(name=f'unknown-{length}-{event}',lengths=[length],event=event,value=MASK))
    assert len(rows)==len({row['name'] for row in rows})==70
    assert all(not admitted(row['lengths'],row['event']) for row in rows)
    return rows


def protected_shape_child(library_path,output,fault_control=None):
    """Use complete reserved PROT_NONE extents, outside ordinary writable views."""
    import mmap,os,resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    library_path=Path(library_path).resolve()
    library,function,reread=load_function(library_path)
    page=os.sysconf('SC_PAGE_SIZE');assert page>=4096 and page&(page-1)==0
    libc=C.CDLL(None,use_errno=True)
    libc.mmap.argtypes=[C.c_void_p,C.c_size_t,C.c_int,C.c_int,C.c_int,C.c_longlong]
    libc.mmap.restype=C.c_void_p
    libc.munmap.argtypes=[C.c_void_p,C.c_size_t];libc.munmap.restype=C.c_int
    fault_cases={
        'early-read':dict(name='early-read',lengths=[16],event=3,value=MASK),
        'truncate-length':dict(name='truncate-length',lengths=[(1<<32)+512],event=2,value=MASK)}
    assert fault_control is None or fault_control in fault_cases
    cases=protected_shapes() if fault_control is None else [fault_cases[fault_control]]
    report=dict(schema='heptakernel.disk-init-boot-observe-protected-shapes.v1',
        status='FAIL',library=identity(library_path),calls=[],
        deliberately_inaccessible_payloads=True,ordinary_mutbuf_entry=False,
        complete_declared_virtual_extents_reserved=True,guest_executions=0)
    def journal(row):
        with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
            stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush();os.fsync(stream.fileno())
    try:
        for case in cases:
            mappings=[];length=case['lengths'][0]
            try:
                extent=max(16,length);rounded=(extent+page-1)//page*page
                total=rounded+2*page
                address=libc.mmap(None,total,0,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS|0x4000,-1,0)
                assert address not in (None,C.c_void_p(-1).value),(case,C.get_errno())
                mappings.append(dict(base=address,bytes=total,payload=address+page,
                    declared_length=length,reserved_payload_bytes=rounded))
                journal(dict(case,mappings=mappings,stage='before_call'))
                actual=int(function(mappings[0]['payload'],length,case['event'],case['value']))
                journal(dict(name=case['name'],stage='returned',actual=actual))
                assert fault_control is None,'instrumented invalid-payload variant unexpectedly returned'
                assert actual==MASK-21
                report['calls'].append(dict(case,actual=actual,mappings=mappings,normal_return=True))
            finally:
                for row in mappings:assert libc.munmap(row['base'],row['bytes'])==0
        reread()
        report.update(status='PASS',native_calls=len(report['calls']),
            payload_reads_and_writes_excluded_by_protection=True,
            exact_cases=cases,loaded_native_text_reread=True)
    finally:
        native.write_json(output/'report.json',report)
    return report


def protected_campaign(output,built,commands,tools):
    output=Path(output)
    process=[tools['python']['path'],'-I','-S','-B',str(Path(__file__).resolve())]
    def invoke(name,library,destination,control=None):
        argv=process+['--protected-shapes',str(library),str(destination)]
        if control is not None:argv+=['--fault-control',control]
        run=subprocess.run(argv,capture_output=True,timeout=120)
        stdout,stderr=output/(name+'.stdout'),output/(name+'.stderr')
        stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
        commands.append(dict(argv=argv,returncode=run.returncode,stdout=identity(stdout),stderr=identity(stderr)))
        return run
    original_output=output/'protected-original'
    run=invoke('protected-original',built['shared_library']['path'],original_output)
    assert run.returncode==0 and run.stderr==b''
    original_path=original_output/'report.json'
    original=json.loads(original_path.read_bytes())
    assert original['status']=='PASS' and original['native_calls']==len(protected_shapes())
    assert original['library']==built['shared_library']
    assert original['exact_cases']==protected_shapes()
    attempts=[json.loads(line) for line in (original_output/'attempts.jsonl').read_text().splitlines()]
    assert len(attempts)==2*len(protected_shapes())
    for index,(case,row) in enumerate(zip(protected_shapes(),original['calls'],strict=True)):
        assert row['normal_return'] is True and row['actual']==MASK-21
        assert {key:row[key] for key in case}==case
        assert attempts[2*index]==dict(case,mappings=row['mappings'],stage='before_call')
        assert attempts[2*index+1]==dict(name=case['name'],stage='returned',actual=MASK-21)
        for length,mapping in zip(case['lengths'],row['mappings'],strict=True):
            assert mapping['declared_length']==length<=mapping['reserved_payload_bytes']
    variants=[
        dict(name='early-read',function=native.EXPORT,
             old='  root_bytes:usize = buffer.len(view)',
             new='  early_at:usize = const() {"value":0}\n  early_byte:u8 = buffer.load(view,early_at)\n  root_bytes:usize = buffer.len(view)'),
        dict(name='truncate-length',function=native.EXPORT,
             old='  root_bytes:usize = buffer.len(view)',
             new='  full_bytes:usize = buffer.len(view)\n  low_bytes:u32 = int.cast(full_bytes) {"mode":"wrap"}\n  root_bytes:usize = int.cast(low_bytes) {"mode":"wrap"}')]
    controls_saved=[];source=native.SOURCE.read_bytes()
    for change in variants:
        directory=output/('protected-control-'+change['name']);directory.mkdir()
        variant=changed_source(source,change)
        compiled=compile_control(directory,built['compilers']['disjoint']['path'],variant)
        assert compiled['abi']==built['caller']['abi']
        assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
        library=directory/'control.so'
        with sealed_objects([Path(compiled['path'])],[compiled['object_sha256']]) as sealed:
            argv=list(map(str,[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack',
                  '-o',str(library),*sealed['paths']]))
            run=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=sealed['descriptors'])
            stdout,stderr=directory/'link.stdout',directory/'link.stderr'
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv,returncode=run.returncode,stdout=identity(stdout),stderr=identity(stderr)))
            assert run.returncode==0 and run.stderr==b''
            verify_originals([Path(compiled['path'])],sealed['payloads'])
        assert elf(library.read_bytes())['sections']['.hia.abi']['data']==elf(Path(compiled['path']).read_bytes())['sections']['.hia.abi']['data']
        binding=native.text_bindings({native.EXPORT:compiled},library)
        probe=directory/'protected-probe'
        run=invoke('protected-'+change['name'],library,probe,change['name'])
        assert run.returncode in (-11,-7),run.returncode
        attempts=[json.loads(line) for line in (probe/'attempts.jsonl').read_text().splitlines()]
        assert len(attempts)==1 and attempts[0]['name']==change['name']
        assert attempts[0]['stage']=='before_call'
        assert not admitted(attempts[0]['lengths'],attempts[0]['event'])
        assert not (probe/'report.json').exists()
        control_report=dict(schema='heptakernel.disk-init-boot-observe-protected-control.v1',
            status='FAULT_OBSERVED',source_change=change,compiled=compiled,
            library=identity(library),text_binding=binding,signal=-run.returncode,
            attempts=identity(probe/'attempts.jsonl'),native_calls=1,normal_returns=0,
            machine_code_mutations=0,privileged_operations=False)
        native.write_json(directory/'report.json',control_report)
        assert inspect_caller(compiled)==Path(compiled['path']).read_bytes()
        assert Path(compiled['path']).with_suffix('.hepta').read_bytes()==variant
        assert binding==native.text_bindings({native.EXPORT:compiled},library)
        for generation in range(2):
            assert (directory/f'control.compile-{generation}.stdout').read_bytes()==Path(compiled['path']).read_bytes()
            assert (directory/f'control.compile-{generation}.stderr').read_bytes()==b''
        controls_saved.append(identity(directory/'report.json'))
    assert native.SOURCE.read_bytes()==source
    return dict(original_report=identity(original_path),
        original_attempts=identity(original_output/'attempts.jsonl'),original_calls=len(protected_shapes()),
        high_word_length_refusals=6,unknown_event_refusals=2*len(unknown_events()),
        compiled_protected_controls=controls_saved,compiled_fault_entries=len(variants),
        full_declared_virtual_extents_reserved=True,ordinary_mutbuf_entries=False,
        protection_catches_payload_reads_and_writes=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-boot-observe-host.v1',status='FAIL',output=str(output),
        runtime_qualified=False,boot_stack_qualified=False,
        intermediate_publication_order_observed=False,field_updates_are_atomic=False,
        physical_provenance_qualified=False,actual_device_io_calls=0,guest_executions=0,
        privileged_host_executions=0,provider_calls=0,deliberate_memory_faults=0,
        invalid_memory_probes=0,machine_code_mutations=0,full_linux_acceptance='HOLD',
        attempted_original_calls=0,actual_original_calls=0,attempted_compiled_control_calls=0,
        actual_compiled_control_calls=0,cases=[],compiled_controls=[])
    trace=None
    def save():native.write_json(output/'report.json',report)
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        assert built['binding']['source']['sha256']==SOURCE_SHA256
        assert (built['native_object_count'],built['external_provider_count'])==(1,0)
        gate=built['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        caller_raw=inspect_caller(built['caller'])
        original_metadata=elf(caller_raw)['sections']['.hia.abi']['data']
        assert elf(Path(built['shared_library']['path']).read_bytes())['sections']['.hia.abi']['data']==original_metadata
        report['native_report']=identity(args.native_report)
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={}
        for name in ('ld','nm'):
            path=shutil.which(name);assert path is not None,name
            tools[name]=identity(Path(path).resolve())
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        commands=[];report['commands']=commands
        def command(argv,*,pass_fds=()):
            argv=list(map(str,argv));run=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=pass_fds)
            index=len(commands);stdout,stderr=output/f'command-{index}.stdout',output/f'command-{index}.stderr'
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv,returncode=run.returncode,stdout=identity(stdout),stderr=identity(stderr)))
            assert run.returncode==0 and not run.stderr,commands[-1]
            return run.stdout

        def link_control(caller,destination):
            raw=inspect_caller(caller)
            paths,hashes=[Path(caller['path'])],[caller['object_sha256']]
            with sealed_objects(paths,hashes) as sealed:
                command([tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack',
                    '-o',destination,*sealed['paths']],pass_fds=sealed['descriptors'])
                verify_originals(paths,sealed['payloads'])
            assert not command([tools['nm']['path'],'-u',destination])
            assert elf(Path(destination).read_bytes())['sections']['.hia.abi']['data']==elf(raw)['sections']['.hia.abi']['data']
            return dict(library=identity(destination),text_binding=native.text_bindings({native.EXPORT:caller},destination))
        original_library,original_function,original_check=load_function(built['shared_library']['path'])
        retained_libraries=[(original_library,original_check)]
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        report['seed']=identity(output/'seed.bin')
        native.write_json(output/'case-inventory.json',inventory(seed))
        report['case_inventory']=identity(output/'case-inventory.json')
        inventory_by_id={row['id']:row for row in inventory(seed)}
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',compresslevel=6,mtime=0)
        def journal(row):
            with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n')
        def execute(case,key,*,chosen=None,reused_roots=None):
            metadata=inventory_by_id[key];before,lengths=case['before'],case['lengths']
            assert metadata['allocation_bytes']==list(map(len,before))
            assert all(0<=length<=len(raw) for raw,length in zip(before,lengths,strict=True))
            roots=[Root(raw) for raw in before] if reused_roots is None else reused_roots
            assert [root.read() for root in roots]==before
            addresses=[root.pointer for root in roots]
            ranges=sorted([C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)] for root in roots)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            expected_result,expected=prediction(before,lengths,case['event'],case['value'])
            variant=metadata['kind']=='compiled-control'
            report['attempted_compiled_control_calls' if variant else 'attempted_original_calls']+=1
            before_guarded=[root.owner.raw for root in roots]
            journal(dict(metadata,stage='before_call',expected_result=expected_result))
            function=original_function if chosen is None else chosen
            actual=int(function(roots[0].pointer,lengths[0],case['event'],case['value']))
            after_guarded=[root.owner.raw for root in roots]
            report['actual_compiled_control_calls' if variant else 'actual_original_calls']+=1
            journal(dict(metadata,stage='returned',actual=actual,after_guarded_sha256=list(map(sha,after_guarded))))
            bodies=[root.read() for root in roots]
            equal=actual==expected_result and bodies==expected
            assert equal is not metadata['expected_difference'],(key,actual,expected_result)

            row=dict(metadata,actual=actual,expected_result=expected_result,normal_return=True,
                addresses=addresses,allocation_ranges=ranges,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row,sort_keys=True)+'\n').encode());trace.flush()
            if not variant:
                assert_preserved(before,bodies,lengths,case['event'])
                report['cases'].append(dict(id=key,kind=metadata['kind'],category=case['category'],
                    lengths=list(lengths),event=case['event'],value=case['value'],result=actual,
                    admitted_event=admitted(lengths,case['event']),normal_return=True,replay_of=case['replay_of'],
                    complete_owned_payload_bytes_compared=sum(map(len,bodies)),guard_bytes_compared=2*GUARD,
                    before_count=word(before[0],0),after_count=word(bodies[0],0),
                    before_status=word(before[0],8),after_status=word(bodies[0],8)))
            observation=dict(actual=actual,expected_result=expected_result,normal_return=True,
                difference_observed=not equal,guards_unchanged=True,
                actual_root_sha256=list(map(sha,bodies)),expected_root_sha256=list(map(sha,expected)))
            return observation,bodies,roots
        outputs={}
        for case in planned_cases(seed):
            reused=None
            if case['replay_of'] is not None:
                previous=outputs[case['replay_of']]
                assert case['before']==previous['bodies']
                case['before']=previous['bodies'];reused=previous['roots']
            observed,bodies,roots=execute(case,case['name'],reused_roots=reused)
            outputs[case['name']]=dict(bodies=bodies,roots=roots)
        source=native.SOURCE.read_bytes();assert sha(source)==SOURCE_SHA256
        for index,control in enumerate(controls()):
            name=control['name'];witness=control_case(seed,name,control['lengths'],control['event'],control['value'])
            baseline,_,_=execute(witness,'witness/'+name);assert baseline['difference_observed'] is False
            directory=output/f'control-{index}';directory.mkdir()
            print(json.dumps(dict(stage='compile_control',name=name,index=index)),flush=True)
            compiled=compile_control(directory,built['compilers']['disjoint']['path'],changed_source(source,control))
            assert compiled['abi']==built['caller']['abi']
            linked=link_control(compiled,directory/'control.so')
            library,function,reread=load_function(linked['library']['path'])
            retained_libraries.append((library,reread))
            observed,_,_=execute(witness,'control/'+name,chosen=function)
            assert observed['difference_observed'] is True
            report['compiled_controls'].append(dict(name=name,native=compiled,linked=linked,
                original_witness=baseline,observation=observed,source_change=control))
            save()
        trace.close();trace=None
        replay=verify_saved(output/'calls.jsonl.gz')
        original_calls=len(report['cases']);control_calls=len(report['compiled_controls'])
        assert report['attempted_original_calls']==report['actual_original_calls']==original_calls
        assert report['attempted_compiled_control_calls']==report['actual_compiled_control_calls']==control_calls
        assert original_calls==len(planned_cases(seed))+len(controls()) and control_calls==len(controls())
        admitted_calls=sum(row['admitted_event'] for row in report['cases'])
        refused=original_calls-admitted_calls
        assert refused==sum(not admitted(row['lengths'],row['event']) for row in planned_cases(seed))+sum(not admitted(c['lengths'],c['event']) for c in controls())
        assert any(row['admitted_event'] and row['event']==0 and row['before_count']==MASK and row['after_count']==0 for row in report['cases'])
        assert any(row['admitted_event'] and row['event']==1 and row['result']==row['value']==MASK for row in report['cases'])
        assert any(row['admitted_event'] and row['event']==1 and row['result']==row['value']==1<<32 for row in report['cases'])

        protected=protected_campaign(output,built,commands,tools)
        report['protected_shapes']=protected
        native.verify(built);assert identity(args.native_report)==report['native_report']
        for library,check_loaded in retained_libraries:check_loaded()
        for row in report['compiled_controls']:
            compiled=row['native'];path=Path(compiled['path']);change=row['source_change']
            assert identity(row['linked']['library']['path'])==row['linked']['library']
            assert sha(path.read_bytes())==compiled['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes())==compiled['source_sha256']
            assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
            assert native.abi_records(path)==compiled['abi']==built['caller']['abi']
            inspect_caller(compiled)
            assert path.with_suffix('.hepta').read_bytes()==changed_source(source,change)
            assert native.text_bindings({native.EXPORT:compiled},row['linked']['library']['path'])==row['linked']['text_binding']
            for generation in range(2):
                assert path.with_name(f'control.compile-{generation}.stdout').read_bytes()==path.read_bytes()
                assert path.with_name(f'control.compile-{generation}.stderr').read_bytes()==b''
        assert native.SOURCE.read_bytes()==source
        assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
        for name,row in inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        for row in commands:
            assert identity(row['stdout']['path'])==row['stdout']
            assert identity(row['stderr']['path'])==row['stderr']
        assert identity(output/'seed.bin')==report['seed']
        assert identity(output/'case-inventory.json')==report['case_inventory']
        artifacts={str(path.relative_to(output)):identity(path)
                   for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
        native.write_json(output/'artifacts.json',artifacts)
        assert all(identity(output/name)==row for name,row in artifacts.items())
        campaign=[row for row in report['cases'] if row['kind']=='original']
        categories={}
        for row in campaign:categories[row['category']]=categories.get(row['category'],0)+1

        report.update(status='PASS',original_campaign_calls=len(campaign),
            original_control_witness_calls=original_calls-len(campaign),
            unmodified_owner_calls=original_calls,unmodified_admitted_event_returns=admitted_calls,
            unmodified_refusals=refused,
            compiled_source_variants=control_calls+protected['compiled_fault_entries'],
            compiled_normal_return_calls=control_calls,total_guarded_normal_returns=original_calls+control_calls,
            total_native_normal_returns=original_calls+control_calls+protected['original_calls'],
            original_campaign_categories=categories,repeated_same_allocation_calls=categories['repeat'],
            logical_root_bytes_by_event={'0':16,'1':16,'2':512},guard_bytes_per_call=2*GUARD,
            preserved_root_bytes_by_event={str(event):sum(size for _,size in preserved_regions(event)) for event in EVENTS},
            full_declared_buffer_extents_allocated=True,full_u64_event_count_value_and_status_observed=True,
            counter_wrap_observed=True,count_ignores_value_observed=True,
            complete_status_return_observed=True,captured_rsp_is_opaque_data=True,
            architectural_user_return=False,terminal_executions=0,
            host_observes_only_terminal_state=True,shape_gate_exact_source_bound=True,
            host_payload_read_order_observed=False,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            attempts=identity(output/'attempts.jsonl'),artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiler_or_native_gate_replacement=False,standalone_stack_receipt=built['stack'],
            standalone_stack_is_not_boot_stack_proof=True,
            full_runtime_binding_and_boot_stack_qualification_pending=True,
            protected_original_calls=protected['original_calls'],
            compiled_protected_fault_entries=protected['compiled_fault_entries'],
            protected_high_word_length_refusals=protected['high_word_length_refusals'],
            deliberate_memory_faults=protected['compiled_fault_entries'],
            protected_unknown_event_refusals=protected['unknown_event_refusals'],
            instrumented_inaccessible_entries=protected['original_calls']+protected['compiled_fault_entries'],
            invalid_memory_probes=protected['original_calls']+protected['compiled_fault_entries'],
            total_native_function_entries=original_calls+control_calls+protected['original_calls']+protected['compiled_fault_entries'])
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','unmodified_owner_calls',
        'unmodified_admitted_event_returns','unmodified_refusals','compiled_normal_return_calls',
        'total_native_normal_returns','actual_device_io_calls','guest_executions')},sort_keys=True))


if __name__=='__main__':
    if len(sys.argv)>=2 and sys.argv[1]=='--protected-shapes':
        assert len(sys.argv) in (4,6)
        assert len(sys.argv)==4 or sys.argv[4]=='--fault-control'
        protected_shape_child(sys.argv[2],sys.argv[3],None if len(sys.argv)==4 else sys.argv[5])
    else:
        main()
