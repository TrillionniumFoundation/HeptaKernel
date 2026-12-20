#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe all four boot-progress events on complete guarded runtime roots.

The oracle uses independent initial bytes and event-specific update sets. Event
14 is an ordinary native function return of one, never architectural user return.
"""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot progress qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_progress_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
SIZES=(512,)
GUARD=64
SOURCE_SHA256='1f07bce2686a1ce1e1149a57bf22afa7ab8a14c0600ba70b6581a62f19b2e148'
EVENTS=(2,4,11,14)
COUNTERS=(0,1,0xff,0x100,0xffff,0x10000,0x7fffffff,0x80000000,
          0xffffffff,1<<32,(1<<32)+1,(1<<63)-1,1<<63,MASK-1,MASK,0x0123456789abcdef)
PHASES=(0,1,14,MASK)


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
    return tuple(lengths)==SIZES and event in EVENTS


def prediction(before,lengths,event):
    """Independent full-root oracle; no HIA source or compiled result is read."""
    assert len(before)==len(lengths)==1 and 0<=event<=MASK
    assert len(before[0])>=512 and 0<=lengths[0]<=len(before[0])
    if not admitted(lengths,event):
        return MASK-21,list(map(bytes,before))
    runtime=bytearray(before[0])
    runtime[16:24]=event.to_bytes(8,'little')
    if event in (4,11):
        offset={4:56,11:104}[event]
        previous=int.from_bytes(before[0][offset:offset+8],'little')
        runtime[offset:offset+8]=((previous+1)&MASK).to_bytes(8,'little')
    return (1 if event==14 else 0),[bytes(runtime)]


def preserved_regions(event):
    return {2:((0,16),(24,488)),4:((0,16),(24,32),(64,448)),
            11:((0,16),(24,80),(112,400)),14:((0,16),(24,488))}[event]


def assert_preserved(before,after,lengths,event):
    if not admitted(lengths,event):
        assert after==before
    else:
        assert all(after[0][at:at+size]==before[0][at:at+size]
                   for at,size in preserved_regions(event))
        assert after[0][512:]==before[0][512:]


def seeded_roots(seed,name,import_count,entry_count,phase,*,lengths=SIZES):
    runtime=bytearray(hashlib.shake_256(seed+name.encode()+b'runtime').digest(max(512,lengths[0])))
    put(runtime,56,import_count);put(runtime,104,entry_count);put(runtime,16,phase)
    return [bytes(runtime)]


def shape_cases():
    return [(length,) for length in (0,1,511,513,520)]


def unknown_events():
    values=[0,1,3,5,10,12,13,15,MASK,1<<32,1<<63]
    values.extend((1<<bit)+event for bit in (32,47,63) for event in EVENTS)
    assert len(values)==len(set(values))==23 and not set(values)&set(EVENTS)
    return values


def planned_cases(seed):
    rows=[]
    def add(name,category,event,import_count,entry_count,phase,*,before=None,lengths=SIZES,replay_of=None):
        if before is None:
            before=seeded_roots(seed,name,import_count,entry_count,phase,lengths=lengths)
        rows.append(dict(name=name,category=category,event=event,before=list(map(bytes,before)),
                         lengths=tuple(lengths),replay_of=replay_of))
    for event in EVENTS:
        for ci,count in enumerate(COUNTERS):
            for pi,phase in enumerate(PHASES):
                add(f'boundary-{event}-{ci}-{pi}','boundary',event,count,count^MASK,phase)
    for event in EVENTS:
        for bit in range(64):
            add(f'import-bit-{event}-{bit}','single-bit',event,1<<bit,MASK^(1<<bit),bit)
            add(f'entry-bit-{event}-{bit}','single-bit',event,MASK^(1<<bit),1<<bit,bit)
            add(f'phase-bit-{event}-{bit}','single-bit',event,0x81234567ffffffff,0xfedcba9876543210,1<<bit)
    for index in range(64):
        values=hashlib.shake_256(seed+b'random-words'+str(index).encode()).digest(24)
        add(f'random-{index}','random',EVENTS[index%4],word(values,0),word(values,8),word(values,16))
    for event in EVENTS:
        for name,fill in (('zero',0),('ones',255),('walking',None)):
            before=[bytes([fill])*512 if fill is not None else bytes((i*37)&255 for i in range(512))]
            add(f'pattern-{event}-{name}','pattern',event,0,0,0,before=before)
    indexed={row['name']:row for row in rows}
    for ci in (0,1,13,14):
        previous=f'boundary-2-{ci}-0'
        for step,event in enumerate((4,11,4,11,2,14)):
            prior=indexed[previous]
            before=prediction(prior['before'],prior['lengths'],prior['event'])[1]
            name=f'repeat-{ci}-{step}'
            add(name,'repeat',event,0,0,0,before=before,replay_of=previous)
            indexed[name]=rows[-1];previous=name
    for event in unknown_events():
        add(f'unknown-{event}','unknown-event',event,0x81234567ffffffff,0xfedcba9876543210,MASK)
    for event in EVENTS:
        for lengths in shape_cases():
            add(f'shape-{event}-{lengths[0]}','shape',event,0x81234567ffffffff,
                0xfedcba9876543210,0x9e78654321abcdf0,lengths=lengths)
    assert len(rows)==len({row['name'] for row in rows})==1167
    assert sum(row['replay_of'] is not None for row in rows)==24
    return rows


def control_case(seed,name,lengths,event):
    roots=list(map(bytearray,seeded_roots(seed,'witness-'+name,0x81234567ffffffff,
        0xfeeabcddfffffffD,0x9e78654321abcdf0,lengths=lengths)))
    roots[0][0]=0x6b;roots[0][511]=0x9d
    return dict(name='witness-'+name,category='control-witness',event=event,
                before=list(map(bytes,roots)),lengths=tuple(lengths),replay_of=None)


CONTROL_ROWS = [
  {
    "name": "accept-wrong-root-shape",
    "function": "native_disk_init_boot_progress",
    "old": "runtime_wanted:usize = const() {\"value\":512}",
    "new": "runtime_wanted:usize = const() {\"value\":513}",
    "event": 2,
    "lengths": [
      513
    ]
  },
  {
    "name": "wrong-refusal-result",
    "function": "native_disk_init_boot_progress",
    "old": "invalid_result:u64 = const() {\"value\":18446744073709551594}",
    "new": "invalid_result:u64 = const() {\"value\":0}",
    "event": 2,
    "lengths": [
      513
    ]
  },
  {
    "name": "accept-unknown-event-zero",
    "function": "native_disk_init_boot_progress",
    "old": "wanted2:u64 = const() {\"value\":2}",
    "new": "wanted2:u64 = const() {\"value\":0}",
    "event": 0,
    "lengths": [
      512
    ]
  },
  {
    "name": "truncate-event-to-low-u32",
    "function": "native_disk_init_boot_progress",
    "old": "  branch shape_ok select2(runtime,event) invalid()",
    "new": "  low_event:u32 = int.cast(event) {\"mode\":\"wrap\"}\n  narrowed_event:u64 = int.cast(low_event) {\"mode\":\"wrap\"}\n  branch shape_ok select2(runtime,narrowed_event) invalid()",
    "event": 4294967300,
    "lengths": [
      512
    ]
  },
  {
    "name": "accept-high-word-event14",
    "function": "native_disk_init_boot_progress",
    "old": "wanted14:u64 = const() {\"value\":14}",
    "new": "wanted14:u64 = const() {\"value\":4294967310}",
    "event": 4294967310,
    "lengths": [
      512
    ]
  },
  {
    "name": "omit-phase-2",
    "function": "native_disk_init_boot_progress",
    "old": "memory_phase_saved:u32 = call(memory_runtime,memory_phase_at,memory_phase) {\"function\":\"boot_progress_write_word\"}",
    "new": "memory_phase_saved:u32 = const() {\"value\":0}",
    "event": 2,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-2",
    "function": "native_disk_init_boot_progress",
    "old": "memory_phase:u64 = const() {\"value\":2}",
    "new": "memory_phase:u64 = const() {\"value\":3}",
    "event": 2,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-offset-2",
    "function": "native_disk_init_boot_progress",
    "old": "memory_phase_at:usize = const() {\"value\":16}",
    "new": "memory_phase_at:usize = const() {\"value\":24}",
    "event": 2,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-result-2",
    "function": "native_disk_init_boot_progress",
    "old": "memory_result:u64 = const() {\"value\":0}",
    "new": "memory_result:u64 = const() {\"value\":1}",
    "event": 2,
    "lengths": [
      512
    ]
  },
  {
    "name": "omit-phase-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_phase_saved:u32 = call(import_runtime,import_phase_at,import_phase) {\"function\":\"boot_progress_write_word\"}",
    "new": "import_phase_saved:u32 = const() {\"value\":0}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_phase:u64 = const() {\"value\":4}",
    "new": "import_phase:u64 = const() {\"value\":5}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-offset-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_phase_at:usize = const() {\"value\":16}",
    "new": "import_phase_at:usize = const() {\"value\":24}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-result-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_result:u64 = const() {\"value\":0}",
    "new": "import_result:u64 = const() {\"value\":1}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "omit-phase-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_phase_saved:u32 = call(enter_runtime,enter_phase_at,enter_phase) {\"function\":\"boot_progress_write_word\"}",
    "new": "enter_phase_saved:u32 = const() {\"value\":0}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_phase:u64 = const() {\"value\":11}",
    "new": "enter_phase:u64 = const() {\"value\":12}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-offset-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_phase_at:usize = const() {\"value\":16}",
    "new": "enter_phase_at:usize = const() {\"value\":24}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-result-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_result:u64 = const() {\"value\":0}",
    "new": "enter_result:u64 = const() {\"value\":1}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "omit-phase-14",
    "function": "native_disk_init_boot_progress",
    "old": "returned_phase_saved:u32 = call(returned_runtime,returned_phase_at,returned_phase) {\"function\":\"boot_progress_write_word\"}",
    "new": "returned_phase_saved:u32 = const() {\"value\":0}",
    "event": 14,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-14",
    "function": "native_disk_init_boot_progress",
    "old": "returned_phase:u64 = const() {\"value\":14}",
    "new": "returned_phase:u64 = const() {\"value\":15}",
    "event": 14,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-phase-offset-14",
    "function": "native_disk_init_boot_progress",
    "old": "returned_phase_at:usize = const() {\"value\":16}",
    "new": "returned_phase_at:usize = const() {\"value\":24}",
    "event": 14,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-result-14",
    "function": "native_disk_init_boot_progress",
    "old": "returned_result:u64 = const() {\"value\":1}",
    "new": "returned_result:u64 = const() {\"value\":0}",
    "event": 14,
    "lengths": [
      512
    ]
  },
  {
    "name": "omit-counter-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_count_saved:u32 = call(import_runtime,import_count_at,import_next) {\"function\":\"boot_progress_write_word\"}",
    "new": "import_count_saved:u32 = const() {\"value\":0}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-counter-offset-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_count_at:usize = const() {\"value\":56}",
    "new": "import_count_at:usize = const() {\"value\":104}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "increment-counter-twice-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_one:u64 = const() {\"value\":1}",
    "new": "import_one:u64 = const() {\"value\":2}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "truncate-counter-4",
    "function": "native_disk_init_boot_progress",
    "old": "import_count:u64 = call(import_runtime,import_count_at) {\"function\":\"boot_progress_runtime_word\"}",
    "new": "import_full_count:u64 = call(import_runtime,import_count_at) {\"function\":\"boot_progress_runtime_word\"}\n  import_low_count:u32 = int.cast(import_full_count) {\"mode\":\"wrap\"}\n  import_count:u64 = int.cast(import_low_count) {\"mode\":\"wrap\"}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "omit-counter-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_count_saved:u32 = call(enter_runtime,enter_count_at,enter_next) {\"function\":\"boot_progress_write_word\"}",
    "new": "enter_count_saved:u32 = const() {\"value\":0}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "wrong-counter-offset-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_count_at:usize = const() {\"value\":104}",
    "new": "enter_count_at:usize = const() {\"value\":56}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "increment-counter-twice-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_one:u64 = const() {\"value\":1}",
    "new": "enter_one:u64 = const() {\"value\":2}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "truncate-counter-11",
    "function": "native_disk_init_boot_progress",
    "old": "enter_count:u64 = call(enter_runtime,enter_count_at) {\"function\":\"boot_progress_runtime_word\"}",
    "new": "enter_full_count:u64 = call(enter_runtime,enter_count_at) {\"function\":\"boot_progress_runtime_word\"}\n  enter_low_count:u32 = int.cast(enter_full_count) {\"mode\":\"wrap\"}\n  enter_count:u64 = int.cast(enter_low_count) {\"mode\":\"wrap\"}",
    "event": 11,
    "lengths": [
      512
    ]
  },
  {
    "name": "corrupt-counter-on-phase-only-2",
    "function": "native_disk_init_boot_progress",
    "old": "  memory_result:u64 = const() {\"value\":0}",
    "new": "  forbidden_at:usize = const() {\"value\":56}\n  forbidden_value:u64 = const() {\"value\":0}\n  forbidden_saved:u32 = call(memory_runtime,forbidden_at,forbidden_value) {\"function\":\"boot_progress_write_word\"}\n  memory_result:u64 = const() {\"value\":0}",
    "event": 2,
    "lengths": [
      512
    ]
  },
  {
    "name": "corrupt-counter-on-phase-only-14",
    "function": "native_disk_init_boot_progress",
    "old": "  returned_result:u64 = const() {\"value\":1}",
    "new": "  forbidden_at:usize = const() {\"value\":104}\n  forbidden_value:u64 = const() {\"value\":0}\n  forbidden_saved:u32 = call(returned_runtime,forbidden_at,forbidden_value) {\"function\":\"boot_progress_write_word\"}\n  returned_result:u64 = const() {\"value\":1}",
    "event": 14,
    "lengths": [
      512
    ]
  },
  {
    "name": "skip-last-counter-byte",
    "function": "boot_progress_runtime_word",
    "old": "boot_progress_v149:usize = const() {\"value\":8}",
    "new": "boot_progress_v149:usize = const() {\"value\":7}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "skip-first-publication-byte",
    "function": "boot_progress_write_word",
    "old": "boot_progress_v161:usize = const() {\"value\":0}",
    "new": "boot_progress_v161:usize = const() {\"value\":1}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "skip-last-publication-byte",
    "function": "boot_progress_write_word",
    "old": "boot_progress_v162:usize = const() {\"value\":8}",
    "new": "boot_progress_v162:usize = const() {\"value\":7}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "write-preserved-header",
    "function": "native_disk_init_boot_progress",
    "old": "  import_result:u64 = const() {\"value\":0}",
    "new": "  forbidden_at:usize = const() {\"value\":0}\n  forbidden_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(import_runtime,forbidden_at,forbidden_zero)\n  import_result:u64 = const() {\"value\":0}",
    "event": 4,
    "lengths": [
      512
    ]
  },
  {
    "name": "write-preserved-tail",
    "function": "native_disk_init_boot_progress",
    "old": "  import_result:u64 = const() {\"value\":0}",
    "new": "  forbidden_at:usize = const() {\"value\":511}\n  forbidden_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(import_runtime,forbidden_at,forbidden_zero)\n  import_result:u64 = const() {\"value\":0}",
    "event": 4,
    "lengths": [
      512
    ]
  }
]


def controls():
    assert len(CONTROL_ROWS)==len({row['name'] for row in CONTROL_ROWS})==36
    return CONTROL_ROWS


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
    expected=dict(kind=2,name=native.EXPORT,parameters=[7,1],result=1,
                  effects=14,register_words=3,calls=0,contract=1)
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
            lengths=list(case['lengths']),event=case['event'],
            allocation_bytes=list(map(len,case['before'])),before_sha256=list(map(sha,case['before'])),
            expected_difference=difference,replay_of=case['replay_of']))
    for case in planned_cases(seed):add(case,'original',case['name'])
    for control in controls():
        case=control_case(seed,control['name'],control['lengths'],control['event'])
        add(case,'control-witness','witness/'+control['name'])
        add(case,'compiled-control','control/'+control['name'],True)
    assert len(result)==len({row['id'] for row in result})==len(planned_cases(seed))+2*len(controls())
    return result

def load_function(path):
    path=Path(path);library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64];function.restype=C.c_uint64
    parsed=elf(path.read_bytes());section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    digest=sha(path.read_bytes())
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread


def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-boot-progress.md',*native.source_paths()}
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
        case=control_case(seed,control['name'],control['lengths'],control['event'])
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
            expected_result,expected=prediction(before,row['lengths'],row['event'])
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
    assert repeats==24 and refusals==sum(not admitted(row['lengths'],row['event']) for row in planned_cases(seed))+sum(not admitted(c['lengths'],c['event']) for c in controls())
    return dict(original_campaign_calls=counts['original'],original_control_witness_calls=counts['witness'],
        compiled_control_calls=counts['control'],normal_return_calls=sum(counts.values()),
        original_refusal_calls=refusals,repeated_same_allocation_calls=repeats,
        original_campaign_categories=categories,complete_owned_payload_bytes_replayed=payload_bytes,
        complete_guard_bytes_replayed=guard_bytes,exact_seeded_inventory_replayed=True,
        complete_attempt_and_return_journal_replayed=True,native_calls_added=0)




def protected_shapes():
    rows=[]
    for event in EVENTS:
        for lengths in shape_cases()+[((1<<32)+512,)]:
            rows.append(dict(name=f'shape-{event}-{lengths[0]}',lengths=list(lengths),event=event))
    for event in unknown_events():
        rows.append(dict(name=f'unknown-{event}',lengths=[512],event=event))
    assert len(rows)==len({row['name'] for row in rows})==47
    return rows


def protected_shape_child(library_path,output,early_read_control=False):
    """Instrument wrong-shape ABI entries with wholly inaccessible reserved roots.

    These mappings deliberately deny payload permission. They are separate raw-ABI
    instrumentation, not ordinary admitted writable views. Every declared extent,
    including the 4-GiB high-word probes, is fully reserved in the address space.
    """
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
    cases=[dict(name='early-payload-read',lengths=[512],event=(1<<32)+4)] if early_read_control else protected_shapes()
    report=dict(schema='heptakernel.disk-init-boot-progress-protected-shapes.v1',
        status='FAIL',library=identity(library_path),calls=[],
        deliberately_inaccessible_payloads=True,ordinary_mutbuf_entry=False,
        complete_declared_virtual_extents_reserved=True,guest_executions=0)
    def journal(row):
        with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
            stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush();os.fsync(stream.fileno())
    try:
        for case in cases:
            mappings=[];lengths=case['lengths']
            try:
                for size,length in zip(SIZES,lengths,strict=True):
                    extent=max(size,length);rounded=(extent+page-1)//page*page
                    total=rounded+2*page
                    address=libc.mmap(None,total,0,mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS|0x4000,-1,0)
                    assert address not in (None,C.c_void_p(-1).value),(case,C.get_errno())
                    mappings.append(dict(base=address,bytes=total,payload=address+page,
                        declared_length=length,reserved_payload_bytes=rounded))
                ranges=sorted((row['base'],row['base']+row['bytes']) for row in mappings)
                assert len(ranges)==1
                before=dict(name=case['name'],lengths=lengths,event=case['event'],mappings=mappings,stage='before_call')
                journal(before)
                actual=int(function(mappings[0]['payload'],lengths[0],case['event']))
                journal(dict(name=case['name'],stage='returned',actual=actual))
                assert not early_read_control,'early payload-read variant unexpectedly returned'
                assert actual==MASK-21
                report['calls'].append(dict(case,actual=actual,mappings=mappings,normal_return=True))
            finally:
                for row in mappings:assert libc.munmap(row['base'],row['bytes'])==0
        reread()
        report.update(status='PASS',native_calls=len(report['calls']),
            payload_reads_and_writes_excluded_by_protection=True,
            exact_cases=cases,loaded_native_text_reread=True)
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def protected_campaign(output,built,commands,tools):
    output=Path(output)
    process=[tools['python']['path'],'-I','-S','-B',str(Path(__file__).resolve())]
    def invoke(name,library,destination,control=False):
        argv=process+['--protected-shapes',str(library),str(destination)]
        if control:argv.append('--early-read-control')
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
    assert original['status']=='PASS' and original['native_calls']==47
    assert original['library']==built['shared_library']
    assert original['exact_cases']==protected_shapes()
    attempts=[json.loads(line) for line in (original_output/'attempts.jsonl').read_text().splitlines()]
    assert len(attempts)==94
    for index,(case,row) in enumerate(zip(protected_shapes(),original['calls'],strict=True)):
        assert row['normal_return'] is True and row['actual']==MASK-21
        assert {key:row[key] for key in case}==case
        assert attempts[2*index]==dict(name=case['name'],lengths=case['lengths'],event=case['event'],
            mappings=row['mappings'],stage='before_call')
        assert attempts[2*index+1]==dict(name=case['name'],stage='returned',actual=MASK-21)
        for length,mapping in zip(case['lengths'],row['mappings'],strict=True):
            assert mapping['declared_length']==length<=mapping['reserved_payload_bytes']
    control=dict(name='read-before-shape-gate',function=native.EXPORT,
        old='  runtime_bytes:usize = buffer.len(runtime)',
        new='  early_at:usize = const() {"value":0}\n  early_byte:u8 = buffer.load(runtime,early_at)\n  runtime_bytes:usize = buffer.len(runtime)')
    directory=output/'early-read-control';directory.mkdir()
    source=native.SOURCE.read_bytes();variant=changed_source(source,control)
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
    probe_output=directory/'protected-probe'
    run=invoke('protected-early-read',library,probe_output,True)
    assert run.returncode in (-11,-7),run.returncode
    attempts=[json.loads(line) for line in (probe_output/'attempts.jsonl').read_text().splitlines()]
    assert len(attempts)==1 and attempts[0]['name']=='early-payload-read'
    assert attempts[0]['stage']=='before_call' and attempts[0]['lengths']==[512] and attempts[0]['event']==(1<<32)+4
    assert not (probe_output/'report.json').exists()
    control_report=dict(schema='heptakernel.disk-init-boot-progress-early-read-control.v1',
        status='FAULT_OBSERVED',source_change=control,compiled=compiled,
        library=identity(library),text_binding=binding,signal=-run.returncode,
        attempts=identity(probe_output/'attempts.jsonl'),native_calls=1,normal_returns=0,
        machine_code_mutations=0,privileged_operations=False)
    native.write_json(directory/'report.json',control_report)
    assert inspect_caller(compiled)==Path(compiled['path']).read_bytes()
    assert Path(compiled['path']).with_suffix('.hepta').read_bytes()==variant
    assert binding==native.text_bindings({native.EXPORT:compiled},library)
    for generation in range(2):
        assert (directory/f'control.compile-{generation}.stdout').read_bytes()==Path(compiled['path']).read_bytes()
        assert (directory/f'control.compile-{generation}.stderr').read_bytes()==b''
    assert native.SOURCE.read_bytes()==source
    return dict(original_report=identity(original_path),
        original_attempts=identity(original_output/'attempts.jsonl'),original_calls=47,
        high_word_length_refusals=4,unknown_event_refusals=23,compiled_early_read_control=identity(directory/'report.json'),
        compiled_fault_entries=1,full_declared_virtual_extents_reserved=True,
        ordinary_mutbuf_entries=False,protection_catches_payload_reads_and_writes=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-boot-progress-host.v1',status='FAIL',output=str(output),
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
            expected_result,expected=prediction(before,lengths,case['event'])
            variant=metadata['kind']=='compiled-control'
            report['attempted_compiled_control_calls' if variant else 'attempted_original_calls']+=1
            before_guarded=[root.owner.raw for root in roots]
            journal(dict(metadata,stage='before_call',expected_result=expected_result))
            function=original_function if chosen is None else chosen
            actual=int(function(roots[0].pointer,lengths[0],case['event']))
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
                    lengths=list(lengths),event=case['event'],result=actual,
                    admitted_event=admitted(lengths,case['event']),normal_return=True,replay_of=case['replay_of'],
                    complete_owned_payload_bytes_compared=sum(map(len,bodies)),guard_bytes_compared=4*GUARD,
                    before_import_count=word(before[0],56),after_import_count=word(bodies[0],56),
                    before_entry_count=word(before[0],104),after_entry_count=word(bodies[0],104)))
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
            name=control['name'];witness=control_case(seed,name,control['lengths'],control['event'])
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
        assert any(row['admitted_event'] and row['event']==4 and row['before_import_count']==MASK and row['after_import_count']==0 for row in report['cases'])
        assert any(row['admitted_event'] and row['event']==11 and row['before_entry_count']==MASK and row['after_entry_count']==0 for row in report['cases'])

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
            unmodified_coordinator_calls=original_calls,unmodified_admitted_event_returns=admitted_calls,
            unmodified_refusals=refused,
            unmodified_shape_refusals=sum(tuple(row['lengths'])!=SIZES for row in report['cases']),
            unmodified_event_refusals=sum(tuple(row['lengths'])==SIZES and row['event'] not in EVENTS for row in report['cases']),
            original_event14_returns=sum(row['admitted_event'] and row['event']==14 and row['result']==1 for row in report['cases']),
            compiled_source_variants=control_calls,
            compiled_normal_return_calls=control_calls,total_native_coordinator_calls=original_calls+control_calls,
            original_campaign_categories=categories,repeated_same_allocation_calls=categories['repeat'],
            logical_root_bytes_per_admitted_call=sum(SIZES),guard_bytes_per_call=2*GUARD,
            preserved_runtime_bytes_by_event={str(event):sum(size for _,size in preserved_regions(event)) for event in EVENTS},
            full_declared_buffer_extents_allocated=True,full_u64_event_and_selected_counter_observed=True,
            both_selected_counter_wraps_observed=True,event14_is_ordinary_return_one=True,
            architectural_user_return=False,terminal_executions=0,
            host_observes_only_terminal_state=True,shape_gate_exact_source_bound=True,
            host_payload_read_order_observed=False,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            attempts=identity(output/'attempts.jsonl'),artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiler_or_native_gate_replacement=False,standalone_stack_receipt=built['stack'],
            standalone_stack_is_not_boot_stack_proof=True,
            full_runtime_binding_and_boot_stack_qualification_pending=True,
            protected_original_calls=protected['original_calls'],compiled_early_read_fault_entries=1,
            protected_high_word_length_refusals=4,deliberate_memory_faults=1,
            protected_unknown_event_refusals=23,
            instrumented_inaccessible_entries=48,invalid_memory_probes=48,
            total_native_function_entries=original_calls+control_calls+48)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','unmodified_coordinator_calls',
        'unmodified_admitted_event_returns','unmodified_refusals','compiled_normal_return_calls',
        'total_native_coordinator_calls','actual_device_io_calls','guest_executions')},sort_keys=True))


if __name__=='__main__':
    if len(sys.argv)>=2 and sys.argv[1]=='--protected-shapes':
        assert len(sys.argv) in (4,5)
        assert len(sys.argv)==4 or sys.argv[4]=='--early-read-control'
        protected_shape_child(sys.argv[2],sys.argv[3],len(sys.argv)==5)
    else:
        main()
