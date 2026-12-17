#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the original boot storage preparation on complete guarded host roots.

The oracle clears exactly 256 context bytes and independently publishes three
little-endian runtime words. Compiled source variants return normally; no device
provider, privileged instruction or guest is substituted into this campaign.
"""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Storage-preparation qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_storage_prepare_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
SIZES=(256,512)
GUARD=64
SOURCE_SHA256='81c0da97d546efb591e9299c0a30877b6a1a558147be9281b0ffcc27f79fbcb9'
COUNTERS=(0,1,0xff,0x100,0xffff,0x10000,0x7fffffff,0x80000000,
          0xffffffff,1<<32,(1<<32)+1,(1<<63)-1,1<<63,MASK-1,MASK,0x0123456789abcdef)
PHASES=(0,1,3,MASK)
MARKERS=(0,1,1<<63,MASK)
PRESERVED=((0,16),(24,24),(56,88),(152,360))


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


def prediction(before,lengths):
    """Compute complete expected bytes from independent supplied initial roots."""
    assert len(before)==len(lengths)==2
    assert all(len(raw)>=size and 0<=length<=len(raw)
               for raw,size,length in zip(before,SIZES,lengths,strict=True))
    if tuple(lengths)!=SIZES:
        return MASK-21,list(map(bytes,before))
    context=bytes(256)
    runtime=bytearray(before[1])
    old_count=int.from_bytes(before[1][48:56],'little')
    runtime[144:152]=(1).to_bytes(8,'little')
    runtime[16:24]=(3).to_bytes(8,'little')
    runtime[48:56]=((old_count+1)&MASK).to_bytes(8,'little')
    return 0,[context,bytes(runtime)]


def seeded_roots(seed,name,count,phase,marker,*,lengths=SIZES):
    sizes=[max(size,length) for size,length in zip(SIZES,lengths,strict=True)]
    context=hashlib.shake_256(seed+name.encode()+b'context').digest(sizes[0])
    runtime=bytearray(hashlib.shake_256(seed+name.encode()+b'runtime').digest(sizes[1]))
    put(runtime,48,count);put(runtime,16,phase);put(runtime,144,marker)
    return [context,bytes(runtime)]


def shape_cases():
    rows=[]
    for index,size in enumerate(SIZES):
        for bad in (0,1,size-1,size+1,size+8):
            lengths=list(SIZES);lengths[index]=bad;rows.append(tuple(lengths))
    rows.extend(((0,0),(255,511),(257,513)))
    assert len(rows)==len(set(rows))==13
    return rows


def planned_cases(seed):
    rows=[]
    def add(name,category,count,phase,marker,*,before=None,lengths=SIZES,replay_of=None):
        if before is None:
            before=seeded_roots(seed,name,count,phase,marker,lengths=lengths)
        rows.append(dict(name=name,category=category,before=list(map(bytes,before)),
                         lengths=tuple(lengths),replay_of=replay_of))
    assert len(set(COUNTERS))==16 and len(set(PHASES))==len(set(MARKERS))==4
    for ci,count in enumerate(COUNTERS):
        for pi,phase in enumerate(PHASES):
            for mi,marker in enumerate(MARKERS):
                add(f'boundary-{ci}-{pi}-{mi}','boundary',count,phase,marker)
    for bit in range(64):
        add(f'counter-bit-{bit}','single-bit',1<<bit,bit,MASK^(1<<bit))
        add(f'phase-bit-{bit}','single-bit',MASK^(1<<bit),1<<bit,bit)
        add(f'marker-bit-{bit}','single-bit',0xfedcba9876543210,bit,1<<bit)
    for index in range(256):
        before=seeded_roots(seed,f'context-byte-{index}',COUNTERS[index%16],MASK,MASK)
        context=bytearray(256);context[index]=1+(index%255);before[0]=bytes(context)
        add(f'context-byte-{index}','single-context-byte',0,0,0,before=before)
    for index in range(64):
        values=hashlib.shake_256(seed+b'random-words'+str(index).encode()).digest(24)
        add(f'random-{index}','random',word(values,0),word(values,8),word(values,16))
    for name,fill in (('zero',0),('ones',255),('walking',None)):
        roots=[bytes([fill])*size if fill is not None else
               bytes((i*37+root*19)&255 for i in range(size))
               for root,size in enumerate(SIZES)]
        add('pattern-'+name,'pattern',0,0,0,before=roots)
    indexed={row['name']:row for row in rows}
    for ci in (0,1,13,14):
        previous=f'boundary-{ci}-3-3'
        for round_number in range(4):
            prior=indexed[previous]
            before=prediction(prior['before'],prior['lengths'])[1]
            name=f'repeat-{ci}-{round_number}'
            add(name,'repeat',0,0,0,before=before,replay_of=previous)
            indexed[name]=rows[-1];previous=name
    for lengths in shape_cases():
        add('shape-'+'-'.join(map(str,lengths)),'shape',0x81234567ffffffff,
            0x9e78654321abcdf0,0xfedcba98765432a5,lengths=lengths)
    assert len(rows)==len({row['name'] for row in rows})==800
    assert sum(row['replay_of'] is not None for row in rows)==16
    return rows


def control_case(seed,name,lengths):
    roots=list(map(bytearray,seeded_roots(seed,'witness-'+name,0x81234567ffffffff,
        0x9e78654321abcdf0,0xfedcba98765432a5,lengths=lengths)))
    roots[0][:256]=bytes(1+(i%255) for i in range(256))
    put(roots[1],56,0x33221100ffeeddcc)
    roots[1][0]=0x6b;roots[1][511]=0x9d
    return dict(name='witness-'+name,category='control-witness',before=list(map(bytes,roots)),
                lengths=tuple(lengths),replay_of=None)


CONTROL_ROWS = [
  {
    "name": "accept-wrong-context-shape",
    "function": "native_disk_init_storage_prepare",
    "old": "context_wanted:usize = const() {\"value\":256}",
    "new": "context_wanted:usize = const() {\"value\":257}",
    "lengths": [
      257,
      512
    ]
  },
  {
    "name": "accept-wrong-runtime-shape",
    "function": "native_disk_init_storage_prepare",
    "old": "runtime_wanted:usize = const() {\"value\":512}",
    "new": "runtime_wanted:usize = const() {\"value\":513}",
    "lengths": [
      256,
      513
    ]
  },
  {
    "name": "accept-one-wrong-shape",
    "function": "native_disk_init_storage_prepare",
    "old": "shapes_ok:bool = bool.and(context_ok,runtime_ok)",
    "new": "shapes_ok:bool = bool.or(context_ok,runtime_ok)",
    "lengths": [
      257,
      512
    ]
  },
  {
    "name": "wrong-shape-result",
    "function": "native_disk_init_storage_prepare",
    "old": "shape_error:u64 = const() {\"value\":18446744073709551594}",
    "new": "shape_error:u64 = const() {\"value\":0}",
    "lengths": [
      257,
      512
    ]
  },
  {
    "name": "omit-context-clear",
    "function": "native_disk_init_storage_prepare",
    "old": "context_cleared:u32 = call(publish_context) {\"function\":\"storage_prepare_zero_context\"}",
    "new": "context_cleared:u32 = const() {\"value\":0}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "skip-first-context-byte",
    "function": "storage_prepare_zero_context",
    "old": "first:usize = const() {\"value\":0}",
    "new": "first:usize = const() {\"value\":1}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "skip-last-context-byte",
    "function": "storage_prepare_zero_context",
    "old": "extent:usize = const() {\"value\":256}",
    "new": "extent:usize = const() {\"value\":255}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "clear-only-half-context",
    "function": "storage_prepare_zero_context",
    "old": "extent:usize = const() {\"value\":256}",
    "new": "extent:usize = const() {\"value\":128}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-context-fill",
    "function": "storage_prepare_zero_context",
    "old": "zero:u8 = const() {\"value\":0}",
    "new": "zero:u8 = const() {\"value\":1}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "clear-only-even-context-bytes",
    "function": "storage_prepare_zero_context",
    "old": "step:usize = const() {\"value\":1}",
    "new": "step:usize = const() {\"value\":2}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "omit-initialized-publication",
    "function": "native_disk_init_storage_prepare",
    "old": "initialized_saved:u32 = call(publish_runtime,initialized_at,initialized) {\"function\":\"storage_prepare_write_word\"}",
    "new": "initialized_saved:u32 = const() {\"value\":0}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-initialized-offset",
    "function": "native_disk_init_storage_prepare",
    "old": "initialized_at:usize = const() {\"value\":144}",
    "new": "initialized_at:usize = const() {\"value\":152}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-initialized-value",
    "function": "native_disk_init_storage_prepare",
    "old": "initialized:u64 = const() {\"value\":1}",
    "new": "initialized:u64 = const() {\"value\":2}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "omit-phase-publication",
    "function": "native_disk_init_storage_prepare",
    "old": "phase_saved:u32 = call(publish_runtime,phase_at,snapshot_phase) {\"function\":\"storage_prepare_write_word\"}",
    "new": "phase_saved:u32 = const() {\"value\":0}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-phase-offset",
    "function": "native_disk_init_storage_prepare",
    "old": "phase_at:usize = const() {\"value\":16}",
    "new": "phase_at:usize = const() {\"value\":24}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-phase-value",
    "function": "native_disk_init_storage_prepare",
    "old": "snapshot_phase:u64 = const() {\"value\":3}",
    "new": "snapshot_phase:u64 = const() {\"value\":4}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "omit-count-publication",
    "function": "native_disk_init_storage_prepare",
    "old": "count_saved:u32 = call(publish_runtime,count_at,next) {\"function\":\"storage_prepare_write_word\"}",
    "new": "count_saved:u32 = const() {\"value\":0}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-count-offset",
    "function": "native_disk_init_storage_prepare",
    "old": "count_at:usize = const() {\"value\":48}",
    "new": "count_at:usize = const() {\"value\":56}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "zero-count",
    "function": "native_disk_init_storage_prepare",
    "old": "next:u64 = int.add.wrap(count,one)",
    "new": "next:u64 = const() {\"value\":0}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "unchanged-count",
    "function": "native_disk_init_storage_prepare",
    "old": "next:u64 = int.add.wrap(count,one)",
    "new": "next:u64 = bit.or(count,count)",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "increment-count-twice",
    "function": "native_disk_init_storage_prepare",
    "old": "one:u64 = const() {\"value\":1}",
    "new": "one:u64 = const() {\"value\":2}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "truncate-count-to-low-u32",
    "function": "native_disk_init_storage_prepare",
    "old": "count:u64 = call(publish_runtime,count_at) {\"function\":\"storage_prepare_runtime_word\"}",
    "new": "full_count:u64 = call(publish_runtime,count_at) {\"function\":\"storage_prepare_runtime_word\"}\n  low_count:u32 = int.cast(full_count) {\"mode\":\"wrap\"}\n  count:u64 = int.cast(low_count) {\"mode\":\"wrap\"}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "truncate-incremented-count-to-low-u32",
    "function": "native_disk_init_storage_prepare",
    "old": "next:u64 = int.add.wrap(count,one)",
    "new": "full_next:u64 = int.add.wrap(count,one)\n  low_next:u32 = int.cast(full_next) {\"mode\":\"wrap\"}\n  next:u64 = int.cast(low_next) {\"mode\":\"wrap\"}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-success-result",
    "function": "native_disk_init_storage_prepare",
    "old": "success:u64 = const() {\"value\":0}",
    "new": "success:u64 = const() {\"value\":1}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "skip-first-counter-byte",
    "function": "storage_prepare_runtime_word",
    "old": "storage_prepare_v147:usize = const() {\"value\":0}",
    "new": "storage_prepare_v147:usize = const() {\"value\":1}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "skip-last-counter-byte",
    "function": "storage_prepare_runtime_word",
    "old": "storage_prepare_v149:usize = const() {\"value\":8}",
    "new": "storage_prepare_v149:usize = const() {\"value\":7}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-counter-byte-shift",
    "function": "storage_prepare_runtime_word",
    "old": "storage_prepare_v152:usize = const() {\"value\":8}",
    "new": "storage_prepare_v152:usize = const() {\"value\":7}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "skip-first-publication-byte",
    "function": "storage_prepare_write_word",
    "old": "storage_prepare_v161:usize = const() {\"value\":0}",
    "new": "storage_prepare_v161:usize = const() {\"value\":1}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "skip-last-publication-byte",
    "function": "storage_prepare_write_word",
    "old": "storage_prepare_v162:usize = const() {\"value\":8}",
    "new": "storage_prepare_v162:usize = const() {\"value\":7}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "wrong-publication-byte-shift",
    "function": "storage_prepare_write_word",
    "old": "storage_prepare_v165:usize = const() {\"value\":8}",
    "new": "storage_prepare_v165:usize = const() {\"value\":7}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "write-preserved-runtime-header",
    "function": "native_disk_init_storage_prepare",
    "old": "  initialized_at:usize = const() {\"value\":144}",
    "new": "  header_at:usize = const() {\"value\":0}\n  header_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_runtime,header_at,header_zero)\n  initialized_at:usize = const() {\"value\":144}",
    "lengths": [
      256,
      512
    ]
  },
  {
    "name": "write-preserved-runtime-tail",
    "function": "native_disk_init_storage_prepare",
    "old": "  initialized_at:usize = const() {\"value\":144}",
    "new": "  tail_at:usize = const() {\"value\":511}\n  tail_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_runtime,tail_at,tail_zero)\n  initialized_at:usize = const() {\"value\":144}",
    "lengths": [
      256,
      512
    ]
  }
]


def controls():
    assert len(CONTROL_ROWS)==len({row['name'] for row in CONTROL_ROWS})==32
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
    expected=dict(kind=2,name=native.EXPORT,parameters=[7,7],result=1,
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
            lengths=list(case['lengths']),
            allocation_bytes=list(map(len,case['before'])),before_sha256=list(map(sha,case['before'])),
            expected_difference=difference,replay_of=case['replay_of']))
    for case in planned_cases(seed):add(case,'original',case['name'])
    for control in controls():
        case=control_case(seed,control['name'],control['lengths'])
        add(case,'control-witness','witness/'+control['name'])
        add(case,'compiled-control','control/'+control['name'],True)
    assert len(result)==len({row['id'] for row in result})==len(planned_cases(seed))+2*len(controls())
    return result

def load_function(path):
    path=Path(path);library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64];function.restype=C.c_uint64
    parsed=elf(path.read_bytes());section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    digest=sha(path.read_bytes())
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread


def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-storage-prepare.md',*native.source_paths()}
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
        case=control_case(seed,control['name'],control['lengths'])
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
            assert len(before_guarded)==len(after_guarded)==2
            for raw,size in zip(before_guarded+after_guarded,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=[raw[GUARD:-GUARD] for raw in before_guarded]
            after=[raw[GUARD:-GUARD] for raw in after_guarded]
            assert before==case['before'] and list(map(sha,before))==wanted['before_sha256']
            expected_result,expected=prediction(before,row['lengths'])
            assert row['expected_result']==expected_result
            equal=row['actual']==expected_result and after==expected
            assert equal is not row['expected_difference']
            begin=json.loads(next(journal));returned=json.loads(next(journal))
            assert begin==dict(wanted,stage='before_call',expected_result=expected_result)
            assert returned==dict(wanted,stage='returned',actual=row['actual'],
                                  after_guarded_sha256=list(map(sha,after_guarded)))
            ranges=row['allocation_ranges']
            assert len(ranges)==2 and ranges==sorted(ranges)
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
                refusals+=tuple(row['lengths'])!=SIZES
                assert after[0]==(bytes(256) if tuple(row['lengths'])==SIZES else before[0])
                assert all(after[1][at:at+size]==before[1][at:at+size] for at,size in PRESERVED)
                assert after[1][512:]==before[1][512:]
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=4*GUARD
        assert next(journal,None) is None
    assert seen==set(planned)==set(expected_rows)
    assert counts==dict(original=len(planned_cases(seed)),witness=len(controls()),control=len(controls()))
    assert repeats==16 and refusals==len(shape_cases())+sum(tuple(c['lengths'])!=SIZES for c in controls())
    return dict(original_campaign_calls=counts['original'],original_control_witness_calls=counts['witness'],
        compiled_control_calls=counts['control'],normal_return_calls=sum(counts.values()),
        original_shape_refusal_calls=refusals,repeated_same_allocation_calls=repeats,
        original_campaign_categories=categories,complete_owned_payload_bytes_replayed=payload_bytes,
        complete_guard_bytes_replayed=guard_bytes,exact_seeded_inventory_replayed=True,
        complete_attempt_and_return_journal_replayed=True,native_calls_added=0)




def protected_shapes():
    rows=[dict(name='shape-'+'-'.join(map(str,lengths)),lengths=list(lengths))
          for lengths in shape_cases()]
    for name,lengths in (
            ('context-length-high-u32',((1<<32)+256,512)),
            ('runtime-length-high-u32',(256,(1<<32)+512)),
            ('both-lengths-high-u32',((1<<32)+256,(1<<32)+512))):
        rows.append(dict(name=name,lengths=list(lengths)))
    assert len(rows)==len({row['name'] for row in rows})==16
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
    cases=[dict(name='early-payload-read',lengths=[257,512])] if early_read_control else protected_shapes()
    report=dict(schema='heptakernel.disk-init-storage-prepare-protected-shapes.v1',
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
                assert ranges[0][1]<=ranges[1][0]
                before=dict(name=case['name'],lengths=lengths,mappings=mappings,stage='before_call')
                journal(before)
                actual=int(function(mappings[0]['payload'],lengths[0],mappings[1]['payload'],lengths[1]))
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
    assert original['status']=='PASS' and original['native_calls']==16
    assert original['library']==built['shared_library']
    assert original['exact_cases']==protected_shapes()
    attempts=[json.loads(line) for line in (original_output/'attempts.jsonl').read_text().splitlines()]
    assert len(attempts)==32
    for index,(case,row) in enumerate(zip(protected_shapes(),original['calls'],strict=True)):
        assert row['normal_return'] is True and row['actual']==MASK-21
        assert {key:row[key] for key in case}==case
        assert attempts[2*index]==dict(name=case['name'],lengths=case['lengths'],
            mappings=row['mappings'],stage='before_call')
        assert attempts[2*index+1]==dict(name=case['name'],stage='returned',actual=MASK-21)
        for length,mapping in zip(case['lengths'],row['mappings'],strict=True):
            assert mapping['declared_length']==length<=mapping['reserved_payload_bytes']
    control=dict(name='read-before-shape-gate',function=native.EXPORT,
        old='  context_bytes:usize = buffer.len(context)',
        new='  early_at:usize = const() {"value":0}\n  early_byte:u8 = buffer.load(context,early_at)\n  context_bytes:usize = buffer.len(context)')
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
    assert attempts[0]['stage']=='before_call' and attempts[0]['lengths']==[257,512]
    assert not (probe_output/'report.json').exists()
    control_report=dict(schema='heptakernel.disk-init-storage-prepare-early-read-control.v1',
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
        original_attempts=identity(original_output/'attempts.jsonl'),original_calls=16,
        high_word_length_refusals=3,compiled_early_read_control=identity(directory/'report.json'),
        compiled_fault_entries=1,full_declared_virtual_extents_reserved=True,
        ordinary_mutbuf_entries=False,protection_catches_payload_reads_and_writes=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-storage-prepare-host.v1',status='FAIL',output=str(output),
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
            expected_result,expected=prediction(before,lengths)
            variant=metadata['kind']=='compiled-control'
            report['attempted_compiled_control_calls' if variant else 'attempted_original_calls']+=1
            before_guarded=[root.owner.raw for root in roots]
            journal(dict(metadata,stage='before_call',expected_result=expected_result))
            function=original_function if chosen is None else chosen
            actual=int(function(roots[0].pointer,lengths[0],roots[1].pointer,lengths[1]))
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
                assert bodies[0]==(bytes(256) if tuple(lengths)==SIZES else before[0])
                assert all(bodies[1][at:at+size]==before[1][at:at+size] for at,size in PRESERVED)
                assert bodies[1][512:]==before[1][512:]
                report['cases'].append(dict(id=key,kind=metadata['kind'],category=case['category'],
                    lengths=list(lengths),result=actual,
                    admitted_shape=tuple(lengths)==SIZES,normal_return=True,replay_of=case['replay_of'],
                    complete_owned_payload_bytes_compared=sum(map(len,bodies)),guard_bytes_compared=4*GUARD,
                    before_counter=word(before[1],48),after_counter=word(bodies[1],48)))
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
            name=control['name'];witness=control_case(seed,name,control['lengths'])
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
        admitted=sum(row['admitted_shape'] for row in report['cases'])
        assert original_calls-admitted==len(shape_cases())+sum(tuple(c['lengths'])!=SIZES for c in controls())
        assert any(row['admitted_shape'] and row['before_counter']==MASK and row['after_counter']==0
                   for row in report['cases'])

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
            unmodified_coordinator_calls=original_calls,unmodified_admitted_shape_returns=admitted,
            unmodified_shape_refusals=original_calls-admitted,compiled_source_variants=control_calls,
            compiled_normal_return_calls=control_calls,total_native_coordinator_calls=original_calls+control_calls,
            original_campaign_categories=categories,repeated_same_allocation_calls=categories['repeat'],
            logical_root_bytes_per_admitted_call=sum(SIZES),guard_bytes_per_call=4*GUARD,
            complete_context_bytes_cleared=256,runtime_bytes_preserved=sum(size for _,size in PRESERVED),
            full_declared_buffer_extents_allocated=True,full_u64_snapshot_count_preserved=True,
            snapshot_counter_wrap_observed=True,
            host_observes_only_terminal_state=True,shape_gate_exact_source_bound=True,
            host_payload_read_order_observed=False,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            attempts=identity(output/'attempts.jsonl'),artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiler_or_native_gate_replacement=False,standalone_stack_receipt=built['stack'],
            standalone_stack_is_not_boot_stack_proof=True,
            full_runtime_binding_and_boot_stack_qualification_pending=True,
            protected_original_calls=protected['original_calls'],compiled_early_read_fault_entries=1,
            protected_high_word_length_refusals=3,deliberate_memory_faults=1,
            instrumented_inaccessible_shape_entries=17,invalid_memory_probes=17,
            total_native_function_entries=original_calls+control_calls+17)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','unmodified_coordinator_calls',
        'unmodified_admitted_shape_returns','unmodified_shape_refusals','compiled_normal_return_calls',
        'total_native_coordinator_calls','actual_device_io_calls','guest_executions')},sort_keys=True))


if __name__=='__main__':
    if len(sys.argv)>=2 and sys.argv[1]=='--protected-shapes':
        assert len(sys.argv) in (4,5)
        assert len(sys.argv)==4 or sys.argv[4]=='--early-read-control'
        protected_shape_child(sys.argv[2],sys.argv[3],len(sys.argv)==5)
    else:
        main()
