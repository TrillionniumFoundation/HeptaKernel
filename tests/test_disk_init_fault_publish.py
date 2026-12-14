#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded ordinary fault-record publication using legal host buffers.

The capture is synthetic input. No architectural fault or privileged register
read is performed, and the observer checks terminal state after normal returns.
"""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,secrets,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-publication qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fault_publish_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
SIZES=(208,256,512)
GUARD=64
BOUNDARIES=(0,1,31,32,255,0xffff,0xffffffff,1<<32,(1<<32)+1,
            1<<63,MASK-21,MASK-1,MASK,0x0123456789abcdef)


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
    """No native code or observed return contributes to expected bytes."""
    assert len(before)==len(lengths)==3
    assert all(len(raw)>=size and 0<=length<=len(raw)
               for raw,size,length in zip(before,SIZES,lengths,strict=True))
    if tuple(lengths)!=SIZES:
        return MASK-21,list(map(bytes,before))
    capture,record,runtime=map(bytearray,before)
    record[:176]=capture[32:208]
    record[176:208]=capture[:32]
    put(runtime,16,15)
    value=((word(capture,152)<<32)&MASK)|word(capture,160)
    return value,[bytes(capture),bytes(record),bytes(runtime)]


def seeded_roots(seed,name,vector,error,*,lengths=SIZES):
    sizes=[max(size,length) for size,length in zip(SIZES,lengths,strict=True)]
    capture=bytearray(hashlib.shake_256(seed+name.encode()+b'capture').digest(sizes[0]))
    put(capture,152,vector);put(capture,160,error)
    record=bytearray(hashlib.shake_256(seed+name.encode()+b'record').digest(sizes[1]))
    runtime=bytearray(hashlib.shake_256(seed+name.encode()+b'runtime').digest(sizes[2]))
    wanted=capture[32:208]+capture[:32]
    record[:208]=bytes(octet^255 for octet in wanted)
    record[208:256]=bytes(1+(i%254) for i in range(48))
    put(runtime,16,0x9e78654321abcdf0)
    runtime[511]=0x9d
    return [bytes(capture),bytes(record),bytes(runtime)]


def shape_cases():
    rows=[]
    for index,size in enumerate(SIZES):
        for bad in (0,1,size-1,size+1,size+8):
            lengths=list(SIZES);lengths[index]=bad;rows.append(tuple(lengths))
    for mask in (3,5,6,7):
        rows.append(tuple(size-1 if mask&(1<<index) else size for index,size in enumerate(SIZES)))
    assert len(rows)==len(set(rows))==19
    return rows


def planned_cases(seed):
    rows=[]
    def add(name,vector,error,before=None,lengths=SIZES,replay_of=None):
        if before is None:before=seeded_roots(seed,name,vector,error,lengths=lengths)
        rows.append(dict(name=name,before=before,lengths=tuple(lengths),replay_of=replay_of))
    for vector in BOUNDARIES:
        for error in BOUNDARIES:
            add(f'boundary-{vector}-{error}',vector,error)
    for bit in range(64):
        add(f'vector-bit-{bit}',1<<bit,MASK^(1<<bit))
        add(f'error-bit-{bit}',MASK^(1<<bit),1<<bit)
    for index in range(64):
        raw=hashlib.shake_256(seed+b'random-words'+str(index).encode()).digest(16)
        add(f'random-{index}',word(raw,0),word(raw,8))
    for name,fill in (('zero',0),('ones',255),('walking',None)):
        roots=[bytes([fill])*size if fill is not None else
               bytes((i*37+root*19)&255 for i in range(size))
               for root,size in enumerate(SIZES)]
        add('pattern-'+name,0,0,before=roots)
    indexed={row['name']:row for row in rows}
    names=('boundary-0-0',f'boundary-{MASK}-{MASK}',f'boundary-0-{MASK-21}','pattern-walking')
    for name in names:
        source=indexed[name]
        add('replay-'+name,0,0,before=prediction(source['before'],SIZES)[1],replay_of=name)
    for lengths in shape_cases():
        add('shape-'+'-'.join(map(str,lengths)),0x0123456789abcdef,0xfedcba9876543210,lengths=lengths)
    assert len(rows)==len({row['name'] for row in rows})==414
    assert sum(row['replay_of'] is not None for row in rows)==4
    return rows


def control_case(seed,name,lengths):
    roots=list(map(bytearray,seeded_roots(seed,'witness-'+name,
        0x0123456789abcdef,0xfedcba9876543210,lengths=lengths)))
    capture=roots[0]
    # Every wrong-word/source witness differs by construction, not probability.
    put(capture,144,0);put(capture,168,0)
    capture[0:2]=b'\x51\xa7';capture[31:33]=b'\x61\x9e'
    roots[1][:208]=bytes(octet^255 for octet in capture[32:208]+capture[:32])
    return dict(name='witness-'+name,before=list(map(bytes,roots)),
        lengths=tuple(lengths),replay_of=None)

CONTROL_ROWS = [
  [
    "accept-wrong-capture-shape",
    "capture_wanted:usize = const() {\"value\":208}",
    "capture_wanted:usize = const() {\"value\":209}",
    [
      209,
      256,
      512
    ]
  ],
  [
    "accept-wrong-record-shape",
    "record_wanted:usize = const() {\"value\":256}",
    "record_wanted:usize = const() {\"value\":257}",
    [
      208,
      257,
      512
    ]
  ],
  [
    "accept-wrong-runtime-shape",
    "runtime_wanted:usize = const() {\"value\":512}",
    "runtime_wanted:usize = const() {\"value\":513}",
    [
      208,
      256,
      513
    ]
  ],
  [
    "accept-one-wrong-first-shape",
    "first_shapes:bool = bool.and(capture_ok,record_ok)",
    "first_shapes:bool = bool.or(capture_ok,record_ok)",
    [
      209,
      256,
      512
    ]
  ],
  [
    "accept-wrong-runtime-conjunction",
    "all_shapes:bool = bool.and(first_shapes,runtime_ok)",
    "all_shapes:bool = bool.or(first_shapes,runtime_ok)",
    [
      208,
      256,
      513
    ]
  ],
  [
    "wrong-shape-result",
    "shape_error:u64 = const() {\"value\":18446744073709551594}",
    "shape_error:u64 = const() {\"value\":0}",
    [
      208,
      257,
      512
    ]
  ],
  [
    "omit-frame-copy",
    "frame_written:u32 = call(publish_capture,publish_record) {\"function\":\"fault_publish_copy_frame\"}",
    "frame_written:u32 = const() {\"value\":0}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "omit-control-copy",
    "controls_written:u32 = call(publish_capture,publish_record) {\"function\":\"fault_publish_copy_controls\"}",
    "controls_written:u32 = const() {\"value\":0}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "omit-phase-publication",
    "phase_written:u32 = call(publish_runtime,phase_offset,phase) {\"function\":\"fault_publish_write_word\"}",
    "phase_written:u32 = const() {\"value\":0}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-frame-source",
    "source_offset:usize = const() {\"value\":32}",
    "source_offset:usize = const() {\"value\":31}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-frame-target",
    "target_offset:usize = const() {\"value\":0}",
    "target_offset:usize = const() {\"value\":1}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "omit-last-frame-byte",
    "copy_bytes:usize = const() {\"value\":176}",
    "copy_bytes:usize = const() {\"value\":175}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-control-source",
    "source_offset:usize = const() {\"value\":0}",
    "source_offset:usize = const() {\"value\":1}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-control-target",
    "target_offset:usize = const() {\"value\":176}",
    "target_offset:usize = const() {\"value\":184}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "omit-last-control-byte",
    "copy_bytes:usize = const() {\"value\":32}",
    "copy_bytes:usize = const() {\"value\":31}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-phase-target",
    "phase_offset:usize = const() {\"value\":16}",
    "phase_offset:usize = const() {\"value\":24}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-phase-value",
    "phase:u64 = const() {\"value\":15}",
    "phase:u64 = const() {\"value\":14}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-vector-word",
    "vector_offset:usize = const() {\"value\":120}",
    "vector_offset:usize = const() {\"value\":112}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-error-word",
    "error_offset:usize = const() {\"value\":128}",
    "error_offset:usize = const() {\"value\":136}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "wrong-vector-factor",
    "vector_factor:u64 = const() {\"value\":4294967296}",
    "vector_factor:u64 = const() {\"value\":2147483648}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "truncate-error",
    "  error:u64 = call(publish_record,error_offset) {\"function\":\"fault_publish_read_record\"}",
    "  error_full:u64 = call(publish_record,error_offset) {\"function\":\"fault_publish_read_record\"}\n  error_low:u32 = int.cast(error_full) {\"mode\":\"wrap\"}\n  error:u64 = int.cast(error_low) {\"mode\":\"wrap\"}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "truncate-diagnostic",
    "  ret(diagnostic)",
    "  diagnostic_low:u32 = int.cast(diagnostic) {\"mode\":\"wrap\"}\n  diagnostic_narrow:u64 = int.cast(diagnostic_low) {\"mode\":\"wrap\"}\n  ret(diagnostic_narrow)",
    [
      208,
      256,
      512
    ]
  ],
  [
    "xor-instead-of-or",
    "diagnostic:u64 = bit.or(shifted_vector,error)",
    "diagnostic:u64 = bit.xor(shifted_vector,error)",
    [
      208,
      256,
      512
    ]
  ],
  [
    "skip-first-read-byte",
    "fault_publish_v147:usize = const() {\"value\":0}",
    "fault_publish_v147:usize = const() {\"value\":1}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "skip-last-read-byte",
    "fault_publish_v149:usize = const() {\"value\":8}",
    "fault_publish_v149:usize = const() {\"value\":7}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "skip-first-phase-byte",
    "fault_publish_v161:usize = const() {\"value\":0}",
    "fault_publish_v161:usize = const() {\"value\":1}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "skip-last-phase-byte",
    "fault_publish_v162:usize = const() {\"value\":8}",
    "fault_publish_v162:usize = const() {\"value\":7}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "write-preserved-record-tail",
    "  phase_offset:usize = const() {\"value\":16}",
    "  tail_offset:usize = const() {\"value\":255}\n  tail_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_record,tail_offset,tail_zero)\n  phase_offset:usize = const() {\"value\":16}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "write-preserved-runtime-tail",
    "  phase_offset:usize = const() {\"value\":16}",
    "  tail_offset:usize = const() {\"value\":511}\n  tail_zero:u8 = const() {\"value\":0}\n  _ = buffer.store(publish_runtime,tail_offset,tail_zero)\n  phase_offset:usize = const() {\"value\":16}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "return-only-error",
    "  ret(diagnostic)",
    "  ret(error)",
    [
      208,
      256,
      512
    ]
  ],
  [
    "skip-first-frame-byte",
    "fn fault_publish_copy_frame(capture:readbuf,record:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(capture:readbuf,record:mutbuf)\n  initial:usize = const() {\"value\":0}",
    "fn fault_publish_copy_frame(capture:readbuf,record:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(capture:readbuf,record:mutbuf)\n  initial:usize = const() {\"value\":1}",
    [
      208,
      256,
      512
    ]
  ],
  [
    "skip-first-control-byte",
    "fn fault_publish_copy_controls(capture:readbuf,record:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(capture:readbuf,record:mutbuf)\n  initial:usize = const() {\"value\":0}",
    "fn fault_publish_copy_controls(capture:readbuf,record:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start(capture:readbuf,record:mutbuf)\n  initial:usize = const() {\"value\":1}",
    [
      208,
      256,
      512
    ]
  ]
]


def controls():
    assert len(CONTROL_ROWS)==len({row[0] for row in CONTROL_ROWS})==32
    return CONTROL_ROWS


def load_function(path):
    path=Path(path);library=C.CDLL(str(path))
    function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
    parsed=elf(path.read_bytes());section=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    digest=sha(path.read_bytes())
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread


def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-fault-publish.md',*native.source_paths()}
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


def inventory(seed):
    result=[]
    def add(case,kind,key,difference=False):
        result.append(dict(id=key,name=case['name'],kind=kind,
            lengths=list(case['lengths']),allocation_bytes=list(map(len,case['before'])),
            before_sha256=list(map(sha,case['before'])),expected_difference=difference,
            replay_of=case['replay_of']))
    for case in planned_cases(seed):add(case,'original',case['name'])
    for name,old,new,lengths in controls():
        assert old!=new
        case=control_case(seed,name,lengths)
        add(case,'control-witness','witness/'+name)
        add(case,'compiled-control','control/'+name,True)
    assert len(result)==len({row['id'] for row in result})==414+2*len(controls())
    return result


def verify_saved(path):
    """Replay complete recorded owned allocations, without additional native calls."""
    path=Path(path);seed=path.with_name('seed.bin').read_bytes();assert len(seed)==32
    recorded=json.loads(path.with_name('case-inventory.json').read_bytes())
    assert recorded==inventory(seed)
    expected_rows={row['id']:row for row in recorded}
    planned={case['name']:case for case in planned_cases(seed)}
    for name,_,_,lengths in controls():
        case=control_case(seed,name,lengths)
        planned['witness/'+name]=case;planned['control/'+name]=case
    seen=set();outputs={};counts=dict(original=0,witness=0,control=0)
    shapes=replays=payload_bytes=guard_bytes=0
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for line in stream:
            row=json.loads(line);key=row['id'];assert key not in seen;seen.add(key)
            wanted=expected_rows[key];case=planned[key]
            assert {field:row[field] for field in wanted}==wanted
            assert row['normal_return'] is True
            before_guarded=[bytes.fromhex(value) for value in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(value) for value in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==3
            for raw,size in zip(before_guarded+after_guarded,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=[raw[GUARD:-GUARD] for raw in before_guarded]
            assert before==case['before'] and list(map(sha,before))==wanted['before_sha256']
            expected_result,expected=prediction(before,row['lengths'])
            assert row['expected_result']==expected_result
            equal=row['actual']==expected_result and after_guarded==[Root.guarded(raw) for raw in expected]
            assert equal is not row['expected_difference']
            ranges=row['allocation_ranges']
            assert len(ranges)==3 and ranges==sorted(ranges)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            assert sorted([address-GUARD,address+size+GUARD] for address,size in
                zip(row['addresses'],wanted['allocation_bytes'],strict=True))==ranges
            if row['kind']=='original':
                counts['original']+=1;shapes+=tuple(row['lengths'])!=SIZES
                if row['replay_of'] is not None:
                    assert before==outputs[row['replay_of']];replays+=1
                outputs[key]=[raw[GUARD:-GUARD] for raw in after_guarded]
            elif row['kind']=='control-witness':counts['witness']+=1
            else:
                assert row['kind']=='compiled-control';counts['control']+=1
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=6*GUARD
    assert seen==set(planned)==set(expected_rows)
    assert (counts['original'],counts['witness'],counts['control'],shapes,replays)==(
        414,len(controls()),len(controls()),19,4)
    return dict(original_campaign_calls=counts['original'],original_control_witness_calls=counts['witness'],
        compiled_control_calls=counts['control'],shape_refusal_cases=shapes,repeated_publications=replays,
        complete_owned_payload_bytes_replayed=payload_bytes,complete_guard_bytes_replayed=guard_bytes,
        exact_seeded_inventory_replayed=True,native_calls_added=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-fault-publish-host.v1',status='FAIL',output=str(output),
        runtime_qualified=False,fault_stack_qualified=False,architecture_entry_qualified=False,
        actual_control_register_reads_observed=False,intermediate_publication_order_observed=False,
        physical_provenance_qualified=False,actual_fault_entries=0,guest_executions=0,
        privileged_host_executions=0,provider_calls=0,deliberate_memory_faults=0,
        invalid_memory_probes=0,machine_code_mutations=0,full_linux_acceptance='HOLD',
        attempted_original_calls=0,actual_original_calls=0,attempted_compiled_control_calls=0,
        actual_compiled_control_calls=0,cases=[],compiled_controls=[])
    trace=None
    def save():native.write_json(output/'report.json',report)
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        assert built['binding']['source']['sha256']=='b8c099fd510fde33218c5dba184433af61a3a3b4043d53e83a663f4253ab7d79'
        assert (built['native_object_count'],built['external_provider_count'])==(1,0)
        gate=built['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(1,1,0,24,0)
        native.inspect_caller(built['caller'])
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
            native.inspect_caller(caller)
            paths,hashes=[Path(caller['path'])],[caller['object_sha256']]
            with sealed_objects(paths,hashes) as sealed:
                command([tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack',
                    '-o',destination,*sealed['paths']],pass_fds=sealed['descriptors'])
                verify_originals(paths,sealed['payloads'])
            assert not command([tools['nm']['path'],'-u',destination])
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
        def execute(case,key,*,chosen=None):
            metadata=inventory_by_id[key];before,lengths=case['before'],case['lengths']
            assert metadata['allocation_bytes']==list(map(len,before))
            assert all(0<=length<=len(raw) for raw,length in zip(before,lengths,strict=True))
            roots=[Root(raw) for raw in before];addresses=[root.pointer for root in roots]
            ranges=sorted([C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)] for root in roots)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            expected_result,expected=prediction(before,lengths)
            kind=metadata['kind'];variant=kind=='compiled-control'
            report['attempted_compiled_control_calls' if variant else 'attempted_original_calls']+=1
            before_guarded=[root.owner.raw for root in roots]
            journal(dict(metadata,stage='before_call',expected_result=expected_result))
            function=original_function if chosen is None else chosen
            actual=int(function(roots[0].pointer,lengths[0],roots[1].pointer,lengths[1],roots[2].pointer,lengths[2]))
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
                assert bodies[0]==before[0]
                assert bodies[1][208:]==before[1][208:]
                assert bodies[2][:16]==before[2][:16] and bodies[2][24:]==before[2][24:]
                report['cases'].append(dict(id=key,kind=kind,lengths=list(lengths),result=actual,
                    admitted_shape=tuple(lengths)==SIZES,normal_return=True,replay_of=case['replay_of'],
                    complete_owned_payload_bytes_compared=sum(map(len,bodies)),guard_bytes_compared=6*GUARD,
                    diagnostic_equals_shape_refusal=tuple(lengths)==SIZES and actual==MASK-21))
            return dict(actual=actual,expected_result=expected_result,normal_return=True,
                difference_observed=not equal,guards_unchanged=True,
                actual_root_sha256=list(map(sha,bodies)),expected_root_sha256=list(map(sha,expected))),bodies
        outputs={}
        for case in planned_cases(seed):
            if case['replay_of'] is not None:
                assert case['before']==outputs[case['replay_of']]
                case['before']=outputs[case['replay_of']]
            observed,outputs[case['name']]=execute(case,case['name'])
        source=native.SOURCE.read_bytes();assert len(controls())==32
        for index,(name,old,new,lengths) in enumerate(controls()):
            old,new=old.encode(),new.encode();assert source.count(old)==1 and old!=new,name
            witness=control_case(seed,name,lengths)
            baseline,_=execute(witness,'witness/'+name);assert baseline['difference_observed'] is False
            directory=output/f'control-{index}';directory.mkdir()
            print(json.dumps(dict(stage='compile_control',name=name,index=index)),flush=True)
            compiled=native.compile_source(directory,built['compilers']['disjoint']['path'],
                source.replace(old,new,1),name='control')
            native.inspect_caller(compiled);assert compiled['abi']==built['caller']['abi']
            linked=link_control(compiled,directory/'control.so')
            library,function,reread=load_function(linked['library']['path'])
            retained_libraries.append((library,reread))
            observed,_=execute(witness,'control/'+name,chosen=function)
            assert observed['difference_observed'] is True
            report['compiled_controls'].append(dict(name=name,native=compiled,linked=linked,
                original_witness=baseline,observation=observed,source_change=dict(before=old.decode(),after=new.decode())))
            save()
        trace.close();trace=None
        replay=verify_saved(output/'calls.jsonl.gz')
        assert report['attempted_original_calls']==report['actual_original_calls']==len(report['cases'])==446
        assert report['attempted_compiled_control_calls']==report['actual_compiled_control_calls']==len(report['compiled_controls'])==32
        assert sum(row['admitted_shape'] for row in report['cases'])==421
        assert sum(not row['admitted_shape'] for row in report['cases'])==25
        assert any(row['diagnostic_equals_shape_refusal'] for row in report['cases'])
        native.verify(built);assert identity(args.native_report)==report['native_report']
        for library,check_loaded in retained_libraries:check_loaded()
        for row in report['compiled_controls']:
            compiled=row['native'];path=Path(compiled['path']);change=row['source_change']
            assert identity(row['linked']['library']['path'])==row['linked']['library']
            assert sha(path.read_bytes())==compiled['object_sha256']
            assert sha(path.with_suffix('.hepta').read_bytes())==compiled['source_sha256']
            assert compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
            assert native.abi_records(path)==compiled['abi']==built['caller']['abi']
            native.inspect_caller(compiled)
            assert source.count(change['before'].encode())==1
            assert path.with_suffix('.hepta').read_bytes()==source.replace(change['before'].encode(),change['after'].encode(),1)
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
        report.update(status='PASS',original_campaign_calls=414,original_control_witness_calls=32,
            unmodified_coordinator_calls=446,unmodified_admitted_shape_returns=421,
            unmodified_shape_refusals=25,compiled_source_variants=32,compiled_normal_return_calls=32,
            total_native_coordinator_calls=478,primary_boundary_pairs=196,single_bit_cases=128,
            random_word_pairs=64,whole_root_patterns=3,repeated_publications=4,
            primary_shape_refusals=19,control_shape_refusal_witnesses=6,
            normal_diagnostic_may_equal_shape_refusal=True,diagnostics_compared_as_full_u64=True,
            logical_root_bytes_per_admitted_call=976,guard_bytes_per_call=384,
            complete_capture_bytes_preserved=208,record_tail_bytes_preserved=48,
            runtime_bytes_preserved=504,full_declared_buffer_extents_allocated=True,
            copied_source_order_bound_by_whole_text=True,host_observes_only_terminal_state=True,
            shape_gate_exact_source_bound=True,host_payload_read_order_observed=False,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            attempts=identity(output/'attempts.jsonl'),artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            compiler_or_native_gate_replacement=False,standalone_stack_receipt=built['stack'],
            standalone_stack_is_not_hardware_fault_stack_proof=True,
            full_runtime_binding_and_fault_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','unmodified_coordinator_calls',
        'unmodified_admitted_shape_returns','unmodified_shape_refusals','compiled_normal_return_calls',
        'total_native_coordinator_calls','actual_fault_entries','guest_executions')},sort_keys=True))


if __name__=='__main__':main()
