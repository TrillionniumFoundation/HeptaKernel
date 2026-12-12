#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent host qualification of the actual bounded boot PMM graph.

This executes native HIA against owned ordinary host buffers. The reference
constructs complete metadata from firmware intervals; allocation lifetime uses
the existing independent set model. No guest memory or device is modified.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native PMM qualification requires Python assertions')

import disk_init_pmm_build_support as support
import test_disk_init_pmm_reference as reference
import test_pmm_multi_arena as allocator_model

ROOT = support.ROOT
MASK, PAGE = (1 << 64) - 1, 4096
LOW, HIGH = 0xc01000, 0x4000000
SEED = 2026121204


class Buffer:
    def __init__(self, data, marker):
        self.length = len(data)
        self.guard = bytes([marker]) * 32
        value = self.guard + bytes(data) + self.guard
        self.storage = C.create_string_buffer(value, len(value))
        self.address = C.addressof(self.storage) + 32

    def read(self):
        value = self.storage.raw
        assert value[:32] == value[-32:] == self.guard
        return value[32:32+self.length]


def words(*values):
    return struct.pack('<'+'Q'*len(values), *values)


def setword(data, at, value):
    result = bytearray(data)
    struct.pack_into('<Q', result, at, value)
    return bytes(result)


def scratch(fill):
    return bytes(128) + bytes([fill]) * (12288-128)


def cases():
    ordinary = reference.boot_fixture()
    yield 'ordinary-64m', ordinary, bytes(12288), bytes(4096)
    for megabytes in (16, 24, 32, 48, 64, 128):
        boot = reference.boot_fixture([(0,0xa0000,1,1),(0x100000,megabytes*1024*1024-0x100000,1,1)])
        yield f'ram-{megabytes}m', boot, scratch(0xa5), bytes(4096)
    for end in (0x120000,0x334000,0x3ff000):
        yield f'kernel-end-{end:x}', reference.boot_fixture(kernel_end=end), scratch(0x83), bytes(4096)
    maps = {
        'one-page': [(LOW,PAGE,1,1)],
        'adjacent-partial-pages': [(LOW,2000,1,1),(LOW+2000,PAGE-2000,1,1)],
        'unusable-partial-byte': [(LOW,5*PAGE,1,1),(LOW+PAGE-1,2,2,1)],
        'disabled-row': [(LOW,8*PAGE,1,1),(LOW,PAGE,2,0)],
        'nonvolatile-row': [(LOW,8*PAGE,1,1),(LOW+2*PAGE,PAGE,1,3)],
        'unknown-enabled-type': [(LOW,8*PAGE,1,1),(LOW+3*PAGE,PAGE,0x1234,1)],
        'overlapping-usable-union': [(LOW,7*PAGE,1,1),(LOW+3*PAGE,8*PAGE,1,1)],
        'left-and-right-window-clipping': [(LOW-PAGE,2*PAGE,1,1),(HIGH-PAGE,2*PAGE,1,1)],
        'maximum-32-arenas': [(LOW+2*i*PAGE,PAGE,1,1) for i in range(32)],
        'maximum-128-canonical-rows': [(LOW,16*PAGE,1,1)]*128,
        'normal-exhausted-window': [(0,LOW,1,1)],
        'partial-page-only': [(LOW+1,PAGE-2,1,1)],
        'unsupported-33-arenas': [(LOW+2*i*PAGE,PAGE,1,1) for i in range(33)],
        'invalid-empty-ram-record': [(LOW,8*PAGE,1,1),(HIGH+PAGE,0,1,1)],
        'invalid-overflow-outside-window': [(LOW,8*PAGE,1,1),(MASK-1,4,2,0)],
    }
    for name,rows in maps.items():
        yield name, reference.boot_fixture(rows), scratch(0x6b), bytes(4096)
    module_sets = {
        'middle-module': [(LOW+4*PAGE,LOW+7*PAGE)],
        'overlapping-modules': [(LOW+PAGE-1,LOW+3*PAGE),(LOW+2*PAGE,LOW+4*PAGE+1)],
        'module-crosses-lower-window': [(LOW-PAGE,LOW+1)],
        'module-crosses-upper-window': [(HIGH-1,HIGH+PAGE)],
        'outside-window-modules': [(0x40a000,0x40b000),(HIGH+PAGE,HIGH+2*PAGE)],
        'maximum-64-module-records': [(LOW+4*PAGE+i,LOW+5*PAGE+i) for i in range(64)],
        'all-pages-held-by-module': [(LOW,HIGH)],
        'invalid-empty-module': [(HIGH+PAGE,HIGH+PAGE)],
    }
    for name,modules in module_sets.items():
        yield name, reference.boot_fixture(modules=modules), scratch(0xd1), bytes(4096)
    rng = random.Random(SEED)
    for case in range(64):
        rows = [(LOW,1024*PAGE,1,1)]
        for _ in range(rng.randrange(2,13)):
            start = LOW + rng.randrange(1024)*PAGE + rng.randrange(16)
            length = rng.randrange(1,16)*PAGE - rng.randrange(16)
            rows.append((start,length,rng.choice([1,2,3]),rng.choice([0,1,1,3])))
        rng.shuffle(rows)
        modules = []
        for _ in range(rng.randrange(8)):
            start = LOW + rng.randrange(1024)*PAGE + rng.randrange(32)
            modules.append((start,start+rng.randrange(1,4)*PAGE))
        yield f'ordinary-map-{case:02}', reference.boot_fixture(rows,modules,fill=rng.randrange(256)), scratch(rng.randrange(256)), bytes(4096)
    for index,baseline in enumerate((ordinary,bytes(12288),bytes(4096))):
        for size in sorted({0,1,31,len(baseline)-1,len(baseline)+1}):
            values=[ordinary,bytes(12288),bytes(4096)]
            values[index]=baseline[:size]+bytes(max(0,size-len(baseline)))
            yield f'root-{index}-length-{size}',*values
    for at in (0,7,63,127):
        work=bytearray(scratch(0x49));work[at]=1
        yield f'occupied-receipt-byte-{at}',ordinary,bytes(work),bytes(4096)
    for at in (0,7,255,4095):
        metadata=bytearray(4096);metadata[at]=1
        yield f'occupied-metadata-byte-{at}',ordinary,scratch(0x4a),bytes(metadata)
    for name,at,value in (
        ('missing-boot-receipt',32,0),('unsupported-boot-version',40,3),
        ('inconsistent-kernel-end',104,0x335000),('unsupported-row-count',48,129),
        ('unsupported-module-count',56,65),('inconsistent-canonical-size',11168,1),
        ('inconsistent-reservation-count',10008,2),('wrong-low-reservation',10024,0x200000),
        ('wrong-snapshot-reservation',152,LOW+PAGE),('wrong-dma-reservation',112,0x400000),
        ('unsupported-handoff-flag',88,64|0x1000),('wrong-boot-handoff',0,0)):
        yield name,setword(ordinary,at,value),scratch(0x72),bytes(4096)


def trace_row(stream, row):
    stream.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')


def invoke(native, label, boot, work, metadata, trace):
    expected=reference.model(boot,work,metadata)
    roots=[Buffer(value,marker) for value,marker in zip((boot,work,metadata),(0x91,0xa7,0xb3))]
    spans=[(root.address,root.address+root.length) for root in roots]
    assert all(b<=c or d<=a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:])
    status=native(*[part for root in roots for part in (root.address,root.length)])
    actual=[root.read() for root in roots]
    trace_row(trace,dict(kind='coordinator',label=label,status=status,
        expected_status=expected['status'],addresses=[r.address for r in roots],
        before=[data.hex() for data in (boot,work,metadata)],after=[data.hex() for data in actual]))
    assert status==expected['status'],(label,status,expected['status'])
    assert actual[0]==boot,(label,'boot input changed')
    assert actual[2]==expected['metadata'],(label,'complete metadata differs')
    assert actual[1][:128]==expected['receipt'],(label,'complete receipt differs')
    full_work = expected['work'] is not None
    partial_work_compared_bytes = 0
    if full_work:
        assert actual[1]==expected['work'],(label,'complete work differs',next((i for i,(a,b) in enumerate(zip(actual[1],expected['work'])) if a!=b),None))
    else:
        allowed=bytearray(len(work))
        for start,size in ((128,4176),(4320,32),(4352,32),(4384,24),(4416,4096)):
            allowed[start:start+size]=bytes([1])*size
        assert all(ok or a==b for ok,a,b in zip(allowed,actual[1],work)),(label,'undeclared scratch changed')
        partial_work_compared_bytes = allowed.count(0)
    return roots,expected,dict(label=label,status=status,signed_status=expected['signed_status'],
        observed_root_bytes=sum(map(len,actual)),
        full_roots_compared_bytes=len(actual[0])+len(actual[2])+(len(actual[1]) if full_work else 0),
        partial_work_compared_bytes=partial_work_compared_bytes,
        complete_work_compared=full_work,metadata_sha256=support.sha(actual[2]),
        work_sha256=support.sha(actual[1]),receipt_sha256=support.sha(actual[1][:128]),
        used_metadata_bytes=expected.get('used_metadata_bytes'),free_pages=expected.get('free_pages'))


def lifetime(native, label, roots, expected, trace):
    state=roots[2]
    used=expected['used_metadata_bytes']
    initial=state.read()
    boot,work=roots[0].read(),roots[1].read()
    current=initial[:used]
    calls=[]
    def operation(op,arg=0):
        nonlocal current
        request=words(op,arg,0,0)
        predicted,reply,next_state=allocator_model.model(request,24,current)
        r,p=Buffer(request,0xe7),Buffer(bytes([0x39])*24,0xea)
        before=state.read()
        actual=native(r.address,32,p.address,24,state.address,used)
        after=state.read()
        trace_row(trace,dict(kind='lifetime',label=label,operation=op,argument=arg,
            status=actual,expected_status=predicted,request=request.hex(),reply=p.read().hex(),
            metadata_before=before.hex(),metadata_after=after.hex(),state_address=state.address,
            exact_state_bytes=used))
        assert actual==predicted and p.read()==reply,(label,'allocator reply',op,arg)
        assert r.read()==request and after==next_state+initial[used:],(label,'allocator bytes',op,arg)
        assert roots[0].read()==boot and roots[1].read()==work
        current=next_state
        calls.append(dict(operation=op,argument=arg,status=actual,value=struct.unpack('<3Q',reply)[1]))
        return actual,struct.unpack('<3Q',reply)[1]
    assert operation(2)==(0,expected['free_pages'])
    held=[]
    for alignment in (1,2,4,16,64,1,1,1):
        status,address=operation(0,alignment)
        if not status:
            assert LOW<=address<HIGH and address%PAGE==0 and address not in held
            held.append(address)
        assert operation(2)==(0,expected['free_pages']-len(held))
    for address in reversed(held):
        assert operation(1,address)[0]==0
    assert state.read()==initial
    for first,last in reference.decode_boot(boot)['modules']:
        page=first//PAGE*PAGE
        if LOW<=page<HIGH and page<last:
            assert operation(1,page)[0]==7
            break
    status,address=operation(0,1)
    assert status==0 and address==expected['regions'][0][0]
    assert operation(1,address)[0]==0
    assert operation(2)==(0,expected['free_pages'])
    assert state.read()==initial and roots[0].read()==boot and roots[1].read()==work
    return dict(label=label,calls=calls,initial_and_final_metadata_identical=True,
        boot_and_publication_receipt_unchanged=True,normal_allocation_release_reuse=True,
        exact_state_bytes=used,whole_metadata_bytes=4096)


def main():
    parser=argparse.ArgumentParser()
    inputs=parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--runtime-report',type=Path)
    inputs.add_argument('--build-report',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-pmm-host.v1',status='FAIL',output=str(output),
        seed=SEED,cases=[],lifetimes=[],native_guest_executions=0,
        host_physical_provenance_claimed=False,dynamic_vm_qualified=False,
        scheduler_qualified=False,full_linux_acceptance='HOLD')
    try:
        if args.runtime_report:
            import disk_init_runtime_support as runtime
            container=runtime.runtime.verify_runtime(args.runtime_report.resolve())
            built=container['native']['pmm']
            report['runtime_report']=support.identity(args.runtime_report)
            report['actual_runtime_graph']=True
        else:
            built=json.loads(args.build_report.read_bytes())
            report['build_report']=support.identity(args.build_report)
            report['actual_runtime_graph']=False
        support.verify(built)
        report['native_graph']=built['graph']
        source_paths=set(support.source_paths())|{Path(__file__).resolve(),
            Path(reference.__file__).resolve(),Path(allocator_model.__file__).resolve()}
        report['source_inputs']={str(path.relative_to(ROOT)):support.identity(path) for path in sorted(source_paths)}
        for name,row in report['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(Path(row['path']).read_bytes())
        library=C.CDLL(built['shared_library']['path'])
        coordinator=getattr(library,support.EXPORT)
        coordinator.argtypes=[C.c_void_p,C.c_uint64]*3;coordinator.restype=C.c_uint64
        pages=library.native_disk_init_pmm_pages
        pages.argtypes=[C.c_void_p,C.c_uint64]*3;pages.restype=C.c_uint32
        parsed=support.object_support.elf(Path(built['shared_library']['path']).read_bytes())
        text=parsed['sections']['.text']
        base=C.cast(coordinator,C.c_void_p).value-parsed['symbols'][support.EXPORT]['value']
        text_address=base+text['address']
        loaded=C.string_at(text_address,text['size'])
        assert loaded==text['data']
        report['loaded_native_text']=dict(address=text_address,bytes=len(loaded),sha256=support.sha(loaded))
        with gzip.open(output/'trace.jsonl.gz','wt',encoding='utf-8') as trace:
            lifecycle_labels={'ordinary-64m','one-page','middle-module','overlapping-modules',
                'maximum-32-arenas','maximum-64-module-records','ordinary-map-00','ordinary-map-01'}
            for label,boot,work,metadata in cases():
                roots,expected,row=invoke(coordinator,label,boot,work,metadata,trace)
                report['cases'].append(row)
                if expected['status']==0:
                    _,_,again=invoke(coordinator,label+'-already-published',roots[0].read(),roots[1].read(),roots[2].read(),trace)
                    assert again['signed_status']==-16
                    report['cases'].append(again)
                    if label in lifecycle_labels:
                        report['lifetimes'].append(lifetime(pages,label,roots,expected,trace))
        assert C.string_at(text_address,text['size'])==loaded
        support.verify(built)
        for name,row in report['source_inputs'].items():
            assert support.identity(row['path'])==row
            assert support.sha((output/'inputs'/name).read_bytes())==row['sha256']
        for key in ('runtime_report','build_report'):
            if key in report:assert support.identity(report[key]['path'])==report[key]
        report['coordinator_calls']=len(report['cases'])
        report['accepted']=sum(row['status']==0 for row in report['cases'])
        report['refused']=report['coordinator_calls']-report['accepted']
        report['allocator_lifetime_calls']=sum(len(row['calls']) for row in report['lifetimes'])
        report['whole_root_bytes_compared']=sum(row['full_roots_compared_bytes'] for row in report['cases'])+4096*report['allocator_lifetime_calls']
        report['partial_work_bytes_compared']=sum(row['partial_work_compared_bytes'] for row in report['cases'])
        report['exact_root_bytes_compared']=report['whole_root_bytes_compared']+report['partial_work_bytes_compared']
        report['allowed_refusal_scratch_bytes_not_counted']=sum(row['observed_root_bytes']-row['full_roots_compared_bytes']-row['partial_work_compared_bytes'] for row in report['cases'])
        assert report['accepted']>=30 and len(report['lifetimes'])==8
        report.update(status='PASS',complete_loaded_native_text_unchanged=True,
            every_source_and_tool_reread=True,reference_independently_authored=True,
            trace=support.identity(output/'trace.jsonl.gz'))
        print(json.dumps({key:report[key] for key in ('status','coordinator_calls','accepted','refused','allocator_lifetime_calls','whole_root_bytes_compared','partial_work_bytes_compared','exact_root_bytes_compared','allowed_refusal_scratch_bytes_not_counted')},sort_keys=True))
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        support.write_json(output/'report.json',report)


if __name__=='__main__':
    main()
