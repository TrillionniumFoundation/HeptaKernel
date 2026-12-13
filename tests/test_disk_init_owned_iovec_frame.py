#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the real HIA vector caller and unchanged native scalar file owners.

Only the ownership planner and physical-copy terminal use ordinary memory
doubles. The independent word-at-a-time oracle predicts return values, all
virtual pages and the complete descriptor/OFD/inode graph.
"""
from __future__ import annotations
import argparse, copy, ctypes as C, gzip, json, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Owned iovec checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_disk_init_usercopy_frame as prior
import disk_init_usercopy_frame_build_support as native
import disk_init_usercopy_providers_build_support as providers
import disk_init_owned_iovec_model as oracle
import vfs_iovec_model as old
import test_x86_vfs_exec_io_syscalls as scalar
import author_disk_init_owned_iovec as layout
import userviews_contract as contract
M, PAGE = oracle.U64, oracle.PAGE
words, sha, identity = prior.words, native.sha, native.identity
LEGACY, INITIAL, ANON = 0x600000, 0x40006000, 0x40200000


def cases():
    for base in (LEGACY, INITIAL, ANON):
        for spec in old.cases():
            yield dict(spec=spec, base=base, original=True)
    for writing in (0, 1):
        def case(name, vectors, **settings):
            return dict(base=ANON, pages=5, spec=dict(name=('writev-' if writing else 'readv-') + name,
                op=writing, vectors=vectors, size=4096, **settings))
        yield case('cross-page-unaligned-table', [(old.rel(8199), 19), (old.rel(12321), 11)], table=4083)
        yield case('complete-1024-zero-vectors', [(0, 0)] * 1024)
        yield case('complete-1024-last-positive', [(0, 0)] * 1023 + [(old.rel(16401), 3)])
        yield case('unaligned-1024-five-pages', [(0, 0)] * 1023 + [(old.rel(20497), 3)], table=7) | dict(pages=6)
        yield case('complete-1024-one-byte-vectors', [(old.rel(16401), 1)] * 1024)
        yield case('late-negative-after-three-chunks', [(0, 0)] * 1023 + [(0, 1 << 63)])
        yield case('negative-before-fourth-page-hole', [(0, 0)] * 767 + [(0, 1 << 63)], count=1024) | dict(rights={3:(False,False)})
        yield case('late-import-hole', [(0, 0)] * 1024) | dict(rights={3:(False,False)})
        yield case('readonly-vector-table', [(old.rel(8199), 19), (old.rel(12321), 11)], table=4083) | dict(rights={0:(True,False),1:(True,False)})
        yield case('data-crosses-readonly-page', [(old.rel(12279), 31)]) | dict(rights={3:(True,False)})
        yield case('data-crosses-none-page', [(old.rel(12279), 31)]) | dict(rights={3:(False,False)})
        yield case('table-overwrites-later-table', [(old.rel(16), 16), (old.rel(8199), 7)])
        yield case('mixed-legacy-owned-data', [(LEGACY+70, 7), (old.rel(8199), 11)])
        yield case('late-range-fault-before-payload', [(old.rel(8199), 8), (oracle.USER_MAX, 1)])
        yield case('single-clamp-before-range', [(old.rel(8199), oracle.SIGNED_MAX)])
        yield case('multi-cap-at-max-rw', [(old.rel(8199), oracle.RW_MAX), (old.rel(8199), oracle.RW_MAX)])
        yield case('zero-total-max-user-address', [(oracle.USER_MAX, 0)] * 2)
        yield case('sparse-first-byte-fault', [(old.rel(20000), 8)], cursor=64) | dict(pages=4, file_size=8)
        yield case('sparse-partial-before-fault', [(old.rel(8199), 3), (old.rel(20000), 8)], cursor=64) | dict(pages=4, file_size=8)
        mixed = case('legacy-table-owned-data', [(ANON+70, 7), (LEGACY+1000, 11)])
        mixed.update(base=LEGACY, pages=1, extra_owned=True); yield mixed


def materialize(case):
    spec, base = copy.deepcopy(case['spec']), case['base']
    memory = oracle.Pages()
    memory.map(LEGACY, bytes((i*29+71)&255 for i in range(PAGE)))
    pages = case.get('pages', 1)
    memory.map(base, bytes((i*37+11)&255 for i in range(pages*PAGE)))
    if case.get('extra_owned'):
        memory.map(ANON, bytes((i*17+33)&255 for i in range(PAGE)))
    at = spec.get('table', 0)
    for i, (address, length) in enumerate(spec.get('vectors', ())):
        for offset, value in ((at+16*i, old.pointer(address,base)), (at+16*i+8,length)):
            if 0<=offset<=pages*PAGE-8:
                assert memory.write_prefix(base+offset,words(value))==8
    for offset, data in spec.get('edits', ()):
        assert memory.write_prefix(base+offset,data)==len(data)
    for index,rights in case.get('rights', {}).items():memory.rights[base+index*PAGE]=rights
    pointer = old.pointer(spec.get('pointer',old.rel(at)),base)
    count = spec.get('count',len(spec.get('vectors',())))
    if 'file_size' in case: spec['size']=case['file_size']
    model=old.initial(spec)
    memory.reads.clear();memory.writes.clear()
    return spec,memory,model,pointer,count


def run_case(case,function,library,*,reference=oracle.operate,syscall_numbers=(19,20),
             extra_registers=None,require_descriptor_graph_unchanged=False,
             prepare_model=None,encode_state=scalar.state_of):
    spec, memory, model, pointer, count = materialize(case)
    if prepare_model is not None:prepare_model(model)
    expected_memory, expected_model = copy.deepcopy(memory),copy.deepcopy(model)
    result,facts=reference(expected_model,bool(spec['op']),spec.get('fd',0),expected_memory,pointer,count)
    if case.get('original'):
        original=copy.deepcopy(model)
        value,page=old.operate(original,spec['op'],spec.get('fd',0),bytes(memory.pages[case['base']]),pointer,count,case['base'])
        assert value==result and original.encode()==expected_model.encode()
        assert page==bytes(expected_memory.pages[case['base']])
    state=encode_state(model)
    number=syscall_numbers[int(bool(spec['op']))]
    registers=dict(zip(prior.RAW,struct.unpack('<20Q',prior.frame(number,pointer)),strict=True))
    registers.update(rax=(0x1234567800000000|number),
                     rdi=spec.get('fd',0)&M,rsi=pointer&M,rdx=count&M)
    if extra_registers is not None:registers.update(extra_registers)
    raw=words(*(registers[name] for name in prior.RAW));saved=words(*(registers[name] for name in prior.SAVED))
    user=bytes(memory.pages[LEGACY]);context=bytearray((i*43+37)&255 for i in range(layout.CONTEXT_BYTES))
    context[prior.PROCESS:prior.PROCESS+32]=bytes(32)
    context[prior.STATE:prior.STATE+9024]=state
    before=[raw,user,bytes(context)]
    roots=[prior.Guarded(data,guard) for data,guard in zip(before,(0x91,0x37,0xd5),strict=True)]
    fp,up,cp=[root.pointer for root in roots];events=[];errors=[];last_plan=None
    @prior.CALLBACK
    def callback(identifier,*args):
        nonlocal last_plan
        try:
            args=[value or 0 for value in args]
            if identifier==4:
                assert args==[cp+layout.COPY_REQUEST_AT,64,cp,65600,cp+layout.COPY_PLAN_AT,192]
                request=C.string_at(args[0],64);magic,version,direction,address,amount,*reserved=struct.unpack('<8Q',request)
                assert (magic,version)==(int.from_bytes(b'HKUCQ001','little'),1)
                assert direction in (0,1) and 0<amount<=PAGE and not any(reserved)
                if not (0x40000000<=address<0x40008000 or ANON<=address<ANON+64*PAGE):
                    events.append(dict(kind='plan',address=address,amount=amount,direction=direction,result=-14))
                    return (-14)&M
                copied=0
                while copied<amount:
                    current=address+copied;base=current//PAGE*PAGE
                    rights=memory.rights.get(base,(False,False))
                    if not rights[1 if direction else 0]:break
                    copied+=min(amount-copied,PAGE-current%PAGE)
                encoded=words(int.from_bytes(b'HKUCP001','little'),1,direction,address,amount,copied,0,1)+bytes(128)
                C.memmove(args[4],encoded,192);last_plan=(direction,address,amount,copied,encoded)
                events.append(dict(kind='plan',address=address,amount=amount,direction=direction,copied=copied,result=0));return 0
            if identifier==5:
                assert args==[cp+layout.COPY_PLAN_AT,192,cp,65600,cp+prior.STAGE,4096]
                assert last_plan is not None
                direction,address,amount,copied,encoded=last_plan
                assert C.string_at(args[0],192)==encoded
                if direction:
                    data=C.string_at(args[4],copied)
                    assert memory.write_prefix(address,data)==copied
                else:
                    data=memory.read_prefix(address,copied);assert len(data)==copied
                    if copied:C.memmove(args[4],data,copied)
                events.append(dict(kind='terminal',address=address,direction=direction,copied=copied,data_sha256=sha(data)))
                return copied
            raise AssertionError(('unexpected import',identifier))
        except BaseException as error:errors.append(repr(error));return (-5)&M
    library.install_observer(callback)
    status=int(function(fp,160,up,PAGE,cp,layout.CONTEXT_BYTES))
    assert not errors,(spec['name'],errors)
    actual=[root.read() for root in roots]
    wanted_raw=raw[:112]+words(result)+raw[120:]
    assert status==0 and actual[0]==wanted_raw,(spec['name'],case['base'],status,struct.unpack_from('<Q',actual[0],112)[0],result)
    assert actual[1]==bytes(expected_memory.pages[LEGACY]),(spec['name'],'legacy bytes')
    for base,data in memory.pages.items():
        if base!=LEGACY:assert data==expected_memory.pages[base],(spec['name'],hex(base),'whole virtual page')
    wanted_state=encode_state(expected_model)
    assert actual[2][prior.STATE:prior.STATE+9024]==wanted_state,(spec['name'],'whole canonical state')
    assert actual[2][prior.STATE+8992:prior.STATE+9024]==state[8992:],(spec['name'],'execution pin tail changed')
    if require_descriptor_graph_unchanged:
        assert actual[2][prior.STATE:prior.STATE+768]==state[:768],(spec['name'],'descriptor and OFD graph changed')
    assert actual[2][prior.SAVED_AT:prior.SAVED_AT+128]==saved
    assert actual[2][prior.REQUEST:prior.REQUEST+136]==saved+bytes(8)
    assert actual[2][prior.ADAPTER:prior.ADAPTER+16]==words(1,result)
    allowed=[(prior.STAGE,4096),(prior.STATE,9024),(prior.SAVED_AT,128),(prior.ADAPTER,16),(prior.REQUEST,136)]
    allowed.extend((row['offset'],row['bytes']) for row in layout.REGIONS.values())
    untouched=bytearray(b'\1'*layout.CONTEXT_BYTES)
    for offset,size in allowed:untouched[offset:offset+size]=bytes(size)
    assert all(not flag or actual[2][i]==before[2][i] for i,flag in enumerate(untouched)),(spec['name'],'unowned context mutation')
    return dict(name=spec['name'],base=case['base'],status='PASS',result=result,
        imported_total=facts['imported'].total if facts['imported'] else None,target=facts['target'],copied=facts['copied'],
        immutable_vectors=len(facts['imported'].vectors) if facts['imported'] else 0,
        original_one_page_model_agrees=bool(case.get('original')),sparse_fault=facts['sparse_fault'],events=events,
        complete_raw_frame_bytes_compared=160,complete_virtual_page_bytes_compared=len(memory.pages)*PAGE,
        complete_canonical_state_bytes_compared=9024,unchanged_context_bytes_compared=sum(untouched),
        before_sha256=list(map(sha,before)),after_sha256=list(map(sha,actual)))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--providers-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();built=native.verify(json.loads(args.native_report.read_bytes()))
    owners=providers.verify(json.loads(args.providers_report.read_bytes()))
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-iovec-caller.v1',status='FAIL',runtime_qualified=False,
        actual_privileged_calls=0,full_linux_acceptance='HOLD',native_report=identity(args.native_report),providers_report=identity(args.providers_report))
    try:
        paths=set(native.source_paths())|set(providers.source_paths())|{Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}
        for name,row in report['source_inputs'].items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld')}
        report['tools']['python']=identity(Path(sys.executable).resolve())
        report['commands']=[]
        doubles=prior.DOUBLES
        for name in ('vfs_write_preflight','vfs_read_stage','native_vfs_write_commit','vfs_read_commit'):
            doubles,count=re.subn(r'uint64_t '+name+r'\([^}]+}\n','',doubles);assert count==1
        src=out/'doubles.c';src.write_text(doubles);obj=out/'doubles.o';shared=out/'caller.so'
        objects=owners['vfs']['object_paths']
        commands=[[report['tools']['cc']['path'],'-O2','-fPIC','-fno-stack-protector','-c',str(src),'-o',str(obj)],
            [report['tools']['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),built['native']['path'],*objects,str(obj)]]
        for index,argv in enumerate(commands):
            completed=subprocess.run(argv,capture_output=True,timeout=60)
            (out/f'command-{index}.stdout').write_bytes(completed.stdout)
            (out/f'command-{index}.stderr').write_bytes(completed.stderr)
            report['commands'].append(dict(argv=argv,returncode=completed.returncode,
                stdout_sha256=sha(completed.stdout),stderr_sha256=sha(completed.stderr)))
            assert completed.returncode==0,completed.stderr
        report['linked_binding']=contract.linked_binding(Path(built['native']['path']).read_bytes(),shared,imports=native.IMPORTS,exports=native.EXPORTS)
        library=C.CDLL(str(shared));fn=library.native_disk_init_usercopy_frame
        fn.argtypes,fn.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
        library.install_observer.argtypes=[prior.CALLBACK];library.install_observer.restype=None
        parsed=contract.elf(shared.read_bytes());load=C.cast(fn,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value'];section=parsed['sections']['.text']
        assert C.string_at(load+section['address'],section['size'])==section['data']
        rows=[]
        with gzip.open(out/'calls.jsonl.gz','wt') as trace:
            for case in cases():
                row=run_case(case,fn,library);rows.append(row);trace.write(json.dumps(row,sort_keys=True)+'\n')
        assert C.string_at(load+section['address'],section['size'])==section['data']
        native.verify(json.loads(args.native_report.read_bytes()));providers.verify(json.loads(args.providers_report.read_bytes()))
        assert identity(args.native_report)==report['native_report']
        assert identity(args.providers_report)==report['providers_report']
        for row in report['tools'].values():assert identity(row['path'])==row
        for name,row in report['source_inputs'].items():assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_caller_calls=len(rows),real_scalar_provider_objects=6,
            original_one_page_differential_cases=sum(r['original_one_page_model_agrees'] for r in rows),
            maximum_completed_import=max(r['immutable_vectors'] for r in rows),
            instrumented_copy_calls=sum(len(r['events']) for r in rows),
            complete_loaded_text_unchanged=True,all_source_inputs_reread=True,
            all_tools_and_report_identities_reread=True,trace=identity(out/'calls.jsonl.gz'))
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),all_source_inputs_reread=False,
            all_tools_and_report_identities_reread=False);raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_caller_calls','original_one_page_differential_cases','maximum_completed_import')}))


if __name__=='__main__':main()
