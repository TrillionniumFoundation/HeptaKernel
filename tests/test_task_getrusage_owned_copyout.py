#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary caller/planner observations with an explicit ordinary HIA terminal double.

The production privileged terminal is never loaded or called. Numeric user
addresses are serialized model inputs, never dereferenced by this harness.
"""
from __future__ import annotations
import argparse, collections, ctypes as C, json, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getrusage host checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_getrusage_owned_copyout_build_support as native
import task_getrusage_values_step_oracle as values_oracle
import test_disk_init_usercopy_plan as plan_oracle
author=native.author
sha,identity,write_json=native.sha,native.identity,native.write_json
MASK=(1<<64)-1
SCHEMA='heptakernel.task-getrusage-owned-copyout-host.v1'
MARKER=int.from_bytes(b'GOCDOUBL','little')

def get(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def edited(raw,at,value):
    out=bytearray(raw);put(out,at,value);return bytes(out)

def model(request,owners,before,operation):
    result=dict(status=author.INVALID,work=before,values_entries=0,planner_entries=0,
        terminal_double_entries=0,planned_prefix=None,stage_published=False)
    if (len(request),len(owners),len(before))!=(288,65600,4640) or get(request,0)!=1:return result
    result['values_entries']=1
    code,unused,projection=values_oracle.expected(get(request,8),request[24:],before[:288])
    work=bytearray(before);work[:288]=projection
    if code:
        result.update(status=code,work=bytes(work));return result
    work[288:432]=projection[:144];result['stage_published']=True
    q=struct.pack('<8Q',author.REQUEST_MAGIC,1,1,get(request,16),144,0,0,0)
    work[4384:4448]=q;result['planner_entries']=1
    if operation=='planner-double':
        code=get(work,4448+184);plan=bytes(work[4448:])
    else:
        planned=plan_oracle.model(q,owners,bytes(work[4448:]))
        code=planned['status'];plan=planned['output'];work[4448:]=plan
    if code:
        result.update(status=code if code in (author.INVALID,author.INTERNAL,author.FAULT) else author.INTERNAL,
            work=bytes(work));return result
    prefix=get(plan,40);result['planned_prefix']=prefix;result['terminal_double_entries']=1
    mode=get(work,288+4032);override=get(work,288+4040);calls=get(work,288+4048)
    put(work,288+4048,calls+1);put(work,288+4056,prefix)
    put(work,288+4064,get(plan,24));put(work,288+4072,MARKER)
    returned=prefix if mode==0 else override
    code=(0 if prefix==144 else author.FAULT) if returned==prefix and prefix<=144 else author.INTERNAL
    result.update(status=code,work=bytes(work));return result

def cases():
    usage=values_oracle.usage
    records=[usage.Values(page,utime_ns=i*1000000999,stime_ns=i*2000001234,
        maxrss_pages=i*17,minflt=i*3,majflt=i*5,inblock=i*7,oublock=i*11,
        nvcsw=i*13,nivcsw=i*19).bytes() for i,page in ((1,12),(2,16),(3,10))]
    values=b''.join(records)
    empty=plan_oracle.fixture(seed=23)
    fragmented=plan_oracle.fixture(fragmented=True,seed=29)
    mapped=plan_oracle.transition(fragmented,plan_oracle.policy.admit(length=4*4096))
    readonly=plan_oracle.transition(mapped,plan_oracle.policy.admit(10,plan_oracle.ANON+4096,4096,prot=1))
    bad_owner=edited(empty,0,0);base=plan_oracle.INITIAL+4*4096;rows=[]
    def add(name,which=0,address=base+13,owners=empty,data=values,work=None,operation='ordinary',repeat=1,request=None):
        if work is None:
            work=bytearray((i*37+len(rows)*11)&255 for i in range(4640))
            for offset in (4032,4040,4048,4056,4064,4072):put(work,288+offset,0)
            work=bytes(work)
        if request is None:request=struct.pack('<3Q',1,which&MASK,address&MASK)+data
        rows.append(dict(name=name,request=bytes(request),owners=bytes(owners),work=bytes(work),
            operation=operation,repeat=repeat))
    for which in (0,1,0xffffffff):
        for label,address in [('unaligned',base+13),('single-end',base+3952),('two-pages',base+4000),
            ('partial96',plan_oracle.INITIAL+7*4096+4000),('readonly-zero',plan_oracle.INITIAL+13)]:
            add(f'{which}:{label}',which,address)
        add(f'{which}:high32',which|(0xa5a55a5a<<32))
    for address in (0,0x600000,plan_oracle.INITIAL-1,plan_oracle.INITIAL+4096,
                    plan_oracle.ANON+64*4096,(1<<47)-4096,MASK):
        add('address:'+str(address),address=address)
    for which in (2,0xfffffffe,0x80000000,(7<<32)|2,MASK-2):
        add('selector-before-owner-address:'+str(which),which,address=0,owners=bad_owner)
    for which,selected in values_oracle.SELECTORS.items():
        for slot in range(3):add(f'record:{which}:{slot}',which,data=edited(values,slot*88,0))
        for value in (0,9,64):add(f'page-shift:{which}:{value}',which,data=edited(values,selected+8,value))
        add(f'full-counter:{which}',which,data=b''.join(usage.Values(12,
            **dict.fromkeys(usage.VALUE_FIELDS,MASK)).bytes() for _ in range(3)))
    for version in (0,2,(1<<32)|1):add('version:'+str(version),request=struct.pack('<3Q',version,0,base)+values)
    normal=struct.pack('<3Q',1,0,base)+values
    for size in (0,1,287,289):add('request-shape:'+str(size),request=(normal+bytes(288))[:size])
    for size in (0,65599,65601):add('owners-shape:'+str(size),owners=(empty+b'x')[:size])
    for size in (0,4639,4641):add('work-shape:'+str(size),work=bytes([0xa5])*size)
    for label,owners in [('empty',empty),('mapped-fragmented',mapped),('second-readonly',readonly)]:
        for address in (plan_oracle.ANON+13,plan_oracle.ANON+3952,plan_oracle.ANON+4000,
                        plan_oracle.ANON+4096+4000,plan_oracle.ANON+3*4096+4000):
            add(label+':'+str(address),address=address,owners=owners)
    for at in (0,272,53248,40960):add('owner-refusal:'+str(at),owners=edited(empty,at,get(empty,at)^1))
    for address in (base,plan_oracle.INITIAL+7*4096+4000,plan_oracle.INITIAL):
        for returned in (0,1,143,144,145,1<<32,author.INVALID,author.INTERNAL,author.FAULT,MASK):
            work=bytearray([0x69]*4640)
            for offset in (4032,4040,4048,4056,4064,4072):put(work,288+offset,0)
            put(work,288+4032,1);put(work,288+4040,returned)
            add(f'terminal-return:{address}:{returned}',address=address,work=work)
    for code in (author.INVALID,author.INTERNAL,author.FAULT,1,22,1<<32,0xffffffff00000000):
        work=bytearray(4640);put(work,4448+184,code)
        add('planner-status:'+str(code),work=work,operation='planner-double')
    for prefix in (0,96,144,145,(1<<32)+144,MASK):
        work=bytearray(4640);work[4448:4512]=struct.pack('<8Q',plan_oracle.PLAN_MAGIC,1,1,base,144,prefix,0,1)
        add('planner-prefix:'+str(prefix),work=work,operation='planner-double')
    add('retained-work-reuse',repeat=3)
    assert len({r['name'] for r in rows})==len(rows)
    return rows

class RootBuffer:
    def __init__(self,data,alignment,guard):
        self.length=len(data);self.owner=C.create_string_buffer(self.length+alignment+128)
        self.base=C.addressof(self.owner);self.address=(self.base+64+alignment-1)//alignment*alignment
        self.offset=self.address-self.base;self.size=C.sizeof(self.owner)
        C.memset(self.base,guard,self.size)
        if data:C.memmove(self.address,data,len(data))
        self.guard=guard
        self.meta=dict(allocation_address=self.base,allocation_bytes=self.size,
            address=self.address,bytes=self.length,offset=self.offset,alignment=alignment,guard=guard)
    def full(self):return self.owner.raw
    def payload(self):
        raw=self.full();assert raw[:self.offset]==bytes([self.guard])*self.offset
        assert raw[self.offset+self.length:]==bytes([self.guard])*(self.size-self.offset-self.length)
        return raw[self.offset:self.offset+self.length]

def store_blob(output,raw):
    digest=sha(raw);path=Path(output)/'roots'/(digest+'.bin')
    if not path.exists():path.write_bytes(raw)
    assert path.read_bytes()==raw
    return dict(sha256=digest,bytes=len(raw),file=str(path.relative_to(output)))

def read_blob(output,row):
    path=Path(output)/row['file'];assert path.is_relative_to(Path(output))
    raw=path.read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['sha256'];return raw

def journal(output,row):
    with (Path(output)/'journal.jsonl').open('ab') as stream:
        stream.write((json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode())
        stream.flush()
        import os
        os.fsync(stream.fileno())

def build_host_graphs(output,production):
    directory=Path(output)/'host-graphs';directory.mkdir()
    compiler=Path(production['compilers']['disjoint']['path'])
    terminal=native.compile_pair(directory/'doubles',compiler,'terminal-double',native.terminal_double_source())
    planner=native.compile_pair(directory/'doubles',compiler,'planner-double',native.planner_double_source())
    keys=('name','kind','parameters','result','effects','register_words','calls','contract')
    for row,name in ((terminal,author.TERMINAL),(planner,author.PLANNER)):
        records=native.abi_records(Path(row['path']))
        assert [[r[k] for k in keys] for r in records]==[[name,2,[6,6,7],1,14,6,0,1]]
    result={}
    for operation in ('ordinary','planner-double'):
        folder=directory/operation;folder.mkdir()
        ordinary=[Path(production['objects'][role]['path']) if role!='planner' or operation=='ordinary'
                  else Path(planner['path']) for role in native.ORDINARY_ROLES]
        ordinary.append(Path(terminal['path']))
        assert Path(production['terminal']['object_paths'][0]) not in ordinary
        admission=folder/'ordinary-admission';admission.mkdir()
        graph=native.linking.admit_and_link(Path(production['compilers']['core']['path']),admission,ordinary,
            exported=author.PLANNER,expected_object_sha256=[sha(p.read_bytes()) for p in ordinary])
        caller=Path(production['objects']['caller']['path']);all_paths=[caller,*ordinary]
        linked=native.link_complete(folder/'linked',all_paths,author.EXPORT,[sha(p.read_bytes()) for p in all_paths])
        row=dict(operation=operation,terminal_double=terminal,planner_double=planner if operation!='ordinary' else None,
            original_caller=identity(caller),ordinary_object_paths=list(map(str,ordinary)),
            ordinary_graph=graph,ordinary_admission=str(admission),object_paths=list(map(str,all_paths)),
            library=linked,full_text_binding=native.linked_binding(all_paths,linked['path'],native.EXPORTS),
            caller_binding=native.user_contract.linked_binding(caller.read_bytes(),linked['path'],
                imports=native.CALLER_IMPORTS,exports=native.CALLER_EXPORTS),
            stack=native.measure_stack(linked['path'],native.EXPORTS),
            original_privileged_terminal_linked=False,original_privileged_terminal_calls=0)
        result[operation]=row
    return result

def verify_host_graphs(graphs,production):
    assert set(graphs)=={'ordinary','planner-double'}
    for operation,row in graphs.items():
        native.verify_pair(row['terminal_double'],native.terminal_double_source())
        if operation=='planner-double':native.verify_pair(row['planner_double'],native.planner_double_source())
        else:assert row['planner_double'] is None
        doubles=[(row['terminal_double'],author.TERMINAL)]
        if row['planner_double'] is not None:doubles.append((row['planner_double'],author.PLANNER))
        keys=('name','kind','parameters','result','effects','register_words','calls','contract')
        for double,name in doubles:
            assert double['compiler']==production['compilers']['disjoint']
            records=native.abi_records(Path(double['path']))
            assert [[r[k] for k in keys] for r in records]==[[name,2,[6,6,7],1,14,6,0,1]]
        ordinary=[production['objects'][role]['path'] if role!='planner' or operation=='ordinary'
                  else row['planner_double']['path'] for role in native.ORDINARY_ROLES]
        ordinary.append(row['terminal_double']['path'])
        assert row['ordinary_object_paths']==ordinary
        paths=[production['objects']['caller']['path'],*ordinary]
        assert row['object_paths']==paths and row['original_caller']==identity(paths[0])
        assert production['terminal']['object_paths'][0] not in paths
        assert identity(row['library']['path'])==row['library']
        assert row['full_text_binding']==native.linked_binding(paths,row['library']['path'],native.EXPORTS)
        assert row['caller_binding']==native.user_contract.linked_binding(Path(paths[0]).read_bytes(),
            row['library']['path'],imports=native.CALLER_IMPORTS,exports=native.CALLER_EXPORTS)
        assert row['stack']==native.measure_stack(row['library']['path'],native.EXPORTS)
        assert not row['original_privileged_terminal_linked'] and row['original_privileged_terminal_calls']==0
        gate=row['ordinary_graph']['prelink'];records=9 if operation=='ordinary' else 8
        relocations=2 if operation=='ordinary' else 1
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(5,records,relocations,24,0)
        admission=Path(row['ordinary_admission']);raws=[Path(p).read_bytes() for p in ordinary]
        assert (admission/'bundle.bin').read_bytes()==native.linking.bundle(raws)
        assert gate['admitted_object_sha256']==[sha(raw) for raw in raws]
        assert gate['linux_memfd_seals']==15 and gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
        for name,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
            assert sha((admission/name).read_bytes())==gate[field]
        answer=(admission/'gate-output.bin').read_bytes()
        assert answer[:8]==b'HIALVO01' and struct.unpack_from('<3Q',answer,8)==(5,records,relocations)
        assert list(struct.unpack_from('<5Q',answer,32))==gate['order'] and sorted(gate['order'])==list(range(5))
        assert gate['order'].index(1)<gate['order'].index(0)
        if operation=='ordinary':assert gate['order'].index(3)<gate['order'].index(2)
        assert len(answer)==256 and answer[72:]==bytes(184)
        lockpath=ROOT/'compatibility/hia-view-prelink24-lock.json';lock=json.loads(lockpath.read_bytes())
        raw=(admission/'gate.o').read_bytes();text=native.elf(raw)['sections']['.text']['data']
        assert sha(raw)==lock['object_sha256'] and sha(text)==lock['text_sha256']
        assert (admission/'gate.stdout').read_bytes()==raw and not (admission/'gate.stderr').read_bytes()
        assert (admission/'gate.hepta').read_bytes()==(ROOT/lock['source']).read_bytes()
        assert native.elf((admission/'gate.so').read_bytes())['sections']['.text']['data']==text
        tool=gate['native_gate']
        assert tool['compiler_sha256']==production['compilers']['core']['sha256']==lock['compiler_sha256']
        assert tool['source_sha256']==lock['source_sha256']==sha((admission/'gate.hepta').read_bytes())
        assert tool['object_sha256']==lock['object_sha256']==sha(raw)
        assert tool['loaded_complete_text_sha256']==lock['text_sha256']==sha(text)
        assert tool['loaded_complete_text_unchanged'] is tool['original_16_object_gate_and_locks_unchanged'] is True
        assert tool['lock_sha256']==sha(lockpath.read_bytes()) and tool['undefined_symbols']==[]
        assert (tool['object_capacity'],tool['abi_record_capacity'],tool['output_bytes'],tool['workspace_bytes'])==(24,1024,256,65536)
        assert len((admission/'gate-workspace.bin').read_bytes())==65536

def load_library(row):
    path=Path(row['library']['path']);parsed=native.elf(path.read_bytes())
    text=parsed['sections']['.text'];library=C.CDLL(str(path));function=getattr(library,author.EXPORT)
    function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint64
    address=C.cast(function,C.c_void_p).value;base=address-parsed['symbols'][author.EXPORT]['value']
    addresses={name:C.cast(getattr(library,name),C.c_void_p).value for name in native.EXPORTS}
    assert addresses=={name:base+parsed['symbols'][name]['value'] for name in native.EXPORTS}
    loaded=dict(library=row['library'],load_base=base,function_address=address,all_export_addresses=addresses,
        text_address=base+text['address'],text_bytes=text['size'],text_sha256=sha(text['data']))
    check_loaded(loaded,text['data'])
    return library,function,loaded,text['data']

def check_loaded(row,text):
    assert identity(row['library']['path'])==row['library']
    assert sha(text)==row['text_sha256'] and len(text)==row['text_bytes']
    assert C.string_at(row['text_address'],len(text))==text

def run(native_report,output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False);(output/'roots').mkdir()
    rows=cases();total=sum(row['repeat'] for row in rows)
    result=dict(schema=SCHEMA,status='STARTED',output=str(output),native_subject_entry_calls=None,
        original_privileged_terminal_calls=0,privileged_host_calls=0,guest_executions=0,
        host_linux_getrusage_calls=0,actual_user_bytes_copied=0,real_accounting_samples=0,
        default_runtime_qualified=False,full_linux_acceptance='HOLD',cases=len(rows),planned_entries=total)
    result.update(stack_profile=author.STACK_PROFILE,standalone_65536_status='HOLD',
        standalone_65536_qualified=False,component_graph_feasibility_only=True,
        integrated_caller_stack_proved=False,real_production_memory_copy=False)
    write_json(output/'report.json',result)
    counters=dict(attempts=0,returned=0,verified=0,
        by_operation={op:dict(attempts=0,returned=0,verified=0) for op in ('ordinary','planner-double')})
    write_json(output/'counters.json',counters)
    (output/'journal.jsonl').write_bytes(b'');(output/'observations.jsonl').write_bytes(b'')
    try:
        original=Path(native_report).resolve();original_bytes=original.read_bytes()
        production=native.verify(json.loads(original_bytes))
        assert original.read_bytes()==original_bytes
        (output/'native-report.original.json').write_bytes(original_bytes)
        result.update(native_report=identity(original),saved_native_report=identity(output/'native-report.original.json'),
            source_inputs=production['source_inputs'])
        signature=sha(json.dumps(result['source_inputs'],sort_keys=True,separators=(',',':')).encode())
        result['source_manifest_sha256']=signature
        graphs=build_host_graphs(output,production);verify_host_graphs(graphs,production)
        result['host_graphs']=graphs;write_json(output/'report.json',result)
        libraries={op:load_library(row) for op,row in graphs.items()}
        result['loaded']={op:value[2] for op,value in libraries.items()}
        write_json(output/'report.json',result)
        observed=[];totals=collections.Counter()
        for case_index,case in enumerate(rows):
            roots=[RootBuffer(case[name],align,guard) for name,align,guard in
                [('request',8,0x93),('owners',4096,0xa1),('work',8,0xb7)]]
            spans=sorted((r.base,r.base+r.size) for r in roots)
            assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
            expected_payloads=[case['request'],case['owners'],case['work']]
            operation=case['operation'];library,function,loaded,text=libraries[operation]
            for iteration in range(case['repeat']):
                index=len(observed)
                assert [root.payload() for root in roots]==expected_payloads
                expected=model(*expected_payloads,operation)
                native.check_inputs(result['source_inputs']);check_loaded(loaded,text)
                before=[store_blob(output,root.full()) for root in roots]
                allocations=[root.meta for root in roots]
                common=dict(index=index,case=case_index,iteration=iteration,name=case['name'],
                    operation=operation,source_manifest_sha256=signature,loaded_text_sha256=loaded['text_sha256'])
                counters['attempts']+=1;counters['by_operation'][operation]['attempts']+=1
                journal(output,dict(common,phase='ATTEMPT',allocations=allocations,before=before))
                write_json(output/'counters.json',counters)
                returned=function(*[arg for root in roots for arg in (root.address,root.length)])
                after=[store_blob(output,root.full()) for root in roots]
                counters['returned']+=1;counters['by_operation'][operation]['returned']+=1
                journal(output,dict(common,phase='RETURN',returned=returned,after=after))
                write_json(output/'counters.json',counters)
                expected_payloads[2]=expected['work']
                assert returned==expected['status'],(case['name'],returned,expected['status'])
                assert [root.payload() for root in roots]==expected_payloads,(case['name'],'whole root/guard mismatch')
                native.check_inputs(result['source_inputs']);check_loaded(loaded,text)
                observation=dict(common,returned=returned,roots=[
                    dict(allocation=meta,before=left,after=right)
                    for meta,left,right in zip(allocations,before,after,strict=True)])
                with (output/'observations.jsonl').open('ab') as stream:
                    stream.write((json.dumps(observation,sort_keys=True)+'\n').encode());stream.flush()
                    import os
                    os.fsync(stream.fileno())
                observed.append(observation)
                counters['verified']+=1;counters['by_operation'][operation]['verified']+=1
                journal(output,dict(common,phase='VERIFIED',observation_sha256=sha(json.dumps(observation,sort_keys=True).encode())))
                write_json(output/'counters.json',counters)
                totals['terminal_double_entries']+=expected['terminal_double_entries']
                totals['values_provider_routes']+=expected['values_entries']
                totals['original_planner_routes' if operation=='ordinary' else 'controlled_planner_routes']+=expected['planner_entries']
                totals['complete_payload_bytes_compared']+=sum(root.length for root in roots)
                totals['complete_allocation_bytes_compared']+=sum(root.size for root in roots)
                totals['stage_publications']+=int(expected['stage_published'])
                totals['complete_return_zero']+=int(returned==0)
                totals['return_efault']+=int(returned==author.FAULT)
                totals['return_einval']+=int(returned==author.INVALID)
                totals['return_eio']+=int(returned==author.INTERNAL)
                totals['root_reuses']+=int(iteration>0)*3
        assert len(observed)==total and counters['attempts']==counters['returned']==counters['verified']==total
        native.verify(production);verify_host_graphs(graphs,production)
        for library,function,loaded,text in libraries.values():check_loaded(loaded,text)
        result.update(status='PASS',native_subject_entry_calls=total,counters=counters,totals=dict(totals),
            simulated_terminal_native_entries=totals['terminal_double_entries'],
            source_manifest_checks=2*total,loaded_text_checks=2*total,
            production_library_loaded=False,original_caller_object_byte_identical=True,
            saved_readback='required separately',all_artifacts=native.artifacts(output))
        write_json(output/'report.json',result)
        verify_saved(output/'report.json')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),counters=counters,
            native_subject_entry_calls=counters['returned'],verified_entries=counters['verified'])
        write_json(output/'report.json',result);raise
    return result

def verify_saved(path):
    path=Path(path).resolve();output=path.parent;result=json.loads(path.read_bytes())
    assert result['schema']==SCHEMA and result['status']=='PASS'
    assert result['all_artifacts']==native.artifacts(output)
    assert identity(result['native_report']['path'])==result['native_report']
    assert identity(result['saved_native_report']['path'])==result['saved_native_report']
    original=Path(result['native_report']['path']).read_bytes()
    assert original==(output/'native-report.original.json').read_bytes()
    production=native.verify(json.loads(original))
    assert result['source_inputs']==production['source_inputs']
    native.check_inputs(result['source_inputs'])
    signature=sha(json.dumps(result['source_inputs'],sort_keys=True,separators=(',',':')).encode())
    assert signature==result['source_manifest_sha256']
    verify_host_graphs(result['host_graphs'],production)
    for operation,loaded in result['loaded'].items():
        assert loaded['library']==result['host_graphs'][operation]['library']
        parsed=native.elf(Path(loaded['library']['path']).read_bytes());text=parsed['sections']['.text']
        assert loaded['text_bytes']==text['size'] and loaded['text_sha256']==sha(text['data'])
        assert loaded['text_address']==loaded['load_base']+text['address']
        assert loaded['all_export_addresses']=={n:loaded['load_base']+parsed['symbols'][n]['value'] for n in native.EXPORTS}
        assert loaded['function_address']==loaded['all_export_addresses'][author.EXPORT]
    observations=[json.loads(line) for line in (output/'observations.jsonl').read_text().splitlines()]
    events=[json.loads(line) for line in (output/'journal.jsonl').read_text().splitlines()]
    cases_now=cases();total=sum(row['repeat'] for row in cases_now);index=0;totals=collections.Counter()
    by_operation={op:dict(attempts=0,returned=0,verified=0) for op in ('ordinary','planner-double')}
    for case_index,case in enumerate(cases_now):
        payloads=[case['request'],case['owners'],case['work']];previous=None
        for iteration in range(case['repeat']):
            row=observations[index];operation=case['operation']
            expected=model(*payloads,operation)
            common=dict(index=index,case=case_index,iteration=iteration,name=case['name'],
                operation=operation,source_manifest_sha256=signature,
                loaded_text_sha256=result['loaded'][operation]['text_sha256'])
            for key,value in common.items():assert row[key]==value
            assert row['returned']==expected['status']
            wanted_after=[payloads[0],payloads[1],expected['work']]
            spans=[]
            for ordinal,(root,left,right) in enumerate(zip(row['roots'],payloads,wanted_after,strict=True)):
                meta=root['allocation'];offset=meta['offset'];length=meta['bytes'];size=meta['allocation_bytes']
                assert meta['alignment']==(8,4096,8)[ordinal] and meta['guard']==(0x93,0xa1,0xb7)[ordinal]
                assert all(type(meta[key]) is int for key in ('allocation_address','allocation_bytes','address','bytes','offset','alignment','guard'))
                assert length==len(left)==len(right) and meta['address']==meta['allocation_address']+offset
                assert offset>=64 and size-offset-length>=64
                assert meta['address']%meta['alignment']==0
                before=read_blob(output,root['before']);after=read_blob(output,root['after'])
                assert len(before)==len(after)==size
                prefix=bytes([meta['guard']])*offset;suffix=bytes([meta['guard']])*(size-offset-length)
                assert before==prefix+left+suffix and after==prefix+right+suffix
                spans.append((meta['allocation_address'],meta['allocation_address']+size))
            spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
            if previous is not None:
                assert [r['allocation'] for r in row['roots']]==[r['allocation'] for r in previous['roots']]
                assert [r['before'] for r in row['roots']]==[r['after'] for r in previous['roots']]
            attempt,returned,verified=events[3*index:3*index+3]
            assert attempt==dict(common,phase='ATTEMPT',allocations=[r['allocation'] for r in row['roots']],
                before=[r['before'] for r in row['roots']])
            assert returned==dict(common,phase='RETURN',returned=row['returned'],after=[r['after'] for r in row['roots']])
            assert verified==dict(common,phase='VERIFIED',observation_sha256=sha(json.dumps(row,sort_keys=True).encode()))
            for phase in by_operation[operation]:by_operation[operation][phase]+=1
            totals['terminal_double_entries']+=expected['terminal_double_entries']
            totals['values_provider_routes']+=expected['values_entries']
            totals['original_planner_routes' if operation=='ordinary' else 'controlled_planner_routes']+=expected['planner_entries']
            totals['complete_payload_bytes_compared']+=sum(r['allocation']['bytes'] for r in row['roots'])
            totals['complete_allocation_bytes_compared']+=sum(r['allocation']['allocation_bytes'] for r in row['roots'])
            totals['stage_publications']+=int(expected['stage_published'])
            totals['complete_return_zero']+=int(row['returned']==0)
            totals['return_efault']+=int(row['returned']==author.FAULT)
            totals['return_einval']+=int(row['returned']==author.INVALID)
            totals['return_eio']+=int(row['returned']==author.INTERNAL)
            totals['root_reuses']+=int(iteration>0)*3
            payloads=wanted_after;previous=row;index+=1
    assert index==len(observations)==total and len(events)==3*total
    counters=dict(attempts=total,returned=total,verified=total,by_operation=by_operation)
    assert result['counters']==json.loads((output/'counters.json').read_bytes())==counters
    assert result['totals']==dict(totals)
    assert result['native_subject_entry_calls']==result['planned_entries']==total
    assert result['simulated_terminal_native_entries']==totals['terminal_double_entries']
    assert result['source_manifest_checks']==result['loaded_text_checks']==2*total
    assert result['original_privileged_terminal_calls']==result['privileged_host_calls']==result['guest_executions']==0
    assert result['host_linux_getrusage_calls']==result['actual_user_bytes_copied']==result['real_accounting_samples']==0
    assert not result['default_runtime_qualified'] and not result['production_library_loaded']
    assert result['full_linux_acceptance']=='HOLD' and result['original_caller_object_byte_identical'] is True
    assert result['stack_profile']==production['stack_profile']==author.STACK_PROFILE
    assert result['standalone_65536_status']==production['standalone_65536_status']=='HOLD'
    assert result['standalone_65536_qualified'] is False
    assert result['component_graph_feasibility_only'] is True
    assert result['integrated_caller_stack_proved'] is result['real_production_memory_copy'] is False
    return dict(status='PASS_SAVED_READBACK',verified_original_subject_entries=total,
        native_entries_added=0,privileged_calls_added=0,guest_executions_added=0,
        stack_profile=result['stack_profile'],standalone_65536_status='HOLD',
        standalone_65536_qualified=False,integrated_caller_stack_proved=False,
        real_production_memory_copy=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native-report',type=Path);p.add_argument('--output',type=Path)
    p.add_argument('--verify-only',type=Path);p.add_argument('--model-only',action='store_true')
    args=p.parse_args()
    if args.model_only:
        rows=cases();counts=collections.Counter()
        for row in rows:
            work=row['work']
            for unused in range(row['repeat']):
                predicted=model(row['request'],row['owners'],work,row['operation'])
                work=predicted['work'];counts['entries']+=1;counts['terminal_double_routes']+=predicted['terminal_double_entries']
                counts[row['operation']]+=1
        result=dict(status='PURE_MODEL',counts=dict(counts),native_subject_entry_calls=0)
    elif args.verify_only:
        assert args.native_report is args.output is None
        result=verify_saved(args.verify_only)
    else:
        assert args.native_report and args.output
        result=run(args.native_report,args.output)
    print(json.dumps({key:result[key] for key in ('status','counts','native_subject_entry_calls',
        'simulated_terminal_native_entries','verified_original_subject_entries','native_entries_added',
        'privileged_calls_added','guest_executions_added','stack_profile','standalone_65536_status',
        'standalone_65536_qualified','integrated_caller_stack_proved','real_production_memory_copy')
        if key in result},sort_keys=True))

if __name__=='__main__':main()

