#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay frozen owned exec capture observations without loading native code.

Capture traversal uses the separately authored Python specification. Ownership
planning deliberately reuses the retained provider oracle. Vector stack replay
uses its original independent model. Original native runs are not repeated.
"""
from __future__ import annotations
import argparse,collections,copy,gzip,hashlib,json,re,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Saved capture replay requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import replay_disk_init_exec_frontier_v1 as retained
SCHEMA='heptakernel.disk-init-production-exec-capture-replay.v1'
FRONTIER_SHA='c797f8affe7b1cd6e3ccfe8f15916775b1fd69f51a9ee5627fce6e6942bc198c'
sha=lambda raw:hashlib.sha256(raw).hexdigest()
same=retained.same;require=retained.require

class Payloads:
    def __init__(self,audit,report):
        self.audit=audit;self.report=report;self.values={};self.used=set()
        root=Path(report['output'])/'roots'
        for digest,row in report['root_payloads'].items():
            require(row['sha256']==digest and type(row['bytes']) is int,'Payload key/size')
            path=Path(row['file']['path'])
            require(path.parent==root and path.name==digest+'.bin.gz','Payload path')
            data=gzip.decompress(audit.receipt(row['file']))
            require(sha(data)==digest and len(data)==row['bytes'],'Payload bytes')
            require(digest not in self.values,'Duplicate payload')
            self.values[digest]=data
        actual={p.name for p in root.iterdir() if p.is_file()}
        same(actual,{d+'.bin.gz' for d in self.values},'Complete payload inventory')
    def get(self,row):
        digest=row['sha256']
        same(row,self.report['root_payloads'][digest],'Payload reference')
        self.used.add(digest)
        return self.values[digest]
    def case(self,row):
        roots=[self.get(v) for v in row['roots']]
        require(len(roots)==3,'Case root count')
        return dict(name=row['name'],mode=row['mode'],trigger=row['trigger'],
            raw=roots[0],owners=roots[1],before=roots[2],
            pages={int(k):self.get(v) for k,v in row['pages'].items()})
    def observation(self,row):
        return dict(status=row['status'],roots=[self.get(v) for v in row['roots']],
            pages={int(k):self.get(v) for k,v in row['pages'].items()},
            trace=self.get(row['transport_trace']),
            guards=[dict(expected=g['expected'],full=self.get(g['full'])) for g in row['guards']],
            allocation_ranges=row['allocation_ranges'])

def check_guards(payloads,rows,values,seeds=None):
    require(len(rows)==len(values),'Guard count')
    for index,(row,value) in enumerate(zip(rows,values,strict=True)):
        pattern=bytes.fromhex(row['expected'])
        require(len(pattern)==64,'Guard extent')
        if seeds is not None:
            same(pattern,reference.pattern(64,seeds[index]),'Guard seed')
        same(payloads.get(row['full']),pattern+value+pattern,'Complete guard bytes')

def check_ranges(case,observation):
    ranges=observation['allocation_ranges']
    lengths=[len(case[k]) for k in ('raw','owners','before')]+[len(v) for v in case['pages'].values()]
    same(sorted(b-a for a,b in ranges),sorted(lengths),'Allocated root extents')
    require(all(type(a) is int and 0<a<=b for a,b in ranges),'Allocated root ranges')
    same(ranges,sorted(ranges),'Sorted allocation ranges')
    require(all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:])),'Disjoint allocation ranges')
    values=observation['roots']+[v for _,v in sorted(observation['pages'].items())]
    seeds=[1000,1001,1002]+[2000+i for i in range(len(case['pages']))]
    for guard,value,seed in zip(observation['guards'],values,seeds,strict=True):
        pattern=reference.pattern(64,seed)
        same(bytes.fromhex(guard['expected']),pattern,'Actual guard seed')
        same(guard['full'],pattern+value+pattern,'Actual guard bytes')

def jsonl(audit,row):
    raw=gzip.decompress(audit.receipt(row))
    require(raw.endswith(b'\n') and b'\n\n' not in raw,'Complete JSONL records')
    return [json.loads(line) for line in raw.splitlines()]

def loaded(audit,claim,path):
    parsed=support.retained.object_elf(audit.file(path))
    text=parsed['sections']['.text']['data']
    same(claim,dict(bytes=len(text),sha256=sha(text),complete_loaded_text_unchanged=True),
         'Original complete loaded-text observation')

def command(audit,row):
    require(row['exit_code']==0 and isinstance(row['argv'],list) and row['argv'],'Command receipt')
    audit.receipt(row['stdout']);audit.receipt(row['stderr'])

def graph(audit,row,built,caller=None,planner_control=False):
    caller=Path(caller or built['caller']['object']['path'])
    paths=[str(caller)]
    if not planner_control:
        paths+=built['retained_providers']['ordinary_report']['graph']['object_paths']
        same(audit.receipt(row['source']),host.TRANSPORT.encode(),'Transport source')
    paths.append(row['object']['path'])
    same(row['object_paths'],paths,'Exact linked object order')
    hashes=[sha(audit.file(p)) for p in paths]
    same(row['object_sha256'],hashes,'Object digest vector')
    seal=row['sealed_inputs']
    same(seal['object_sha256'],hashes,'Sealed graph digest vector')
    require(seal['immutable_memfd_inputs'] is True,'Immutable graph')
    require(seal['seals']==15,'Memfd seals')
    for key in ('compiler','linker','object','library'):audit.receipt(row[key])
    command(audit,row['compile']);command(audit,row['link'])
    require(row['compile']['argv'][0]==row['compiler']['path'],'C compiler binding')
    require(row['link']['argv'][0]==row['linker']['path'],'Linker binding')
    same(row['caller_binding'],support.contract.linked_binding(caller.read_bytes(),row['library']['path'],
        imports=support.IMPORTS,exports=support.EXPORTS),'Caller imported targets')
    if not planner_control:
        same(row['ordinary_binding'],support.planner.linked_bindings(
            [Path(p).read_bytes() for p in paths[1:-1]],row['library']['path']),'Real ordinary provider bytes')
        require(row['transport']=='C-double' and row['real_physical_transport'] is False,'Transport boundary')

def vector_saved(audit,report):
    """Recheck saved byte/ABI/gate bindings; preserve the original stack certificate."""
    b=vector_builder
    require(report['schema']==b.SCHEMA and report['status']=='COMPILED','Vector build status')
    same(report['binding'],b.author.check(),'Vector author binding')
    same(set(report['source_inputs']),{str(p.relative_to(ROOT)) for p in b.source_paths()},'Vector source inventory')
    audit.snapshots(report,Path(report['output']))
    same(report['compiler_qualification'],b.base.disjoint.validate_compiler(
        Path(report['compiler']['path']).parent),'Vector compiler qualification')
    lock=json.loads(audit.file(ROOT/'compatibility/hia-toolchain-lock.json'))
    same(report['core_compiler']['sha256'],lock['compiler_sha256'],'Vector core compiler lock')
    obj=report['object'];raw,_,_,_=b.inspect_object(obj)
    require(obj['source_sha256']==report['binding']['source_sha256'] and
        obj['compiler_sha256']==report['compiler']['sha256'],'Vector compile identity')
    require(obj['empty_PATH_identical_compiles']==2,'Vector double compile')
    path=Path(obj['path'])
    same(audit.file(path.with_suffix('.hepta')),b.SOURCE.read_bytes(),'Vector exact HIA input')
    for index in range(2):
        same(audit.file(path.with_name(path.stem+f'.compile-{index}.stdout')),raw,'Vector compiler output')
        same(audit.file(path.with_name(path.stem+f'.compile-{index}.stderr')),b'','Saved compiler stderr')
    gate=report['graph']['prelink'];linked=report['graph']['linked']
    same((gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']),
         (1,1,0,24,0),'Original vector admission')
    same(gate['admitted_object_sha256'],[obj['object_sha256']],'Vector admitted object')
    require(gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True,'Vector sealed input')
    require(gate['linux_memfd_seals']==15 and linked['admitted_objects_match_linked_objects'] is True,'Vector link seals')
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        same(sha(audit.receipt(report['gate_files'][name])),gate[field],'Vector gate payload')
    same(report['shared_library']['sha256'],linked['shared_sha256'],'Vector shared identity')
    same(report['native_text_binding'],b.text_binding(obj,report['shared_library']['path']),'All vector native text')
    stack=report['stack']
    same(stack['library'],report['shared_library'],'Original stack certificate library')
    require(stack['export']==b.EXPORT and stack['standalone_only'] is True and
        stack['actual_runtime_callback_stack_proved'] is False,'Standalone stack boundary')
    require(stack['complete_transitive_call_graph'] is True and
        0<stack['export_stack_bytes']<=stack['required_stack_bytes']<=stack['fixed_stack_bytes'],
        'Original certificate geometry')
    for key in ('checker','decoder','policy'):audit.receipt(stack[key])
    require(report['component_calls']==report['guest_executions']==report['actual_image_replacements']==0,
        'Vector build-only scope')
    require(report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Vector adoption scope')
    return dict(byte_and_abi_bindings_recomputed=True,original_stack_certificate_retained=True,
                stack_disassembly_recomputed=False,original_stack_bytes=stack['required_stack_bytes'])

def check_scope(report):
    require(report['status']=='PASS' and report['schema']==host.SCHEMA,'Capture host status')
    require(report['runtime_qualified'] is report['default_runtime_adopted'] is False,'No default qualification')
    require(report['guest_executions']==report['privileged_transfer_successes']==0,'No privileged success')
    require(report['host_positive_transport']=='C-double','Positive transport boundary')
    require(report['independent_capture_oracle'] is True and
        report['planner_oracle']=='same-original-provider-oracle','Oracle provenance')
    require(report['full_linux_acceptance']=='HOLD','Linux acceptance boundary')
    require(report['snapshot_manifest_complete'] is True and
        report['all_loaded_repository_oracles_snapshotted_before_subject_calls'] is True,'Oracle source freeze')

def check_main(records,cases,payloads):
    require(len(records)==len(cases)==138,'Complete main case count')
    counts=collections.Counter();transport=0;root_bytes=0;success=[];decoded=[]
    for index,(row,case) in enumerate(zip(records,cases,strict=True)):
        same(row['index'],index,'Case index')
        same(payloads.case(row['input']),case,'Exact generated case')
        expected=reference.oracle(case['raw'],case['owners'],case['before'],case['pages'],
                                  mode=case['mode'],trigger=case['trigger'])
        same(row['expected_status'],expected['status'],'Expected status receipt')
        same(row['expected_output_sha256'],sha(expected['output']),'Expected output receipt')
        same(row['expected_trace_sha256'],sha(expected['transport_trace']),'Expected trace receipt')
        actual=payloads.observation(row['observation'])
        host.assert_observation(case,expected,actual);check_ranges(case,actual)
        if expected['status']==0:success.append((index,case,actual['roots'][2]))
        counts[expected['signed_status']]+=1;transport+=expected['transfer_calls']
        root_bytes+=sum(map(len,actual['roots']))+sum(map(len,actual['pages'].values()))
        decoded.append((case,expected,actual))
    return dict(statuses={str(k):v for k,v in sorted(counts.items())},
                transport=transport,root_bytes=root_bytes,success=success,decoded=decoded)

def check_consumers(records,success,payloads):
    require(len(records)==len(success)==34,'Vector consumer count')
    counts=collections.Counter();decoded=[]
    for row,(index,case,captured) in zip(records,success,strict=True):
        require(row['index']==index and row['case']==case['name'],'Consumer order')
        q=vector_model.request(captured[reference.WINDOW_AT:reference.WINDOW_AT+4096],
                              reference.get(captured,32),reference.get(captured,40))
        before=reference.pattern(vector_model.R,9000+index)
        expected=vector_model.model(q,(vector_model.Q,vector_model.R),before)
        actual=row['observation'];same(payloads.get(actual['input']),q,'Full consumer request')
        same(payloads.get(actual['before']),before,'Full consumer before')
        require(actual['status']==actual['expected_status']==expected[0],'Consumer status')
        outputs=[payloads.get(v) for v in actual['after']]
        same(outputs,[q,expected[1]],'Full vector consumer outputs')
        check_guards(payloads,actual['guards'],outputs,[3101,3102])
        signed=actual['status']-(1<<64) if actual['status']>>63 else actual['status'];counts[signed]+=1
        decoded.append((q,before,expected,outputs))
    return dict(statuses={str(k):v for k,v in sorted(counts.items())},decoded=decoded)

def check_real(report,cases,payloads,audit,built):
    names=('null-vectors','different-low-syscall-60','root-extent-0-159',
           'root-extent-1-65599','root-extent-2-8767')
    selected=[r for r in cases if r['name'] in names]
    rows=report['real_graph_refusals'];require(len(rows)==len(selected)==5,'Real graph call count')
    for row,case in zip(rows,selected,strict=True):
        same(row['name'],case['name'],'Real graph order')
        same(payloads.case(row['input']),case,'Real graph original input')
        special=case['name']=='null-vectors'
        expected=reference.oracle(case['raw'],case['owners'],case['before'],case['pages'],
                                   mode=1 if special else 0,trigger=1 if special else 0)
        require(expected['signed_status']==(-16 if special else -22),'Real graph expected refusal')
        same(row['status'],expected['status'],'Real graph observed refusal')
        outputs=[payloads.get(v) for v in row['after']]
        same(outputs,[case['raw'],case['owners'],expected['output']],'Real graph full roots')
        check_guards(payloads,row['guards'],outputs,[5000,5001,5002])
        require(row['provider_graph']=='four-real-HIA-objects','Real graph class')
        same(row['outcome'],'host-interrupt-flag-refusal' if special else 'early-refusal','Refusal boundary')
    loaded(audit,report['loaded_real_graph_text'],built['production_graph']['shared_library']['path'])
    return dict(public_calls=5,early_refusals=4,real_terminal_host_IF_refusals=1,privileged_successes=0)

def check_protected(report,cases,payloads,audit):
    rows=report['protected_calls'];require(len(rows)==4,'Protected receipt count')
    names=('ordinary-two-arguments-one-environment','vector-cross-page-1')
    for index,row in enumerate(rows):
        require(row['child_exit_code']==0 and row['guard_protection_reexecuted_on_replay'] is False,
                'Original protected child completion')
        record=json.loads(audit.receipt(row['observation']))
        if index>=2:
            require(row['output_roots_saved'] is False and row['semantic_root_replay_claimed'] is False,
                    'Early protected observation boundary')
            same(row['name'],'inaccessible-invalid-shape-'+str(index-2),'Protected early name')
            same(record,dict(status=(-22)&reference.MASK,
                 lengths=list(((159,65600,8768),(160,65599,8768))[index-2]),all_roots_prot_none=True),
                 'Protected early saved receipt')
            continue
        case=next(c for c in cases if c['name']==names[index])
        require(row['name']==case['name'] and row['output_roots_saved'] is True,'Protected case')
        same(row['edge'],'end' if index==0 else 'start','Protected root edge')
        same(payloads.case(row['input']),case,'Protected input')
        expected=reference.oracle(case['raw'],case['owners'],case['before'],case['pages'])
        require(record['status']==expected['status']==0,'Protected successful status')
        outputs=[bytes.fromhex(v) for v in record['roots']]
        same(outputs,[case['raw'],case['owners'],expected['output']],'Protected full roots')
        same(bytes.fromhex(record['trace']),expected['transport_trace'],'Protected full transfer trace')
        same({int(a):bytes.fromhex(v) for a,v in record['pages'].items()},case['pages'],'Protected readonly pages')
        require(len(record['regions'])==3,'Protected region count')
        for value,region in zip(outputs,record['regions'],strict=True):
            n=len(value);rounded=(n+4095)//4096*4096;address=region['root_address']
            first,last=region['inaccessible_ranges'];base=first[0]
            same(first,[base,base+4096],'Leading inaccessible geometry')
            same(last,[base+4096+rounded,base+8192+rounded],'Trailing inaccessible geometry')
            require(base>0 and base%4096==0 and region['root_bytes']==n,'Protected alignment and size')
            same(address,base+4096+(rounded-n if index==0 else 0),'Root-to-page boundary')
            padding=[b'\x5a'*(rounded-n),b''] if index==0 else [b'',b'\x5a'*(rounded-n)]
            same([bytes.fromhex(v) for v in region['padding_before']],padding,'Resident padding before')
            same([bytes.fromhex(v) for v in region['padding_after']],padding,'Resident padding after')
            same(region['mprotect_return_values'],[0,0],'Original protection result')
            require(region['inaccessible_byte_values_observed'] is False,'No invented protected bytes')
    return dict(original_children=4,full_root_saved_replays=2,exit_and_status_only=2,
                guard_protection_reexecuted=False,inaccessible_bytes_observed=False)

def changed_source(label):
    source=support.author.SOURCE.read_text()
    if label=='truncate-vector-address':
        begin=source.index('fn cap_vector(');end=source.index('\nblock begin(',begin)
        part=source[begin:end]
        matches=list(re.finditer(r'  (\w+):u64 = call\(work,(\w+)\) \{"function":"cap_word"\}',part))
        require(len(matches)==1,'Altered vector unique site')
        m=matches[0];name,at=m.group(1),m.group(2)
        new='  control_full:u64 = call(work,'+at+') {"function":"cap_word"}\n'
        new+='  control_mask:u64 = const() {"value":4294967295}\n'
        new+='  '+name+':u64 = bit.and(control_full,control_mask)'
        source=source[:begin]+part.replace(m.group(0),new,1)+source[end:]
    elif label=='missing-nul-accepted':
        begin=source.index('fn cap_string_size(');end=source.index('\nfn cap_save_string(',begin)
        part=source[begin:end]
        m=re.search(r'block missing\(\)\n  (\w+):u64 = const\(\) \{"value":0\}',part)
        require(m is not None,'Altered NUL unique site')
        source=source[:begin]+part.replace(m.group(0),m.group(0).replace('{"value":0}','{"value":1}'),1)+source[end:]
    else:raise AssertionError('Unknown altered implementation')
    return source.encode()

def check_altered(report,cases,payloads,audit,built):
    labels=('truncate-vector-address','missing-nul-accepted')
    names=('full-width-argv-'+hex((1<<32)+reference.DATA+64),'unterminated-through-capacity')
    require(len(report['altered_implementations'])==2,'Altered implementation count')
    for row,label,name in zip(report['altered_implementations'],labels,names,strict=True):
        require(row['label']==label and row['rejected'] is True,'Altered implementation label')
        altered=row['implementation'];same(altered['label'],label,'Altered compiler label')
        same(audit.receipt(altered['source']),changed_source(label),'Exact wrong HIA source')
        raw=audit.receipt(altered['object'])
        same(altered['contract'],support.contract.inspect_object(raw,imports=support.IMPORTS,
             exports=support.EXPORTS),'Altered object ABI')
        require(len(altered['compiles'])==2,'Altered repeated compile')
        for record in altered['compiles']:
            command(audit,record);same(record['argv'],[built['compiler']['path']],'Altered compiler')
            same(record['environment'],{'PATH':''},'Altered compiler environment')
            same(audit.receipt(record['stdout']),raw,'Altered compiler object bytes')
        graph(audit,row['graph'],built,altered['object']['path'])
        loaded(audit,row['loaded_text'],row['graph']['library']['path'])
        case=next(r for r in cases if r['name']==name)
        same(payloads.case(row['input']),case,'Altered original case')
        expected=reference.oracle(case['raw'],case['owners'],case['before'],case['pages'])
        same(row['expected_status'],expected['status'],'Altered expected refusal')
        actual=payloads.observation(row['observation'])
        require(actual['status']==0 and expected['status']!=0,'Observed wrong acceptance')
        same(actual['roots'][:2],[case['raw'],case['owners']],'Altered readonly roots')
        same(actual['pages'],case['pages'],'Altered readonly source pages');check_ranges(case,actual)
        rejected=False
        try:host.assert_observation(case,expected,actual)
        except AssertionError:rejected=True
        require(rejected,'Wrong HIA implementation must be rejected')
    return dict(actual_altered_HIA_calls=2,wrong_acceptances_rejected=2)

def check_planner_controls(report,cases,payloads,audit,built):
    section=report['planner_status_controls']
    require(section['provider_class']=='C-planner-and-transfer-refusal-controls','Malformed planner scope')
    constants=[v for v in host.planner_status_controls.__code__.co_consts
               if isinstance(v,str) and 'planner_control_reset' in v and '#include' in v]
    require(len(constants)==1,'Planner control source identity')
    same(audit.receipt(section['source']),constants[0].encode(),'Planner refusal C source')
    graph(audit,section,built,planner_control=True)
    loaded(audit,section['loaded_text'],section['library']['path'])
    case=next(c for c in cases if c['name']=='ordinary-two-arguments-one-environment')
    supplied=(1,8,4096,(1<<63)-1,reference.MASK-13,reference.MASK-4,reference.MASK-21,reference.MASK-15)
    rows=section['calls'];require(len(rows)==8,'Planner status count')
    expected=bytearray(reference.OUTPUT_BYTES);expected[128:288]=case['raw']
    reference.put(expected,80,4096);reference.put(expected,112,reference.get(case['owners'],272))
    expected[4416:4480]=reference.ownership.request(0,0,0)
    for row,value in zip(rows,supplied,strict=True):
        same(payloads.case(row['input']),case,'Planner control original input')
        wanted=value if value>>63 else (-5)&reference.MASK
        require(row['supplied_status']==value and row['status']==row['expected_status']==wanted,
                'Positive planner status must map EIO; negatives propagate')
        require(row['planner_calls']==1 and row['transport_calls']==0,'No transfer after rejected planner status')
        outputs=[payloads.get(v) for v in row['after']]
        same(outputs,[case['raw'],case['owners'],bytes(expected)],'Planner control complete roots')
        check_guards(payloads,row['guards'],outputs,[7100,7101,7102])
    return dict(public_calls=8,positive_statuses_mapped_to_EIO=4,negative_statuses_propagated=4,
                C_planner_double=True,transfer_calls=0)

def acquisition(audit,path,built,report):
    saved=json.loads(audit.file(path))
    require(saved['schema']=='heptakernel.disk-init-production-exec-capture-acquisition.v1','Acquisition schema')
    require(saved['pty_stream']=='combined-stdout-stderr' and
            saved['independent_stderr_observation'] is False,'PTY stream boundary')
    require(len(saved['entries'])==2,'Acquisition entry count')
    wanted=[
        dict(caller_records=3,guest_executions=0,objects=4,rel32=3,
             report=built['output']+'/report.json',runtime_qualified=False,status='LINKED'),
        dict(altered_implementations_rejected=2,guest_executions=0,main_calls=138,
             planner_status_controls=8,privileged_transfer_successes=0,protected_calls=4,
             real_graph_refusals=5,report=report['output']+'/report.json',status='PASS',
             total_hia_public_calls=191,vector_consumer_calls=34)]
    scripts=('tests/disk_init_production_exec_capture_v1_build_support.py',
             'tests/test_disk_init_production_exec_capture_v1.py')
    for row,expected,script in zip(saved['entries'],wanted,scripts,strict=True):
        request=row['request'];launch=json.loads(row['launch']['content'][0]['text']);terminal=row['terminal']
        require(request['host']==launch['host']==terminal['host']=='ai395','Acquisition host')
        require(request['cwd']==str(ROOT) and request['args'][:3]==['-I','-S','-B'],'Acquisition invocation')
        require(request['args'][3]==script and request['args'][-2:] == ['--output',str(Path(expected['report']).parent)],
                'Acquisition target output')
        require(launch['session_id']==terminal['session_id'],'Acquisition PTY session')
        status=terminal['status']
        require(status['state']=='exited' and status['exit_code']==0 and
                status['output_complete'] is True and status['capture_error'] is None,'Actual terminal completion')
        require(launch['status']['pid']==status['pid'] and launch['status']['boot']==status['boot'],
                'Actual terminal process identity')
        raw=bytes.fromhex(terminal['bytes_hex'])
        require(terminal['offset']==0 and terminal['next_offset']==terminal['available_end']==len(raw),
                'Complete terminal byte extent')
        require(terminal['output_complete'] is True and terminal['truncated_before_offset'] is False and
                terminal['text_is_lossy'] is False and terminal['utf8_pending'] is False,'Complete terminal acquisition')
        require(status['bytes_seen']==status['bytes_stored']==len(raw),'Terminal byte counters')
        require(sha(raw)==terminal['chunk_sha256'] and raw.decode()==terminal['text'],'Terminal raw bytes')
        same(json.loads(raw),expected,'Original CLI terminal report')
    return dict(actual_original_commands=2,complete_combined_PTY_observations=True,
                independent_stderr_observation=False,processes_reexecuted=False)

def tamper_controls(report,main,consumers,payloads,audit,records):
    controls=[]
    def reject(name,callback):
        refused=False
        try:callback()
        except (AssertionError,ValueError):refused=True
        require(refused,'Saved mutation was accepted: '+name)
        controls.append(dict(name=name,rejected=True))
    ordinary=next(v for v in main['decoded'] if v[0]['name']=='ordinary-two-arguments-one-environment')
    case,expected,actual=ordinary
    def altered_observation(key,offset):
        change=copy.deepcopy(actual)
        if key=='status':change['status']=1
        elif key=='trace':
            raw=bytearray(change['trace']);raw[offset]^=1;change['trace']=bytes(raw)
        elif key=='guard':
            raw=bytearray(change['guards'][2]['full']);raw[offset]^=1;change['guards'][2]['full']=bytes(raw)
        elif key=='page':
            address=sorted(change['pages'])[0];raw=bytearray(change['pages'][address])
            raw[offset]^=1;change['pages'][address]=bytes(raw)
        else:
            raw=bytearray(change['roots'][2]);raw[offset]^=1;change['roots'][2]=bytes(raw)
        host.assert_observation(case,expected,change)
    reject('main-status',lambda:altered_observation('status',0))
    for name,offset in (('ready-magic',0),('raw-frame-snapshot',128),('vector-table',320),
                        ('captured-string',320+4095),('stage-output',4672)):
        reject(name,lambda offset=offset:altered_observation('output',offset))
    reject('transport-address-trace',lambda:altered_observation('trace',16))
    reject('readonly-source-page',lambda:altered_observation('page',5))
    reject('resident-guard-byte',lambda:altered_observation('guard',0))
    full=next(v for v in main['decoded'] if v[0]['name']=='full-width-argv-'+hex((1<<32)+reference.DATA+64))
    def truncated_input():
        altered=copy.deepcopy(full[0]);raw=bytearray(altered['raw'])
        reference.put(raw,80,reference.get(raw,80)&0xffffffff);altered['raw']=bytes(raw)
        expectation=reference.oracle(altered['raw'],altered['owners'],altered['before'],altered['pages'])
        host.assert_observation(altered,expectation,full[2])
    reject('full-width-user-pointer-truncation',truncated_input)
    q,before,result,outputs=consumers['decoded'][0]
    def bad_consumer_request():
        altered=bytearray(q);reference.put(altered,8,60)
        expectation=vector_model.model(bytes(altered),(vector_model.Q,vector_model.R),before)
        same(outputs,[bytes(altered),expectation[1]],'Consumer nr mutation')
    reject('consumer-canonical-syscall-number',bad_consumer_request)
    def bad_consumer_stack():
        altered=bytearray(outputs[1]);altered[-1]^=1
        same([outputs[0],bytes(altered)],[q,result[1]],'Consumer stack mutation')
    reject('consumer-stack-byte',bad_consumer_stack)
    def bad_scope():
        altered=copy.deepcopy(report);altered['privileged_transfer_successes']=1;check_scope(altered)
    reject('privileged-success-inflation',bad_scope)
    def bad_manifest():
        row=copy.deepcopy(report['calls']);row['sha256']='0'*64;audit.receipt(row)
    reject('trace-manifest-digest',bad_manifest)
    def bad_payload():
        row=copy.deepcopy(records[0]['input']['roots'][0]);row['bytes']+=1;payloads.get(row)
    reject('payload-reference-size',bad_payload)
    return dict(controls=controls,rejected=len(controls),files_mutated=False,
                mode='in-memory mutations of actual saved evidence',new_native_calls=0)

def run(args):
    global support,reference,host,vector_builder,vector_model
    import disk_init_production_exec_capture_v1_build_support as support
    import disk_init_production_exec_capture_v1_cases as reference
    import test_disk_init_production_exec_capture_v1 as host
    import disk_init_production_exec_vectors_v1_build_support as vector_builder
    import test_disk_init_production_exec_vectors_v1 as vector_model
    audit=retained.Audit()
    audit.file(Path(retained.__file__).resolve(),FRONTIER_SHA)
    report=audit.report(args.host_report)
    check_scope(report)
    built=audit.report(report['build_report']['path']);support.verify(built)
    vector=audit.report(report['vector_build_report']['path'])
    vector_check=vector_saved(audit,vector)
    audit.snapshots(report,Path(report['output']))
    audit.snapshots(built,Path(built['output']))
    for module in (support,reference,host,vector_builder,vector_model,reference.ownership,
                   reference.ownership.policy):
        path=str(Path(module.__file__).resolve())
        require(path in report['source_inputs'],'Missing actual repository oracle source: '+path)
    for relative in ('tests/test_disk_init_anon_coordinator.py','tests/test_disk_init_anon_ownership.py',
                     'tests/test_disk_init_anon_model.py'):
        require(str(ROOT/relative) in report['source_inputs'],'Missing retained owner oracle')
    graph(audit,report['host_graph'],built)
    loaded(audit,report['loaded_host_text'],report['host_graph']['library']['path'])
    loaded(audit,report['loaded_vector_text'],vector['shared_library']['path'])
    payloads=Payloads(audit,report);cases=reference.cases()
    records=jsonl(audit,report['calls'])
    main=check_main(records,cases,payloads)
    consumer=check_consumers(jsonl(audit,report['consumers']),main['success'],payloads)
    same(report['main_statuses'],main['statuses'],'Main status totals')
    same(report['controlled_transport_calls'],main['transport'],'Controlled transport count')
    same(report['complete_root_bytes_compared'],main['root_bytes'],'Compared main root bytes')
    real=check_real(report,cases,payloads,audit,built)
    protected=check_protected(report,cases,payloads,audit)
    malformed=check_planner_controls(report,cases,payloads,audit,built)
    altered=check_altered(report,cases,payloads,audit,built)
    same((report['main_calls'],report['real_vector_consumer_calls'],report['real_graph_entry_calls'],
          report['protected_full_root_calls'],report['protected_early_refusal_calls'],
          report['altered_implementations_rejected'],report['malformed_planner_status_calls'],
          report['total_hia_public_calls'],report['real_host_interrupt_flag_refusals']),
         (138,34,5,2,2,2,8,191,1),'Exact original entry call classification')
    same(payloads.used,set(payloads.values),'All root manifest payloads referenced')
    acquisition_check=acquisition(audit,args.acquisition,built,report)
    controls=tamper_controls(report,main,consumer,payloads,audit,records)
    sections=audit.metadata_claims(support.retained)
    manifests=audit.reread()
    return dict(schema=SCHEMA,status='PASS',
        host_report=support.identity(args.host_report),build_report=report['build_report'],
        vector_build_report=report['vector_build_report'],acquisition=support.identity(args.acquisition),
        source_reader=support.identity(Path(__file__).resolve()),
        independent_capture_oracle=True,ownership_oracle='same-original-provider-oracle',
        vector_oracle='same-original-independent-stack-model',
        mode='saved-observations-only',new_native_calls=0,new_guest_executions=0,
        runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD',
        main=dict(calls=138,statuses=main['statuses'],controlled_C_transport_calls=main['transport'],
                  complete_root_bytes_compared=main['root_bytes'],payloads=len(payloads.values),
                  all_complete_roots_and_recorded_resident_guards_compared=True),
        consumers=dict(original_real_HIA_calls=34,statuses=consumer['statuses'],saved_binding=vector_check),
        real_graph=real,protected=protected,malformed_planner=malformed,altered_HIA=altered,
        original_total_public_calls=191,acquisition_check=acquisition_check,
        tamper_controls=controls,metadata_sections_checked=sections,manifest_checks=manifests,
        checked_files=[audit.checked[k] for k in sorted(audit.checked)],
        scope=dict(actual_privileged_copy_successes=0,guest_physical_copy_qualified=False,
                   pathname_capture=False,live_image_commit=False,default_image_changed=False,
                   protected_pages_reexecuted=False,original_vector_stack_disassembly_reexecuted=False))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host-report',required=True,type=Path)
    parser.add_argument('--acquisition',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    require(not args.output.exists(),'Fresh replay output required')
    require(args.output.is_absolute(),'Absolute replay output required')
    result=dict(schema=SCHEMA,status='FAIL',new_native_calls=0,new_guest_executions=0,
                runtime_qualified=False,default_runtime_adopted=False)
    source=Path(__file__).resolve().read_bytes()
    snapshot=args.output.with_suffix('.reader.py')
    require(not snapshot.exists(),'Fresh reader snapshot required')
    snapshot.write_bytes(source)
    result['reader_snapshot']=retained.identity(snapshot)
    try:
        with retained.no_execution():
            result=run(args)
        result['reader_snapshot']=retained.identity(snapshot)
        require(result['source_reader']['sha256']==sha(source),'Reader unchanged during replay')
    except BaseException as error:
        result['error']=repr(error)
        raise
    finally:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],original_calls=result['original_total_public_calls'],
        saved_tamper_rejections=result['tamper_controls']['rejected'],new_native_calls=0,
        privileged_successes=0,checked_files=result['manifest_checks']['unique_files'],
        report=str(args.output)),sort_keys=True))

if __name__=='__main__':
    main()
