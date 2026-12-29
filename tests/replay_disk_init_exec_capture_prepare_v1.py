#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay retained capture/preparation observations without target execution."""
from __future__ import annotations
import argparse,contextlib,copy,ctypes,gzip,hashlib,json,mmap,os,subprocess,sys
from pathlib import Path
from unittest import mock
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_capture_prepare_v1_build_support as native
import disk_init_exec_commit_prepare_compact_v1_build_support as compact_native
import disk_init_exec_capture_prepare_v1_cases as model
import test_disk_init_exec_commit_prepare_v1 as original
import test_disk_init_exec_commit_prepare_compact_v1 as compact
import test_disk_init_exec_capture_prepare_v1 as subject
import test_disk_init_production_exec_capture_v1 as producer
SCHEMA='heptakernel.disk-init-exec-capture-prepare-saved.v1';G=64
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    p=Path(path).resolve();raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=sha(raw))
def require(value,label):
    if not value:raise ValueError(label)
def same(a,b,label):require(a==b,label)
def json_bytes(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
@contextlib.contextmanager
def no_execution():
    def deny(*args,**kwargs):raise AssertionError('Saved replay forbids target execution')
    with contextlib.ExitStack() as stack:
        for name in ('Popen','run','call','check_call','check_output'):stack.enter_context(mock.patch.object(subprocess,name,deny))
        for name in ('CDLL','PyDLL','CFUNCTYPE','PYFUNCTYPE'):stack.enter_context(mock.patch.object(ctypes,name,deny))
        for loader in (ctypes.cdll,ctypes.pydll):stack.enter_context(mock.patch.object(loader,'LoadLibrary',deny))
        for name in ('fork','forkpty','system','popen','posix_spawn','posix_spawnp','execl','execle','execlp','execlpe',
                     'execv','execve','execvp','execvpe','spawnl','spawnle','spawnlp','spawnlpe','spawnv','spawnve','spawnvp','spawnvpe'):
            if hasattr(os,name):stack.enter_context(mock.patch.object(os,name,deny))
        stack.enter_context(mock.patch.object(mmap,'mmap',deny))
        yield
class Access:
    def __init__(self,manifest=None):
        self.checked={};self.references=0;self.cache={};self.payload_cache={};self.reports=set()
        self.manifest=None;self.catalog={};self.archive_root=None
        if manifest:
            path=Path(manifest).resolve();self.archive_root=path.parent
            self.manifest=json.loads(path.read_bytes())
            require(self.manifest['format']=='heptakernel.exec-capture-prepare-evidence.v1','Archive format')
            for row in self.manifest['files']:
                require(row['original_path'] not in self.catalog,'Duplicate original path')
                self.catalog[row['original_path']]=row
    def raw(self,path,digest=None,size=None):
        path=str(path);require(Path(path).is_absolute(),'Absolute evidence path')
        if self.manifest:
            require(path in self.catalog,'Missing portable dependency: '+path)
            item=self.catalog[path];local=self.archive_root/'blobs'/item['sha256']
            raw=local.read_bytes();same(sha(raw),item['sha256'],'Portable payload hash')
            same(len(raw),item['bytes'],'Portable payload bytes')
        else:
            local=Path(path);require(local.resolve()==local and local.is_file(),'Canonical regular evidence file: '+path)
            raw=local.read_bytes()
        row=dict(path=path,bytes=len(raw),sha256=sha(raw))
        if digest is not None:same(row['sha256'],digest,'File hash: '+path)
        if size is not None:same(row['bytes'],size,'File bytes: '+path)
        if path in self.checked:same(row,self.checked[path],'Evidence changed during replay')
        self.checked[path]=row;self.references+=1
        return raw
    def receipt(self,row):
        require(isinstance(row,dict) and {'path','bytes','sha256'}<=row.keys(),'Complete file receipt')
        return self.raw(row['path'],row['sha256'],row['bytes'])
    def path(self,path):
        raw=self.raw(path)
        return self.archive_root/'blobs'/sha(raw) if self.manifest else Path(path)
    def document(self,row):
        return json.loads(self.receipt(row) if isinstance(row,dict) else self.raw(row))
    def payload(self,row):
        raw=self.receipt(row['file']);value=gzip.decompress(raw)
        same(len(value),row['bytes'],'Payload complete bytes');same(sha(value),row['sha256'],'Payload uncompressed hash')
        return value
    def walk(self,value):
        if isinstance(value,dict):
            path=value.get('path')
            if isinstance(path,str) and Path(path).is_absolute():
                if isinstance(value.get('object_sha256'),str):self.raw(path,value['object_sha256'])
                elif isinstance(value.get('shared_sha256'),str):self.raw(path,value['shared_sha256'])
                elif isinstance(value.get('sha256'),str):self.raw(path,value['sha256'],value.get('bytes'))
            paths,hashes=value.get('object_paths'),value.get('object_sha256')
            if isinstance(paths,list) and isinstance(hashes,list):
                same(len(paths),len(hashes),'Object inventory lengths')
                for path,digest in zip(paths,hashes,strict=True):self.raw(path,digest)
            for child in value.values():self.walk(child)
        elif isinstance(value,list):
            for child in value:self.walk(child)
    def ordinary_ancestry(self,row):
        path=row['path']
        if path in self.reports:return
        self.reports.add(path);report=self.document(row);self.walk(report)
        for key,value in report.items():
            if key.endswith('_report') and isinstance(value,dict) and str(value.get('path','')).endswith('/report.json'):
                self.ordinary_ancestry(value)
    def reread(self):
        rows=list(self.checked.values())
        for row in rows:self.receipt(row)
        return dict(unique_files=len(rows),receipt_checks=self.references,all_checked_files_read_back=True)
def guarded_bodies(access,row,key):
    return [access.payload(item) for item in row[key]]
def check_intervals(addresses,sizes,recorded=None):
    require(len(addresses)==len(sizes),'Allocation address count')
    require(all(type(a) is int and a>G for a in addresses),'Actual positive addresses')
    intervals=sorted((a-G,a+n+G) for a,n in zip(addresses,sizes,strict=True))
    require(all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:])),'Disjoint guarded roots')
    if recorded is not None:same(recorded,[list(x) for x in intervals],'Complete allocation intervals')
    return intervals
def check_guard_pair(before,after,sizes):
    same([len(x) for x in before],[n+2*G for n in sizes],'Complete before roots and resident guards')
    same([len(x) for x in after],[n+2*G for n in sizes],'Complete after roots and resident guards')
    for a,b in zip(before,after,strict=True):
        same(a[:G],b[:G],'Actual left guard unchanged');same(a[-G:],b[-G:],'Actual right guard unchanged')
def check_stack(row,library,export):
    same(row['library'],library,'Stack certificate library identity')
    same(row['fixed_stack_bytes'],65536,'Unchanged fixed stack')
    same((row['minimum_capacity_multiple'],row['additional_reserve_bytes']),(3,4096),'Unchanged stack policy')
    require(row['complete_transitive_providers_analyzed'] is True,'Full provider analysis certificate')
    require(export in row['exports'],'Stack export')
    for name,bound in row['exports'].items():
        same(bound['with_one_call_return_bytes'],bound['export_stack_bytes']+8,'Entry return word')
        same(bound['required_stack_bytes'],3*bound['with_one_call_return_bytes']+4096,'Stack budget arithmetic')
        require(bound['required_stack_bytes']<=65536,'Complete linked stack gate')
    same(row['required_stack_bytes'],max(x['required_stack_bytes'] for x in row['exports'].values()),'Worst export stack')
def check_objects(access,objects,module,library,expected_binding):
    same(set(objects),set(module.ROLES),'Object role inventory')
    mapped={}
    for role,row in objects.items():
        raw=access.raw(row['path'],row['object_sha256'])
        require(row['empty_PATH_identical_compiles']==2,'Two compiler observations')
        obj=Path(row['path'])
        same(sha(access.raw(obj.with_suffix('.hepta'))),row['source_sha256'],'Exact object source')
        for i in range(2):
            same(access.raw(obj.with_name(obj.stem+f'.compile-{i}.stdout')),raw,'Complete compiler stdout')
            same(access.raw(obj.with_name(obj.stem+f'.compile-{i}.stderr')),b'','Actual compiler stderr')
        mapped[role]=dict(row,path=str(access.path(row['path'])))
        module.inspect_object(mapped[role],role)
    actual=module.text_bindings(mapped,access.path(library['path']))
    same(actual,expected_binding,'Every complete object text and rel32 binding')
def check_graph(access,row,module,variant=False):
    library=row['library'] if variant else row['shared_library']
    access.receipt(library);access.walk(row['graph'])
    gate=row['graph']['prelink'];count=len(module.ROLES);records=32 if count==13 else 30;relocations=18 if count==13 else 17
    same((gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']),
      (count,records,relocations,24,0),'Original native admission outcome')
    same(gate['admitted_object_sha256'],[row['objects'][r]['object_sha256'] for r in module.ROLES],'Admitted object identities')
    require(gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged'],'Immutable native gate input')
    same(gate['linux_memfd_seals'],15,'Original link-input seals')
    require(row['graph']['linked']['admitted_objects_match_linked_objects'] is True,'Admitted graph linkage')
    same(library['sha256'],row['graph']['linked']['shared_sha256'],'Shared library identity')
    for name,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
        raw=access.receipt(row['gate_files'][name]);same(sha(raw),gate[field],'Complete native gate artifact '+name)
    check_objects(access,row['objects'],module,library,row['native_text_binding'])
    check_stack(row['stack'],library,module.EXPORT);access.walk(row['stack'])
    if not variant:
        same(row['status'],'COMPILED','Completed native build')
        same(row['object_order'],list(module.ROLES),'Native object order')
        for name,item in row['source_inputs'].items():
            raw=access.receipt(item)
            same(access.raw(Path(row['output'])/'inputs'/name),raw,'Exact compiler input source snapshot')
        access.walk(row['compile_files']);access.walk(row['binding']);access.walk(row['compilers'])
        for key in ('component_calls','guest_executions','actual_image_replacements'):same(row[key],0,'Build execution scope '+key)
        require(row['default_runtime_adopted'] is False and row['full_linux_acceptance']=='HOLD','Private build scope')
def payload_inventory(report):
    mentioned={}
    def visit(value):
        if isinstance(value,dict):
            if {'sha256','bytes','file'}<=value.keys():
                digest=value['sha256']
                if digest in mentioned:same(mentioned[digest],value,'Consistent payload descriptor')
                mentioned[digest]=value
            else:
                for child in value.values():visit(child)
        elif isinstance(value,list):
            for child in value:visit(child)
    for key in ('cases','providers','controls','capture_calls','adapter_calls','variants'):
        if key in report:visit(report[key])
    same(report['payloads'],mentioned,'Exact payload inventory without unused or missing entries')
    return mentioned
def compact_call(access,row,reference,fixture,seed,match,provider=None,previous=None,decoded_fault=None):
    same(row['name'],fixture['name'],'Compact case name/order')
    same(row['category'],fixture['category'],'Compact case category')
    same(row['lengths'],list(fixture['lengths']),'Compact complete argument lengths')
    same(row['reuse_packet'],fixture['reuse_packet'],'Compact packet reuse flag')
    same(row['reference_before'],reference['buffers_before'],'Original before receipt')
    same(row['reference_after'],reference['buffers_after'],'Original after receipt')
    before=guarded_bodies(access,row,'before');after=guarded_bodies(access,row,'after')
    if decoded_fault=='guard':
        b=bytearray(after[2]);b[0]^=1;after[2]=bytes(b)
    if decoded_fault=='packet':
        b=bytearray(after[2]);b[G+1000]^=1;after[2]=bytes(b)
    if decoded_fault=='input':
        b=bytearray(before[0]);b[G+7]^=1;before[0]=bytes(b)
    check_guard_pair(before,after,(160,122880,390704))
    old_before=original.split(access.receipt(reference['buffers_before']))
    old_after=original.split(access.receipt(reference['buffers_after']))
    same(before,old_before,'Complete original and compact observed before roots')
    same(after,old_after,'Complete original and compact observed after roots')
    same(row['result'],reference['result'],'Compact return equals original actual return')
    same(row['reference_result'],reference['result'],'Original return association')
    for root,raw in enumerate(fixture['before']):
        if root==2 and fixture['reuse_packet']:
            require(previous is not None,'Prior actual same-allocation packet')
            same(row['actual_addresses'],previous['addresses'],'Same actual compact allocation addresses')
            expected=previous['after'][root][:G+original.INPUT]+raw[original.INPUT:original.PLAN]+previous['after'][root][G+original.PLAN:]
        else:expected=original.guarded(raw,seed,fixture['name']+f'-root{root}')
        same(before[root],expected,'Original case input and observed guards')
    code,expected=original.prediction(fixture['before'],fixture['lengths'],provider)
    wanted=[a[:G]+p+a[-G:] for a,p in zip(before,expected,strict=True)]
    same(row['oracle_result'],code,'Compact saved oracle return')
    same(row['oracle_match'],match,'Compact oracle classification')
    same(row['result']==code and after==wanted,match,'Whole compact outcome against original oracle')
    require(row['identical_to_original_observed_bytes'] is True,'Observed equality claim')
    require(row['readonly_raw_context_unchanged'] is True,'Read-only roots claim')
    require(row['actual_whole_roots_and_resident_guards'] is True,'Actual observations scope')
    same(after[:2],before[:2],'Read-only compact raw/context roots')
    check_intervals(row['actual_addresses'],(160,122880,390704))
    return dict(after=after,addresses=row['actual_addresses'])
def replay_compact(access,report,built,reference):
    same(report['schema'],compact.SCHEMA,'Compact campaign schema');same(report['status'],'PASS','Compact campaign completion')
    same((report['native_calls'],report['provider_native_calls'],report['control_native_calls'],
      report['actual_compact_calls'],report['saved_guarded_records']),(83,4,2,89,89),'All original compact cases retained')
    require(report['all_original_observed_bytes_identical'] is True,'Complete differential result')
    same(report['original_native_calls_reexecuted'],0,'No original native rerun')
    same(report['oracle'],'same-original-oracle','Original oracle scope')
    inventory=payload_inventory(report)
    for row in inventory.values():access.payload(row)
    seed=bytes.fromhex(report['seed']);same(report['seed'],reference['seed'],'Original deterministic seed')
    fixtures=original.planned(seed);same(len(fixtures),83,'Original complete schedule')
    same(len(report['cases']),83,'Compact case count');same(len(reference['cases']),83,'Original case count')
    previous=None
    for i,(row,old,f) in enumerate(zip(report['cases'],reference['cases'],fixtures,strict=True)):
        same((row['index'],old['index']),(i,i),'Compact ordinal')
        previous=compact_call(access,row,old,f,seed,True,previous=previous)
    baseline=next(f for f in fixtures if f['name']=='baseline')
    refusal=next(f for f in fixtures if f['name']=='plan-argv')
    for group,names,match in [('providers',original.PROVIDERS,True),('controls',original.CONTROLS,False)]:
        same([r['name'] for r in report[group]],list(names),'Compact variant schedule')
        same([r['name'] for r in reference[group]],list(names),'Original variant schedule')
        for row,old in zip(report[group],reference[group],strict=True):
            check_graph(access,row,compact_native,variant=True)
            role=row['role'];source=original.altered_source(row['name'])[1] if match else compact.altered_source(row['name'])
            same(row['object']['source_sha256'],sha(source),'Exact compact provider/control source')
            same(row['reference_library'],old['library'],'Original variant library association')
            same(len(row['calls']),1,'One retained variant call')
            f=refusal if row['name']=='publish-after-plan-refusal' else baseline
            compact_call(access,row['calls'][0],old['calls'][0],f,seed,match,provider=row['name'] if match else None)
            same(row['status'],'PASS' if match else 'DETECTED','Variant qualification')
    for item in report['sources'].values():access.receipt(item)
    same(report['observed_bytes'],89*2*(160+122880+390704+6*G),'Complete guarded observation bytes')
    return dict(actual_new_ordinary_calls=89,original_calls_reexecuted=0,guarded_bytes=report['observed_bytes'],
      original_case_calls=83,provider_variants=4,wrong_caller_controls=2,oracle='same-original-oracle')
def capture_call(access,row,fixture,previous=None,decoded_fault=None):
    case=fixture['capture']
    same(row['name'],case['name'],'Capture fixture order')
    same((row['mode'],row['trigger']),(case['mode'],case['trigger']),'Actual C transport mode')
    same((row['ordinary_HIA_objects'],row['transport'],row['physical_transport_executed']),(3,'C-double',False),'Capture transport boundary')
    before=guarded_bodies(access,row,'before');after=guarded_bodies(access,row,'after')
    if decoded_fault=='owner':
        b=bytearray(before[1]);b[G+276]^=1;before[1]=bytes(b)
    check_guard_pair(before,after,(160,65600,8768))
    for i,key in enumerate(('raw','owners','before')):
        if i==2 and row['reuse_work']:
            require(previous is not None,'Previous actual capture work')
            same(row['root_addresses'],previous['addresses'],'Same actual capture root allocations')
            same(before[2],previous['after'][2],'Complete actual capture work continuity')
        else:
            guard=producer.reference.pattern(64,4200+i)
            same(before[i],guard+case[key]+guard,'Whole capture original fixture and guards')
    pages_before={int(a):access.payload(v) for a,v in row['pages_before'].items()}
    pages_after={int(a):access.payload(v) for a,v in row['pages_after'].items()}
    if decoded_fault=='page-guard':
        a=next(iter(pages_after));b=bytearray(pages_after[a]);b[-1]^=1;pages_after[a]=bytes(b)
    same(set(pages_before),set(case['pages']),'Every actual source page')
    for i,(address,raw) in enumerate(sorted(case['pages'].items())):
        guard=producer.reference.pattern(64,4300+i)
        same(pages_before[address],guard+raw+guard,'Source page input and actual resident guards')
    same(pages_after,pages_before,'Complete read-only source pages and guards')
    raw,owners,work=[r[G:-G] for r in before]
    expected=producer.reference.oracle(raw,owners,work,case['pages'],mode=row['mode'],trigger=row['trigger'])
    same(row['result'],expected['status'],'Current actual capture return')
    same(row['oracle_result'],expected['status'],'Saved capture oracle return')
    same(after[:2],before[:2],'Read-only capture raw and owners')
    same(after[2],before[2][:G]+expected['output']+before[2][-G:],'Entire capture output and resident guards')
    trace=access.payload(row['trace'])
    if decoded_fault=='trace':
        b=bytearray(trace);b[0]^=1;trace=bytes(b)
    same(trace,expected['transport_trace'],'Every actual C transport event and plan byte')
    addresses=row['root_addresses']+[row['page_addresses'][str(a)] for a in sorted(case['pages'])]
    check_intervals(addresses,(160,65600,8768)+tuple(4096 for _ in case['pages']),row['full_allocation_intervals'])
    return dict(after=after,before=before,addresses=row['root_addresses'],result=row['result'],
      raw=after[0][G:-G],owners=before[1][G:-G],work=after[2][G:-G])
def adapter_call(access,row,binding,packet,status,lengths,*,provider=None,previous=None,decoded_fault=None):
    before=guarded_bodies(access,row,'before');after=guarded_bodies(access,row,'after')
    if decoded_fault=='generation':
        b=bytearray(before[0]);b[G+model.GENERATION+4]^=1;before[0]=bytes(b)
    if decoded_fault=='capture-generation':
        b=bytearray(before[0]);b[G+model.CAP+116]^=1;before[0]=bytes(b)
    if decoded_fault=='window-after':
        b=bytearray(after[1]);b[G+9344+100]^=1;after[1]=bytes(b)
    if decoded_fault=='guard':
        b=bytearray(after[0]);b[-1]^=1;after[0]=bytes(b)
    check_guard_pair(before,after,(model.BINDING,model.PACKET))
    guard0=producer.reference.pattern(64,4400);guard1=producer.reference.pattern(64,4401)
    same(before[0],guard0+binding+guard0,'Whole binding from actual capture and independent owners snapshot')
    if row['reuse_packet']:
        require(previous is not None and packet is None,'Previous actual private packet')
        same(row['actual_addresses'],previous['addresses'],'Actual adapter allocation continuity')
        same(before[1],previous['after'][1],'Whole actual packet continuity')
    else:same(before[1],guard1+packet+guard1,'Complete actual initial private packet')
    same(row['current_capture_status'],status,'Current actual or explicitly controlled capture status')
    same(row['lengths'],list(lengths),'Full-width adapter lengths')
    same(row['provider_variant'],provider,'Ordinary provider variant')
    expected_status,expected_packet=model.predict(status,binding,before[1][G:-G],lengths,provider)
    same(row['result'],expected_status,'Current adapter native return')
    same(row['oracle_result'],expected_status,'Adapter saved oracle result')
    same(after[0],before[0],'Whole read-only binding and guards')
    same(after[1],before[1][:G]+expected_packet+before[1][-G:],'Whole private packet and guards')
    require(row['complete_readonly_binding_unchanged'] is True,'Read-only binding claim')
    ready=model.get(after[1],G)==model.PREPMAGIC
    same(row['ready_present'],ready,'Observed READY bytes')
    same(row['consumer_allowed'],row['result']==0 and ready,'Current-return-before-READY consumer gate')
    check_intervals(row['actual_addresses'],(model.BINDING,model.PACKET),row['full_allocation_intervals'])
    return dict(before=before,after=after,addresses=row['actual_addresses'])
def capture_graph(access,graph):
    same((graph['transport'],graph['real_physical_transport']),('C-double',False),'Ordinary capture transport scope')
    same(len(graph['object_paths']),4,'Three HIA and one C object')
    access.walk(graph)
    same(access.receipt(graph['source']).decode(),producer.TRANSPORT,'Exact retained C transport source')
    hashes=[sha(access.raw(p)) for p in graph['object_paths']]
    same(hashes,graph['object_sha256'],'Capture graph objects')
    same(graph['sealed_inputs']['object_sha256'],hashes,'Original sealed capture inputs')
    require(graph['sealed_inputs']['immutable_memfd_inputs'] is True,'Capture sealed input claim')
    caller=access.raw(graph['object_paths'][0])
    actual=producer.support.contract.linked_binding(caller,access.path(graph['library']['path']),
      imports=producer.support.IMPORTS,exports=producer.support.EXPORTS)
    same(actual,graph['caller_binding'],'Capture complete HIA caller binding')
    actual=producer.support.planner.linked_bindings([access.raw(p) for p in graph['object_paths'][1:3]],
      access.path(graph['library']['path']))
    same(actual,graph['ordinary_binding'],'Capture complete ordinary HIA provider binding')
    # The real privileged transport library is deliberately outside this graph.
def capture_schedule():
    fixtures=model.positive_fixtures()
    base=model.fixture('ordinary-two-arguments-one-environment','mutation-baseline')
    reuses=[model.fixture('ordinary-two-arguments-one-environment','reuse-success'),
      model.fixture('ordinary-two-arguments-one-environment','reuse-current-number-refusal',raw_changes=((112,60),)),
      model.fixture('ordinary-two-arguments-one-environment','reuse-recovery',raw_changes=((112,(1<<32)|59),))]
    return fixtures,base,reuses
def replay_composition(access,report,built,compact_report):
    same(report['schema'],subject.SCHEMA,'Composition schema');same(report['status'],'PASS','Composition completion')
    same((report['actual_capture_calls'],report['actual_adapter_calls'],report['primary_adapter_calls'],
      report['binding_mutation_cases'],report['ordinary_provider_variant_calls']),(25,115,109,84,6),'Complete composition counts')
    same(report['oracle'],'new adapter contract model plus same-original-provider-oracle','Model boundary')
    same(report['upstream_capture_invocation'],'separate host call, actual HIA with C transport double','Separate upstream invocation')
    same(report['composed_stack_scope'],'adapter export through ordinary compact preparation','Actual composed stack scope')
    require(report['single_entry_kernel_owner_stack_proved'] is False,'No full kernel owner stack proof')
    require(report['physical_transport_executed'] is False,'No real physical transport')
    for key in ('physical_page_writes','guest_executions','original_compact_calls_reexecuted'):same(report[key],0,'Execution scope '+key)
    for key in ('actual_image_publication','default_runtime_adopted','runtime_qualified'):require(report[key] is False,'Private scope '+key)
    same(report['full_linux_acceptance'],'HOLD','Acceptance scope')
    inventory=payload_inventory(report)
    for row in inventory.values():access.payload(row)
    fixtures,base,reuses=capture_schedule();schedule=fixtures+[base]+reuses
    same(len(report['capture_calls']),25,'Capture saved calls')
    captured=[];previous=None
    for i,(row,f) in enumerate(zip(report['capture_calls'],schedule,strict=True)):
        same(row['index'],i,'Capture ordinal')
        same(row['reuse_work'],i in (23,24),'Capture actual reuse schedule')
        value=capture_call(access,row,f,previous);captured.append(value);previous=value
    same(report['capture_transport_events'],sum(r['trace']['bytes']//256 for r in report['capture_calls']),'Transport event count')
    same(report['capture_transport_events'],202,'Complete original event count')
    def binding(i,f):
        c=captured[i]
        same(c['before'][1],c['after'][1],'Actual immutable owner snapshot')
        return model.make_binding(c['raw'],f['context'],c['work'],f['selection'],c['owners'])
    rows=report['adapter_calls'];same(len(rows),109,'Primary adapter observations')
    for i,row in enumerate(rows):same(row['index'],i,'Primary adapter ordinal')
    for i,f in enumerate(fixtures):
        row=rows[i];same(row['name'],f['name'],'Fixture adapter order')
        same(row['descriptor'],dict(kind='fixture',fixture_index=i,capture_index=i,
          expected_generation_source='actual owners-before bytes 272:280'),'Fixture producer association')
        require(row['reuse_packet'] is False,'Fresh fixture packet')
        adapter_call(access,row,binding(i,f),f['packet'],captured[i]['result'],(model.BINDING,model.PACKET))
    base_binding=binding(21,base)
    same(rows[21]['name'],'mutation-baseline','Base adapter case')
    same(rows[21]['descriptor'],dict(kind='baseline',capture_index=21,
      expected_generation_source='actual owners-before bytes 272:280'),'Base producer association')
    require(rows[21]['reuse_packet'] is False,'Fresh baseline packet')
    value=adapter_call(access,rows[21],base_binding,base['packet'],captured[21]['result'],(model.BINDING,model.PACKET))
    base_packet=value['after'][1][G:-G];mutations=model.mutation_schedule(base_binding)
    same(len(mutations),84,'Full binding mutation schedule')
    for i,case in enumerate(mutations):
        row=rows[22+i];same(row['name'],case['name'],'Mutation case order')
        same(row['descriptor'],dict(kind='mutation',mutation_index=i,mutation=case,capture_index=21,
          expected_generation_source='actual owners-before bytes 272:280 before explicit recorded mutation'),'Explicit mutation association')
        require(row['reuse_packet'] is False,'Mutation packet reset')
        status=captured[21]['result'] if case['status_override'] is None else case['status_override']
        adapter_call(access,row,model.apply_mutation(base_binding,case),base_packet,status,case['lengths'])
    names=list(original.PROVIDERS)+list(original.CONTROLS)
    same([r['name'] for r in report['variants']],names,'Ordinary HIA variant order')
    for row,prepared in zip(report['variants'],compact_report['providers']+compact_report['controls'],strict=True):
        check_graph(access,row,native,variant=True)
        same(row['reference_compact_library'],prepared['library'],'Actual compact variant association')
        role='prepare' if prepared['role']=='caller' else prepared['role']
        same(row['role'],role,'Actual mutated object role')
        same(row['objects'][role]['object_sha256'],prepared['object']['object_sha256'],'Identical retained ordinary variant')
        same(len(row['calls']),1,'One actual composed variant call')
        call=row['calls'][0];same(call['index'],0,'Variant ordinal')
        same(call['name'],'provider-'+row['name'],'Variant case name')
        selected=model.changed(base_binding,model.SELECT+8,0) if row['name']=='publish-after-plan-refusal' else base_binding
        same(call['descriptor'],dict(kind='provider-variant',capture_index=21,
          candidate_zero=(row['name']=='publish-after-plan-refusal')),'Variant capture association')
        require(call['reuse_packet'] is False,'Fresh variant packet')
        adapter_call(access,call,selected,base_packet,0,(model.BINDING,model.PACKET),provider=row['name'])
    previous=None
    for i,f in enumerate(reuses):
        row=rows[106+i];same(row['name'],f['name'],'Actual reuse case order')
        same(row['reuse_packet'],i>0,'Actual packet reuse schedule')
        same(row['descriptor'],dict(kind='reuse',reuse_index=i,capture_index=22+i,
          expected_generation_source='actual owners-before bytes 272:280'),'Reuse producer association')
        previous=adapter_call(access,row,binding(22+i,f),f['packet'] if i==0 else None,captured[22+i]['result'],
          (model.BINDING,model.PACKET),previous=previous)
    stale=rows[107]
    same(stale['result'],(-22)&model.MASK,'Actual current failed capture status')
    require(stale['ready_present'] is True and stale['consumer_allowed'] is False,'Old READY current-error refusal')
    require(rows[106]['consumer_allowed'] and rows[108]['consumer_allowed'],'Actual recovery')
    same(report['full_composition_required_stack_bytes'],built['stack']['required_stack_bytes'],'Complete chain bound')
    same(report['remaining_peak_bytes'],304,'Remaining actual peak margin')
    for row in report['source_inputs'].values():access.receipt(row)
    return dict(capture_calls=25,adapter_calls=115,binding_mutations=84,provider_variants=6,transport_events=202,
      capture_objects=dict(HIA=3,C_transport_double=1),adapter_chain_objects=13,
      required_policy_budget=64624,remaining_peak_bytes=304,old_ready_current_error_refused=True,
      independent_whole_kernel_owner_stack_proved=False)
def tamper_controls(access,compact_report,reference,composition_report,built):
    rejected=[]
    def reject(name,action):
        try:action()
        except (AssertionError,ValueError):rejected.append(name)
        else:raise AssertionError('Altered evidence accepted: '+name)
    seed=bytes.fromhex(compact_report['seed']);fixtures=original.planned(seed)
    bi=next(i for i,f in enumerate(fixtures) if f['name']=='baseline')
    def cc(row=None,fault=None):
        return compact_call(access,row or compact_report['cases'][bi],reference['cases'][bi],fixtures[bi],seed,True,decoded_fault=fault)
    for fault in ('guard','packet','input'):reject('compact-'+fault,lambda fault=fault:cc(fault=fault))
    changed=copy.deepcopy(compact_report['cases'][bi]);changed['result']^=1
    reject('compact-current-return',lambda:cc(changed))
    changed=copy.deepcopy(compact_report['cases'][bi]);changed['name']='wrong-case-order'
    reject('compact-case-order',lambda:cc(changed))
    reject('compact-missing-case',lambda:same(len(compact_report['cases'][:-1]),83,'Complete compact count'))
    reused=copy.deepcopy(compact_report['cases'][-1]);reused['actual_addresses'][2]+=16
    previous=dict(after=guarded_bodies(access,compact_report['cases'][-2],'after'),
      addresses=compact_report['cases'][-2]['actual_addresses'])
    reject('compact-reuse-address',lambda:compact_call(access,reused,reference['cases'][-1],fixtures[-1],seed,True,previous=previous))
    fs,base,reuses=capture_schedule()
    cbase=composition_report['capture_calls'][21]
    checked=capture_call(access,cbase,base)
    base_binding=model.make_binding(checked['raw'],base['context'],checked['work'],base['selection'],checked['owners'])
    ab=composition_report['adapter_calls'][21]
    def ac(row=None,fault=None):
        return adapter_call(access,row or ab,base_binding,base['packet'],0,(model.BINDING,model.PACKET),decoded_fault=fault)
    for fault in ('generation','capture-generation','window-after','guard'):
        reject('adapter-'+fault,lambda fault=fault:ac(fault=fault))
    changed=copy.deepcopy(ab);changed['result']=1
    reject('adapter-current-return',lambda:ac(changed))
    changed=copy.deepcopy(ab);changed['current_capture_status']=(-22)&model.MASK
    reject('adapter-current-capture-status',lambda:ac(changed))
    changed=copy.deepcopy(ab);changed['lengths'][0]|=1<<32
    reject('adapter-full-width-length',lambda:ac(changed))
    changed=copy.deepcopy(ab);changed['consumer_allowed']=False
    reject('adapter-consumer-gate',lambda:ac(changed))
    for fault in ('owner','page-guard','trace'):
        reject('capture-'+fault,lambda fault=fault:capture_call(access,cbase,base,decoded_fault=fault))
    changed=copy.deepcopy(cbase);changed['result']=(-22)&model.MASK
    reject('capture-current-return',lambda:capture_call(access,changed,base))
    altered=dict(built['binding']['source']);altered['sha256']='0'*64
    reject('source-digest',lambda:access.receipt(altered))
    altered=copy.deepcopy(built['stack']);altered['required_stack_bytes']=65537
    reject('stack-certificate-budget',lambda:check_stack(altered,built['shared_library'],native.EXPORT))
    altered=copy.deepcopy(built['stack']);altered['fixed_stack_bytes']=131072
    reject('unchanged-stack-limit',lambda:check_stack(altered,built['shared_library'],native.EXPORT))
    altered=copy.deepcopy(built['native_text_binding'])
    altered['objects']['caller']['loaded_text_sha256']='0'*64
    reject('linked-whole-text-binding',lambda:check_objects(access,built['objects'],native,built['shared_library'],altered))
    same(len(rejected),23,'All semantic and integrity rejection controls')
    return dict(rejected=len(rejected),names=rejected,
      mode='in-memory decoded-observation or receipt mutation; original files unchanged')
def execution_probes():
    actions=[('ctypes-payload-load',lambda:ctypes.CDLL('saved-replay-must-not-load.so')),
      ('subprocess',lambda:subprocess.run(['/bin/true'])),('fork',lambda:os.fork()),
      ('mmap',lambda:mmap.mmap(-1,4096))]
    rejected=[]
    for name,action in actions:
        try:action()
        except AssertionError:rejected.append(name)
        else:raise AssertionError('Execution guard failed: '+name)
    same(len(rejected),4,'All execution probes blocked')
    return dict(blocked=4,names=rejected,actual_target_native_calls=0,actual_subprocesses=0,actual_forks=0,actual_mmaps=0)
def check_loaded_text(access,claim,library):
    raw=access.receipt(library);section=native.elf(raw)['sections']['.text']
    same(claim['bytes'],section['size'],'Loaded complete text bytes')
    same(claim['sha256'],sha(section['data']),'Loaded complete text hash')
    require(claim['complete_loaded_text_unchanged'] is True,'Actual loaded-code observation')
def run(host_path,output,manifest=None):
    access=Access(manifest);host_path=str(host_path);host=access.document(host_path)
    with no_execution():
        probes=execution_probes()
        same(host['status'],'PASS','Completed native host evidence')
        built=access.document(host['native_report'])
        compact_report=access.document(host['compact_qualification'])
        compact_built=access.document(compact_report['native_report'])
        reference=access.document(compact_report['frozen_host_report'])
        # The upstream report is retained unchanged as provenance. Only its explicit
        # ordinary C-double graph is read and checked; no privileged library is loaded.
        captured_provenance=access.document(host['capture_host_report'])
        same(captured_provenance['host_graph'],host['capture_host_graph'],'Original ordinary capture graph provenance')
        access.ordinary_ancestry(host['native_report'])
        access.walk(compact_report);access.walk(reference)
        same(built['binding']['contract'],native.source_binding()['contract'],'Current adapter author/ABI/source binding')
        same(compact_built['binding']['contract'],compact_native.source_binding()['contract'],'Compact author/ABI/source binding')
        check_graph(access,compact_built,compact_native)
        check_graph(access,built,native)
        same(compact_report['full_composition_report'],host['native_report'],'Qualified compact call chain admission')
        same(built['prepare_report'],compact_report['native_report'],'Actual compact provider build')
        capture_graph(access,host['capture_host_graph'])
        differential=replay_compact(access,compact_report,compact_built,reference)
        composition=replay_composition(access,host,built,compact_report)
        check_loaded_text(access,host['loaded_capture_text'],host['capture_host_graph']['library'])
        check_loaded_text(access,host['loaded_adapter_text'],built['shared_library'])
        check_loaded_text(access,compact_report['loaded_complete_text'],compact_built['shared_library'])
        for row in compact_report['providers']+compact_report['controls']:
            check_loaded_text(access,row['loaded_complete_text'],row['library'])
        for row in host['variants']:check_loaded_text(access,row['loaded_complete_text'],row['library'])
        controls=tamper_controls(access,compact_report,reference,host,built)
        known={}
        for group in (built['source_inputs'],compact_built['source_inputs'],compact_report['sources'],host['source_inputs']):
            for name,row in group.items():
                relative=name if not Path(name).is_absolute() else Path(name).relative_to(Path(host_path).parent.parent/'repo').as_posix()
                if relative in known:same(known[relative]['sha256'],row['sha256'],'Consistent source identity')
                known[relative]=row
        actual_sources={}
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if not filename:continue
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.suffix=='.py':
                relative=path.relative_to(ROOT).as_posix();current=identity(path);actual_sources[relative]=current
                if relative in known:same(current['sha256'],known[relative]['sha256'],'Executed pure model/source bytes')
                elif path!=Path(__file__).resolve():raise AssertionError('Unretained imported source: '+relative)
        reader=identity(__file__);reread=access.reread()
        result=dict(schema=SCHEMA,status='PASS',mode='saved-observations-only',host_report=access.checked[host_path],
          compact_report=host['compact_qualification'],native_report=host['native_report'],source_reader=reader,
          compact=differential,composition=composition,tamper_controls=controls,execution_probes=probes,
          original_actual_ordinary_calls=229,new_native_calls=0,new_guest_executions=0,new_subprocesses=0,
          stack_certificate='original complete-linked certificate identity and policy arithmetic checked; not redisassembled',
          target_executions_repeated=False,physical_transport_executed=False,physical_page_writes=0,
          default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD',
          manifest_readback=reread,checked_files=sorted(access.checked.values(),key=lambda r:r['path']),
          imported_repository_sources=actual_sources,portable_manifest=identity(manifest) if manifest else None)
    Path(output).write_bytes(json_bytes(result));return result
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--host-report',required=True)
    p.add_argument('--manifest',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    output=a.output.resolve();snapshot=output.with_suffix('.reader.py')
    require(not output.exists() and not snapshot.exists(),'Fresh saved replay result and reader snapshot required')
    snapshot.write_bytes(Path(__file__).read_bytes())
    try:
        result=run(a.host_report,output,a.manifest)
        same(identity(__file__)['sha256'],sha(snapshot.read_bytes()),'Executed reader snapshot')
    except BaseException as error:
        output.write_bytes(json_bytes(dict(schema=SCHEMA,status='FAIL',error=repr(error),source_reader=identity(__file__),
          reader_snapshot=identity(snapshot),new_native_calls=0,new_guest_executions=0)))
        raise
    print(json.dumps({k:result[k] for k in ('status','original_actual_ordinary_calls','new_native_calls','new_guest_executions')}|
      dict(tamper_rejections=result['tamper_controls']['rejected'],checked_files=len(result['checked_files'])),sort_keys=True))
if __name__=='__main__':main()
