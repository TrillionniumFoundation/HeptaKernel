#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed default102 selection and exact retained-host function derivation."""
from __future__ import annotations
import ast, ctypes as C, functools, hashlib, json, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned caller qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
OLD_EXPORT = 'native_disk_init_usercopy_frame'
EXPORT = 'native_disk_init_wait4_nochild_frame'
IMAGE_SCHEMA = 'heptakernel.disk-init-wait4-nochild-default101-image.v1'
CANDIDATE_SCHEMA = 'heptakernel.disk-init-wait4-nochild-frame-native-build.v1'
SELECTION_SCHEMA = 'heptakernel.disk-init-wait4-owned-caller-selection.v1'
FAMILIES = {
 'owned-open': ('306d5b5da81e754c0ed280b3047d7c0097c32fbff91bd5ec8ef76fb077143f2b',12012,270,270),
 'owned-iovec': ('12937545023244a9b33a05eb619a78aec813d9a75620d079795858d8d7b08dd7',16615,325,325),
 'owned-piov': ('1e01483f71ddc63732bd391e80e3085d904edb631af214a89be148b408d213a9',9162,387,387),
 'owned-piov2': ('cfcd981373a74dd6a2cce6a6ad5b402732b5798974c123f0951f3ce3d397573c',12206,1372,1372),
 'owned-fionread': ('1c7934d7798633f3efd43becbc21e86a105d6b239dd8847341bb197bf6feda49',15385,381,381),
 'owned-path': ('5fb6510099fe96542e43a86096a5cc1e870c7cb3060e94b61096ae2de484dce2',11518,102,102),
 'ioctl-cloexec': ('6d29a0bab9c31cf35824bc4c1ae70dcfb49f43f32b8abe87352033a06bdfd8dd',23600,522,734)}
ROOT_LENGTHS=(160,4096,122880)
PIN_FILE=ROOT/'compatibility/disk-init-wait4-owned-caller-source-pins.json'
PIN_SHA256='00a933b2cb22874218738cd20262ad1c758161d9a4914c3fce34373c298c605c'
CLOSURE=ROOT/'compatibility/disk-init-wait4-nochild-default101-source-closure.json'
CLOSURE_SHA256='aa96c6aa3f498bd7c658261ca3160e4ad5f33e49464332169f930eea6fcc2fc6'


def require(value,message):
    if not value: raise ValueError(message)

def same(actual,expected,message):
    require(json.dumps(actual,sort_keys=True,allow_nan=False)==json.dumps(expected,sort_keys=True,allow_nan=False),message)

def integer(value,expected,message):
    require(type(value) is int and value==expected,message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve(); raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def read_receipt(row):
    require(type(row) is dict and set(row)=={'path','bytes','sha256'},'Invalid file receipt')
    path=Path(row['path'])
    require(path.is_absolute() and str(path.resolve())==row['path'],'Noncanonical receipt')
    integer(row['bytes'],path.stat().st_size,'Receipt byte count differs')
    raw=path.read_bytes()
    same(dict(path=str(path),bytes=len(raw),sha256=sha(raw)),row,'Receipt bytes changed')
    return raw

def document(path):
    result=json.loads(Path(path).read_bytes())
    require(type(result) is dict,'JSON report must be an object')
    return result

def write_json(path,value):
    path=Path(path); temporary=path.with_name(path.name+'.new')
    temporary.write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n')
    temporary.replace(path)

def verify_source_pins(baseline):
    baseline=Path(baseline).resolve()
    require(sha(PIN_FILE.read_bytes())==PIN_SHA256,'Owned caller source manifest changed')
    require(sha(CLOSURE.read_bytes())==CLOSURE_SHA256,'Original 554 source definition changed')
    extra,retained=document(PIN_FILE),document(CLOSURE);files=dict(retained['files'])
    for name,row in extra['files'].items():
        require(name not in files,'Extra source pin duplicates original closure');files[name]=row
    observed={}
    for name,expected in files.items():
        path=baseline/name
        require(not Path(name).is_absolute() and path.resolve().is_relative_to(baseline),'Source pin escapes baseline')
        raw=path.read_bytes()
        same(dict(bytes=len(raw),sha256=sha(raw)),expected,'Pinned baseline input changed: '+name)
        observed[name]=identity(path)
    return observed

def module_name(family):
    require(family in FAMILIES,'Unknown family')
    return 'test_disk_init_'+family.replace('-','_')+'_frame'

def derived_schema(family):
    return 'heptakernel.disk-init-wait4-nochild-'+family+'-caller.v1'

SOURCE_EDITS=(
 ('Path(module.__file__).resolve().is_relative_to(ROOT)','source_domains.contains(Path(module.__file__).resolve())'),
 ('Path(m.__file__).resolve().is_relative_to(ROOT)','source_domains.contains(Path(m.__file__).resolve())'),
 ('path.is_relative_to(ROOT)','source_domains.contains(path)'),
 ('str(p.relative_to(ROOT))','source_domains.name(p)'),
 ('str(q.relative_to(ROOT))','source_domains.name(q)'),
 ('str(path.relative_to(ROOT))','source_domains.name(path)'),
 ('ROOT/name','source_domains.path(name)'))

def derive(baseline,family):
    path=Path(baseline)/'tests'/(module_name(family)+'.py');raw=path.read_bytes()
    expected_hash,expected_bytes,_,_=FAMILIES[family]
    require((sha(raw),len(raw))==(expected_hash,expected_bytes),'Retained family source changed')
    text=raw.decode();lines=text.splitlines(keepends=True)
    nodes={n.name:n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)}
    original={name:''.join(lines[n.lineno-1:n.end_lineno]) for name,n in nodes.items()}
    changed=['main','link'] if family=='ioctl-cloexec' else ['main']
    export_owner='link' if family=='ioctl-cloexec' else 'main';generated={};changes={}
    for name in changed:
        value=original[name];edits=[]
        if name=='main':
            before="'heptakernel.disk-init-"+family+"-caller.v1'"
            require(value.count(before)==1,'Original main schema occurrence differs')
            edits.append((before,repr(derived_schema(family)),1))
            for before,after in SOURCE_EDITS:
                count=value.count(before)
                if count:edits.append((before,after,count))
        if name==export_owner:
            before='library.'+OLD_EXPORT
            require(value.count(before)==1,'Original native entry occurrence differs')
            edits.append((before,'library.'+EXPORT,1))
        for before,after,count in edits:
            require(value.count(before)==count and after not in value,'Ambiguous allowed substitution')
            value=value.replace(before,after)
        generated[name]=value;changes[name]=edits
    code='\n\n'.join(generated[name] for name in changed)
    for name,value in generated.items():
        for before,after,count in reversed(changes[name]):
            require(value.count(after)==count,'Derived substitution count differs')
            value=value.replace(after,before)
        require(value==original[name],'Unexpected retained function change')
    return code,dict(source=identity(path),family=family,
        original_functions={n:sha(v.encode()) for n,v in original.items()},
        derived_functions={n:sha(v.encode()) for n,v in generated.items()},
        unchanged_functions={n:sha(v.encode()) for n,v in original.items() if n not in changed},
        allowed_substitutions=changes,exact_reverse_substitution=True,
        original_module_globals_modified=False,root_rebound=False,
        actual_entry=EXPORT,retained_entry_not_executed=OLD_EXPORT,
        generated_bytes=len(code.encode()),generated_sha256=sha(code.encode()))

def selected_owners(family,owners):
    if family=='owned-open': return [r['path'] for r in owners['opening']['objects'].values()]
    if family in ('owned-iovec','owned-piov','owned-piov2'):
        paths=list(owners['vfs']['object_paths'])
        if family!='owned-iovec': paths+=owners['positional']['object_paths']
        if family=='owned-piov2': paths+=owners['rwf']['object_paths']
        return paths
    if family=='owned-fionread': return [owners['fionread']['native']['path']]
    if family=='ioctl-cloexec': return [owners['cloexec']['native']['path'],owners['fionread']['native']['path']]
    require(family=='owned-path','Unknown provider family');return []

def bind_provider_paths(selected,old,rows):
    require(len(selected)==len(set(selected)),'Duplicate selected provider object')
    bindings=[]
    for path in selected:
        linked=identity(path)
        matching=[i for i,r in enumerate(rows[:101]) if r['sha256']==linked['sha256'] and r['bytes']==linked['bytes']]
        require(len(matching)==1,'Owner must match exactly one complete graph object')
        index=matching[0]
        require(read_receipt(linked)==read_receipt(rows[index]),'Complete provider bytes differ')
        if path!=rows[index]['path']:
            shared=[r for r in old['shared_usercopy_providers'] if r['provider_path']==path]
            require(len(shared)==1,'Duplicate owner lacks original retained mapping');row=shared[0]
            require(row['retained_path']==rows[index]['path'] and row['object_sha256']==linked['sha256']
                    and row['complete_object_bytes_identical'] is True,'Original retained mapping differs')
        require(rows[index]['path'] in old['selected_usercopy_ordinary_providers'],'Owner is not selected original provider')
        bindings.append(dict(index=index,linked_identity=linked,graph_identity=rows[index],complete_object_bytes_identical=True))
    return bindings

def select(image_path,family):
    require(family in FAMILIES,'Unknown family')
    image_path=Path(image_path).resolve();image=document(image_path)
    require(image.get('schema')==IMAGE_SCHEMA and image.get('status')=='LINKED','New completed wait4 image required; default101 rejected')
    for field,expected in (('linked_object_count',102),('preserved_object_count',101),('appended_object_count',1),
                           ('candidate_import_count',19),('candidate_external_call_sites',35)):
        integer(image[field],expected,'Image count differs: '+field)
    require(image['full_linux_acceptance']=='HOLD','Unbounded acceptance claim')
    for name in ('runtime_qualified','guest_qualified','default_runtime_integrated','unified_mixed_profile_gate_claimed','mixed_profile_prelink_claimed'):
        require(image[name] is False,'Image scope differs: '+name)
    for name in ('native_calls','guest_executions','actual_privileged_calls','compiler_invocations'):
        integer(image[name],0,'Image receipt is not execution credit')
    original=json.loads(read_receipt(image['inputs']['original']))
    candidate=json.loads(read_receipt(image['inputs']['candidate']))
    require(candidate['schema']==CANDIDATE_SCHEMA and candidate['status']=='COMPILED','New candidate compile receipt required')
    paths,hashes=image['inventory']['object_paths'],image['inventory']['object_sha256']
    require(len(paths)==len(hashes)==len(set(paths))==102,'Exact 102-object inventory required')
    rows=[identity(path) for path in paths]
    require([row['sha256'] for row in rows]==hashes,'Object inventory changed')
    old=original['native']
    same(paths[:101],old['object_paths'],'Retained native order differs')
    same(hashes[:101],old['object_sha256'],'Retained native bytes differ')
    same(rows[101],candidate['compile']['object'],'Candidate is not inventory[101]')
    require(old['exports']['bridge']==OLD_EXPORT,'Retained bridge differs')
    require(old['usercopy_frame']['native']['path']==paths[75],'Retained caller is not inventory[75]')
    same(rows[101],image['provider_binding']['candidate'],'Candidate role differs')
    same(rows[75],image['provider_binding']['original_caller'],'Retained caller role differs')
    for name,index in ((EXPORT,101),(OLD_EXPORT,75)):
        same(image['provider_binding']['all_exports'][name],dict(path=paths[index],object_sha256=hashes[index],index=index),'Export ownership differs')
    require(len(image['provider_binding']['providers'])==19,'Import provider count differs')
    for name,row in image['provider_binding']['providers'].items():
        index=row['index']
        require(type(index) is int and 0<=index<101,'Import is not an original provider')
        same(row,dict(path=paths[index],object_sha256=hashes[index],index=index),'Provider role differs: '+name)
    owners=old['usercopy_providers']
    same(json.loads(read_receipt(old['usercopy_frame_report'])),old['usercopy_frame'],'Original caller report differs')
    same(json.loads(read_receipt(old['usercopy_providers_report'])),owners,'Original provider report differs')
    selected=selected_owners(family,owners)
    integer(len(selected),dict(zip(FAMILIES,(2,6,10,12,1,0,2),strict=True))[family],'Owner count differs')
    provider_rows=bind_provider_paths(selected,old,rows)
    for field in ('baseline_repository','candidate_repository'):
        p=Path(image[field]);require(p.is_absolute() and str(p.resolve())==image[field],'Noncanonical repository')
    return dict(schema=SELECTION_SCHEMA,status='SELECTED',family=family,image_report=identity(image_path),image_schema=IMAGE_SCHEMA,
        baseline_repository=image['baseline_repository'],candidate_repository=image['candidate_repository'],
        candidate_report=image['inputs']['candidate'],original_runtime_report=image['inputs']['original'],
        original_native_report=old['usercopy_frame_report'],original_providers_report=old['usercopy_providers_report'],
        original_fionread_report=owners['fionread_report'],original_cloexec_report=owners['cloexec_report'],
        selected_index=101,retained_index=75,selected_export=EXPORT,selected_object=rows[101],retained_object=rows[75],
        selected_provider_objects=provider_rows,original_inventory=rows,runtime_qualified=False,full_graph_executed=False,
        actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD')


def run_command(command,output,label,*,timeout=600,empty_path=False):
    output=Path(output);output.mkdir(parents=True,exist_ok=True);command=list(map(str,command))
    record=dict(command=command,cwd=str(output.resolve()),timeout_seconds=timeout,status='RUNNING',exit_code=None,
                timed_out=False,environment={'PATH':''} if empty_path else {'inherited':True})
    path=output/(label+'.execution.json');write_json(path,record);started=time.monotonic()
    try:
        process=subprocess.run(command,cwd=output,capture_output=True,timeout=timeout,env={'PATH':''} if empty_path else None)
        stdout,stderr,code=process.stdout,process.stderr,process.returncode
    except subprocess.TimeoutExpired as error:
        stdout,stderr,code=error.stdout or b'',error.stderr or b'',None;record['timed_out']=True
    except BaseException as error:
        record.update(status='FAIL',error=repr(error),elapsed_seconds=time.monotonic()-started);write_json(path,record);raise
    for name,raw in (('stdout',stdout),('stderr',stderr)):
        target=output/(label+'.'+name);target.write_bytes(raw);record[name]=identity(target)
    record.update(status='PASS' if code==0 and not record['timed_out'] else 'FAIL',exit_code=code,elapsed_seconds=time.monotonic()-started)
    write_json(path,record);require(record['status']=='PASS','Subprocess failed: '+label)
    return record

def verify_image(image_path,output,label):
    image_path=Path(image_path).resolve();raw=image_path.read_bytes();image=json.loads(raw)
    require(image.get('schema')==IMAGE_SCHEMA,'Wrong image domain')
    validator=Path(image['candidate_repository'])/'tools/build_disk_init_wait4_nochild_runtime.py'
    same(identity(validator),image['validator'],'Canonical image validator changed')
    producer_binding=bind_producer(image)
    result=run_command([Path(sys.executable).resolve(),'-I','-S','-B',validator,'--verify-report',image_path],output,label,timeout=14400)
    lines=read_receipt(result['stdout']).decode().splitlines();require(lines,'Missing complete image readback')
    parsed=json.loads(lines[-1]);require(parsed['status']=='READBACK_PASS','Image readback refused')
    integer(parsed['linked_object_count'],102,'Readback image count differs')
    integer(parsed['preserved_object_count'],101,'Readback retained count differs')
    integer(parsed['source_count'],len(image['source_inputs']),'Readback source closure differs')
    for name in ('native_calls','guest_executions'): integer(parsed[name],0,'Image readback claimed execution')
    require(parsed['original_runtime_verifier_unchanged'] is True and parsed['full_linux_acceptance']=='HOLD','Image readback scope differs')
    same(parsed['report'],identity(image_path),'Readback belongs to another image')
    require(image_path.read_bytes()==raw,'Image report changed during verification')
    same(identity(validator),image['validator'],'Image validator changed during verification')
    same(bind_producer(image),producer_binding,'Producer changed during image readback')
    return dict(execution=result,readback=parsed,producer_binding=producer_binding)

class NativeSelection:
    def __init__(self,selection,original,output,reader=None):
        self.selection,self.original,self.output=selection,original,Path(output)
        self.reader=reader
        self.EXPORT,self.IMPORTS=EXPORT,original.IMPORTS
        self.EXPORTS={EXPORT:([7,7,7],3,30,0)}
        self.sha,self.identity,self.write_json=original.sha,original.identity,original.write_json
        # Original mains capture baseline files; the wrapper separately binds
        # new files and derived code. No producer ROOT is reassigned.
        self.source_paths=original.source_paths;self.verifications=[]

    def verify(self,request):
        require(request.get('schema')==SELECTION_SCHEMA,'Old native report rejected by typed authority')
        same(request,self.selection,'Caller selection changed')
        same(select(request['image_report']['path'],request['family']),request,'Current102 graph differs')
        require(self.reader is not None,'Canonical original native reader is required')
        require(self.original.ROOT==self.reader.observer,'Original observer helper ROOT changed')
        self.reader.verify('native',json.loads(read_receipt(request['original_native_report'])))
        original_readback=self.reader.verifications[-1]
        producer_binding=bind_producer(document(request['image_report']['path']))
        candidate=json.loads(read_receipt(request['candidate_report']))
        validator=Path(request['candidate_repository'])/'tests/disk_init_wait4_nochild_frame_build_support.py'
        matching=[r for r in candidate['source_inputs'].values() if r['path']==str(validator)]
        require(len(matching)==1,'Candidate verifier is not in original compile inputs')
        same(identity(validator),matching[0],'Candidate saved verifier changed')
        result=run_command([Path(sys.executable).resolve(),'-I','-S','-B',validator,
                            '--verify-report',request['candidate_report']['path']],self.output,
                           'candidate-readback-'+str(len(self.verifications)),timeout=180,empty_path=True)
        lines=read_receipt(result['stdout']).decode().splitlines();require(lines,'Missing candidate result')
        observed=json.loads(lines[-1])
        require(observed['status']=='COMPILED' and observed['mode']=='readback','Candidate readback incomplete')
        same(observed['object'],request['selected_object'],'Candidate verifier returned another object')
        for name in ('native_calls','guest_executions'): integer(observed[name],0,'Candidate readback claimed execution')
        require(observed['runtime_qualified'] is False and observed['native_prelink_gate'] is False,'Candidate readback scope widened')
        same(select(request['image_report']['path'],request['family']),request,'Graph changed during verification')
        same(bind_producer(document(request['image_report']['path'])),producer_binding,'Producer changed during candidate readback')
        self.verifications.append(dict(original_native_report=request['original_native_report'],original_readback=original_readback,
                                       candidate=result,candidate_result=observed,producer_binding=producer_binding))
        return dict(schema='heptakernel.disk-init-wait4-owned-selected-native.v1',selected_index=101,
                    selected_export=EXPORT,native=request['selected_object'],old_native_schema_not_impersonated=True)


class LinkedSelection:
    def __init__(self,original,providers,selection):
        self.original,self.providers,self.selection=original,providers,selection;self.bindings=[]
    def __getattr__(self,name):
        return getattr(self.original,name)
    def linked_binding(self,raw,linked,*,imports,exports):
        require(raw==read_receipt(self.selection['selected_object']),'Linked caller is not inventory[101]')
        require(set(exports)=={EXPORT},'Linked function is not the new export')
        require(set(imports)==set(document(self.selection['image_report']['path'])['provider_binding']['providers']),'Linked import inventory differs')
        binding=self.original.linked_binding(raw,linked,imports=imports,exports=exports);name=Path(linked).name
        if self.selection['family']=='ioctl-cloexec':
            require(name in ('controlled.so','original-owners.so'),'Unknown ioctl library')
            selected=[] if name=='controlled.so' else self.selection['selected_provider_objects']
        else:
            require(name=='caller.so','Unknown retained host library');selected=self.selection['selected_provider_objects']
        owners=self.providers.linked_object_bindings([read_receipt(r['linked_identity']) for r in selected],linked) if selected else []
        self.bindings.append(dict(library=identity(linked),caller=binding,retained_owner_bindings=owners,
                                 owner_objects=selected,actual_export=EXPORT,selected_caller_index=101))
        return dict(binding,wait4_selected_export=EXPORT,retained_owner_bindings=owners)

class InvocationLedger:
    def __init__(self,path):
        self.path=Path(path);self.stream=self.path.open('x',encoding='utf-8')
        self.attempted=self.returned=self.verified=self.scenarios=0
    def record(self,row):
        self.stream.write(json.dumps(row,sort_keys=True,allow_nan=False)+'\n');self.stream.flush()
    def wrap(self,function):
        @functools.wraps(function)
        def observed(*args):
            require(len(args)==6,'Original six-word ABI differs')
            require(function.argtypes==[C.c_void_p,C.c_size_t]*3 and function.restype is C.c_uint32,'Selected native ABI differs')
            self.attempted+=1;entry=self.attempted
            self.record(dict(kind='attempt',entry=entry,export=EXPORT,function_address=C.cast(function,C.c_void_p).value,root_lengths=list(args[1::2]),normal_fixture_root_lengths=list(ROOT_LENGTHS)))
            result=int(function(*args));self.returned+=1
            self.record(dict(kind='return',entry=entry,raw_u32=result));return result
        return observed
    def observe_case(self,original):
        @functools.wraps(original)
        def observed(case,function,*args,**kwargs):
            before=self.returned;result=original(case,self.wrap(function),*args,**kwargs)
            rows=result if isinstance(result,list) else [result];count=self.returned-before
            integer(len(rows),count,'Validated original rows differ from new-export returns')
            require(all(r.get('status')=='PASS' for r in rows),'Original case did not pass')
            self.verified+=count;self.scenarios+=1
            self.record(dict(kind='verified-scenario',scenario=self.scenarios,entries=count,cumulative_verified=self.verified))
            return result
        return observed
    def summary(self):
        return dict(attempted_native_invocations=self.attempted,completed_new_export_calls=self.returned,
                    verified_new_export_calls=self.verified,completed_scenarios=self.scenarios,
                    partial_call_count_unknown=self.attempted!=self.returned)
    def close(self):
        self.stream.close()

class CommonCaseSelection:
    def __init__(self,original,ledger):
        self.original=original;self.run_case=ledger.observe_case(original.run_case)
    def __getattr__(self,name):
        return getattr(self.original,name)

def derived_namespace(module,code,code_path,authority,bindings,ledger):
    namespace=dict(vars(module));namespace.update(native=authority,contract=bindings)
    if hasattr(module,'run_case'): namespace['run_case']=ledger.observe_case(module.run_case)
    if hasattr(module,'common'): namespace['common']=CommonCaseSelection(module.common,ledger)
    exec(compile(code,str(code_path),'exec'),namespace)
    return namespace

class ProcessRecorder:
    """Capture the original cc/ld commands, including path's unrecorded tools."""
    def __init__(self,output):
        import shutil
        self.output=Path(output);self.output.mkdir(parents=True,exist_ok=False)
        self.tools={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld')}
        self.tools['python']=identity(sys.executable);self.records=[]
    def __getattr__(self,name):
        return getattr(subprocess,name)
    def run(self,argv,**kwargs):
        import shutil
        require(kwargs==dict(capture_output=True,timeout=60),'Original host tool invocation changed')
        command=list(map(str,argv))
        resolved=Path(shutil.which(command[0])).resolve()
        matching=[name for name in ('cc','ld') if self.tools[name]['path']==str(resolved)]
        require(len(matching)==1,'Unexpected host tool')
        tool=matching[0];same(identity(resolved),self.tools[tool],'Host tool changed before invocation')
        index=len(self.records);path=self.output/(str(index)+'.execution.json')
        row=dict(argv=command,tool=tool,tool_identity=self.tools[tool],status='RUNNING',exit_code=None)
        write_json(path,row);self.records.append(row)
        try:
            result=subprocess.run(argv,**kwargs)
        except subprocess.TimeoutExpired as error:
            for stream in ('stdout','stderr'):
                target=self.output/(str(index)+'.'+stream)
                target.write_bytes(getattr(error,stream) or b'');row[stream]=identity(target)
            row.update(status='FAIL',timed_out=True);write_json(path,row);raise
        except BaseException as error:
            row.update(status='FAIL',error=repr(error));write_json(path,row);raise
        for stream in ('stdout','stderr'):
            target=self.output/(str(index)+'.'+stream);target.write_bytes(getattr(result,stream))
            row[stream]=identity(target)
        row.update(status='PASS' if result.returncode==0 else 'FAIL',exit_code=result.returncode,timed_out=False)
        write_json(path,row)
        same(identity(resolved),self.tools[tool],'Host tool changed after invocation')
        return result
    def verify(self):
        for row in self.tools.values():same(identity(row['path']),row,'Host tool changed')
        for index,row in enumerate(self.records):
            require(row['status']=='PASS' and row['exit_code']==0 and row['timed_out'] is False,'Host tool failed')
            same(document(self.output/(str(index)+'.execution.json')),row,'Command receipt changed')
            for stream in ('stdout','stderr'):read_receipt(row[stream])

def bind_producer(image):
    """Bind reported producer code to independent current trusted source bytes."""
    producer=Path(image['candidate_repository'])
    require(producer.is_absolute() and producer.resolve()==producer,'Noncanonical producer repository')
    candidate=json.loads(read_receipt(image['inputs']['candidate']))
    retained,extra=pin_sets();fixed_sources={**retained,**extra}
    result=dict(trusted_repository=str(ROOT),producer_repository=str(producer),entrypoints={},sources={},
                fixed_source_definitions=dict(baseline=identity(CLOSURE),observer=identity(PIN_FILE)))
    names=('tools/build_disk_init_wait4_nochild_runtime.py','tests/disk_init_wait4_nochild_frame_build_support.py')
    for name in names:
        recorded=producer/name;trusted=ROOT/name
        require(recorded.read_bytes()==trusted.read_bytes(),'Producer entry differs from trusted adapter checkout: '+name)
        result['entrypoints'][name]=dict(recorded=identity(recorded),trusted=identity(trusted))
    same(result['entrypoints'][names[0]]['recorded'],image['validator'],'Image validator owner differs')
    for scope,rows in (('candidate',candidate['source_inputs']),('image',image['source_inputs'])):
        for key,row in rows.items():
            path=Path(row['path'])
            if not path.is_relative_to(producer):
                require(scope=='image','Candidate input escaped canonical producer')
                continue
            relative=path.relative_to(producer)
            require(relative.parts and '..' not in relative.parts,'Producer input path escapes')
            raw=read_receipt(row);trusted=ROOT/relative;name=relative.as_posix()
            if name in fixed_sources:
                same(dict(bytes=len(raw),sha256=sha(raw)),fixed_sources[name],'Producer input differs from fixed source pin')
                basis=dict(basis='fixed-original-source-pin',relative_path=name,**fixed_sources[name])
            else:
                require(trusted.resolve().is_relative_to(ROOT) and trusted.read_bytes()==raw,
                        'Producer input differs from trusted adapter checkout: '+name)
                basis=dict(basis='trusted-adapter-checkout',identity=identity(trusted))
            result['sources'][scope+'/'+name]=dict(recorded=row,trusted=basis)
    require('candidate/'+names[1] in result['sources'],'Candidate verifier absent from bound closure')
    return result


def pin_sets():
    require(sha(PIN_FILE.read_bytes())==PIN_SHA256,'Observer source pin definition changed')
    require(sha(CLOSURE.read_bytes())==CLOSURE_SHA256,'Baseline source pin definition changed')
    return document(CLOSURE)['files'],document(PIN_FILE)['files']

def verify_pinned_files(root,files):
    root=Path(root).resolve();result={}
    for name,expected in files.items():
        path=root/name
        require(not Path(name).is_absolute() and path.resolve().is_relative_to(root),'Pinned source escapes root')
        raw=path.read_bytes();same(dict(bytes=len(raw),sha256=sha(raw)),expected,'Pinned source differs: '+name)
        result[name]=identity(path)
    return result

def execution_output(output,protected):
    """Reject every source/input overlap before making any output directory."""
    output=Path(output).resolve()
    for label,path in protected.items():
        source=Path(path).resolve()
        require(not output.is_relative_to(source) and not source.is_relative_to(output),
                'Output overlaps '+label)
    return output

def prepare_observer_repository(observer,baseline,receipt_output):
    """Create an independent original-source mirror, never write the baseline."""
    observer,baseline=Path(observer).resolve(),Path(baseline).resolve()
    execution_output(observer,{'frozen baseline repository':baseline,'adapter repository':ROOT})
    receipt_output=Path(receipt_output).resolve()
    protected={'frozen baseline repository':baseline,'observer repository':observer,'adapter repository':ROOT}
    execution_output(receipt_output,protected)
    execution_output(Path(str(receipt_output)+'.new'),protected)
    retained,extra=pin_sets();before=verify_pinned_files(baseline,retained)
    origins={name:baseline/name for name in retained}
    origins.update({name:ROOT/name for name in extra})
    files={**retained,**extra}
    report=dict(schema='heptakernel.disk-init-wait4-owned-observer-source.v1',status='FAIL',
                observer_repository=str(observer),baseline_repository=str(baseline),
                baseline_writes=0,source_files_overwritten=0,created_files=[],native_calls=0,guest_executions=0)
    receipt_output=Path(receipt_output);receipt_output.parent.mkdir(parents=True,exist_ok=True)
    write_json(receipt_output,report)
    try:
        if not observer.exists():
            observer.mkdir(parents=True,exist_ok=False)
            for name,source in origins.items():
                raw=source.read_bytes();same(dict(bytes=len(raw),sha256=sha(raw)),files[name],'Observer origin differs')
                target=observer/name;target.parent.mkdir(parents=True,exist_ok=True)
                with target.open('xb') as output:output.write(raw)
                report['created_files'].append(name)
        report['files']=verify_pinned_files(observer,files)
        same(verify_pinned_files(baseline,retained),before,'Baseline changed while preparing observer')
        report.update(status='SOURCE_PASS',baseline_sources=before,
                      origin_sources={name:identity(path) for name,path in origins.items()})
    except BaseException as error:
        report['error']=repr(error);raise
    finally:write_json(receipt_output,report)
    return report


class SourceDomains:
    """Import each original module from its fixed source domain; change no ROOT."""
    def __init__(self,baseline,observer,adapter_inputs,*,extra_files=None,observer_only=False):
        import importlib.util,importlib.machinery
        self.util=importlib.util
        self.loader_type=importlib.machinery.SourceFileLoader
        self.observer_only=observer_only
        self.baseline,self.observer=Path(baseline).resolve(),Path(observer).resolve()
        require(self.baseline!=self.observer,'Observer and baseline must be separate domains')
        self.retained,default_extra=pin_sets()
        self.extra=default_extra if extra_files is None else extra_files
        require(not set(self.retained)&set(self.extra),'Observer source pins overlap baseline')
        self.baseline_inputs=verify_pinned_files(self.baseline,self.retained)
        self.observer_inputs=verify_pinned_files(self.observer,{**self.retained,**self.extra})
        self.adapter_inputs=adapter_inputs
        self.adapter_paths={str(Path(row['path']).resolve()):name for name,row in adapter_inputs.items()}
        require(len(self.adapter_paths)==len(adapter_inputs),'Duplicate adapter file')
        for name,row in adapter_inputs.items():
            require(type(name) is str and name and not Path(name).is_absolute() and '..' not in Path(name).parts,'Invalid adapter source label')
            path=Path(row['path']);read_receipt(row)
            for root in (self.baseline,self.observer):
                if path.is_relative_to(root):
                    require(path.relative_to(root).as_posix() not in {**self.retained,**self.extra},'An original input cannot impersonate an adapter')
        self.adapter_roots={Path(row['path']).parents[1] for row in adapter_inputs.values()
                            if Path(row['path']).suffix=='.py'}
        self.modules={}
        retained_root=self.observer if observer_only else self.baseline
        for role,root,files in (('baseline',retained_root,self.retained),('observer',self.observer,self.extra)):
            for name in files:
                relative=Path(name)
                if relative.suffix!='.py' or len(relative.parts)!=2 or relative.parts[0] not in ('tests','tools'):
                    continue
                module=relative.stem
                if not module.isidentifier():continue
                require(module not in self.modules,'Ambiguous original module basename: '+module)
                self.modules[module]=root/relative

    def find_spec(self,fullname,path=None,target=None):
        if fullname not in self.modules:return None
        selected=self.modules[fullname]
        key=self.name(selected);_,relative=key.split('/',1)
        expected={**self.retained,**self.extra}[relative]
        class PinnedLoader(self.loader_type):
            def get_code(loader,modname):
                raw=selected.read_bytes()
                same(dict(bytes=len(raw),sha256=sha(raw)),expected,'Executed module bytes differ from pin')
                return compile(raw,str(selected),'exec',dont_inherit=True,optimize=0)
        return self.util.spec_from_file_location(fullname,selected,loader=PinnedLoader(fullname,str(selected)))

    def contains(self,path):
        path=Path(path).resolve()
        return path.is_relative_to(self.baseline) or path.is_relative_to(self.observer) or any(
            path.is_relative_to(root) for root in self.adapter_roots)

    def name(self,path):
        path=Path(path).resolve();key=str(path)
        if key in self.adapter_paths:
            name=self.adapter_paths[key];read_receipt(self.adapter_inputs[name]);return 'adapter/'+name
        for role,root,files in (('baseline',self.baseline,self.retained),
                                ('observer',self.observer,{**self.retained,**self.extra})):
            if path.is_relative_to(root):
                relative=path.relative_to(root).as_posix()
                require(relative in files,'Unpinned source in '+role+' domain: '+relative)
                raw=path.read_bytes();same(dict(bytes=len(raw),sha256=sha(raw)),files[relative],'Source domain bytes differ')
                return role+'/'+relative
        raise ValueError('Source is outside every bound domain: '+str(path))

    def path(self,name):
        require(type(name) is str and '/' in name,'Invalid source domain key')
        role,relative=name.split('/',1)
        require(relative and '..' not in Path(relative).parts and not Path(relative).is_absolute(),'Source key escapes domain')
        if role=='adapter':
            require(relative in self.adapter_inputs,'Unknown adapter input');path=Path(self.adapter_inputs[relative]['path'])
        else:
            require(role in ('baseline','observer'),'Unknown original source domain')
            path=(self.baseline if role=='baseline' else self.observer)/relative
        require(self.name(path)==name,'Source domain key changed')
        return path


    def loaded_sources(self,modules=None):
        values=tuple(sys.modules.values()) if modules is None else tuple(modules)
        result={}
        for module in values:
            source=getattr(module,'__file__',None)
            if not source:continue
            path=Path(source).resolve()
            if not self.contains(path) or not path.is_file():continue
            key=self.name(path)
            module_name=getattr(module,'__name__',str(path))
            if key.startswith('adapter/'):
                require(module_name not in self.modules and path.stem not in self.modules,'Original module cannot use adapter exemption')
                result[module_name]=dict(domain_source=key,file=identity(path))
                continue
            role,relative=key.split('/',1)
            expected_role='observer' if self.observer_only else ('baseline' if relative in self.retained else 'observer')
            require(role==expected_role,'Original module imported from shadow source: '+module_name)
            expected=self.modules.get(module_name)
            require(expected is None or expected==path,'Same-name original module shadowed: '+module_name)
            result[module_name]=dict(domain_source=key,file=identity(path))
        return result

    def install(self):
        self.loaded_sources()
        sys.meta_path.insert(0,self)
        return self

    def verify(self):
        same(verify_pinned_files(self.baseline,self.retained),self.baseline_inputs,'Baseline sources changed')
        same(verify_pinned_files(self.observer,{**self.retained,**self.extra}),self.observer_inputs,'Observer sources changed')
        for row in self.adapter_inputs.values():read_receipt(row)
        return self.loaded_sources()

    def uninstall(self):
        if self in sys.meta_path:sys.meta_path.remove(self)


CANONICAL_ROLES={
 'native':('disk_init_usercopy_frame_build_support','verify','original_native_report'),
 'providers':('disk_init_usercopy_providers_build_support','verify','original_providers_report'),
 'fionread':('disk_init_usercopy_providers_build_support','_verify_fionread','original_fionread_report'),
 'cloexec':('disk_init_usercopy_providers_build_support','_verify_cloexec','original_cloexec_report')}

class CanonicalReader:
    """Run only fixed original validator functions in a fresh producer process."""
    def __init__(self,selection,observer,output):
        self.selection,self.observer,self.output=selection,Path(observer),Path(output)
        self.verifications=[]
    def verify(self,kind,supplied):
        require(kind in CANONICAL_ROLES,'Unknown canonical validator')
        module,function,field=CANONICAL_ROLES[kind]
        expected=self.selection[field];raw=read_receipt(expected)
        same(supplied,json.loads(raw),'Original validator input was changed')
        runner=ROOT/'tools/run_disk_init_wait4_owned_callers.py';before=identity(runner)
        index=len(self.verifications);result_dir=self.output/(str(index)+'-'+kind)
        execution=run_command([Path(sys.executable).resolve(),'-I','-S','-B',runner,
            '--canonical-kind',kind,'--baseline-repository',self.selection['baseline_repository'],
            '--observer-repository',self.observer,'--input-report',expected['path'],
            '--output',result_dir],self.output,'process-'+str(index),timeout=1800)
        report=identity(result_dir/'report.json');observed=document(report['path'])
        require(observed['schema']=='heptakernel.disk-init-wait4-owned-canonical-reader.v1' and
                observed['status']=='READBACK_PASS','Original canonical verifier refused')
        require(observed['kind']==kind and observed['module']==module and observed['function']==function,
                'Another canonical verifier executed')
        same(observed['input_report'],expected,'Canonical reader verified another receipt')
        require(observed['baseline_repository']==self.selection['baseline_repository'] and
                observed['observer_repository']==str(self.observer),'Canonical reader source domain differs')
        require(observed['original_input_unchanged'] is True and observed['returned_original_report'] is True,
                'Original validator transformed its report')
        integer(observed['new_selected_caller_calls'],0,'Validator claimed caller execution')
        same(identity(runner),before,'Canonical reader entry changed')
        require(read_receipt(expected)==raw,'Original report changed during canonical verification')
        self.verifications.append(dict(kind=kind,execution=execution,report=report,
                                       original_input=expected,entrypoint=before))
        return supplied

class ProviderSelection:
    def __init__(self,original,reader):
        self.original,self.reader=original,reader
    def __getattr__(self,name):
        return getattr(self.original,name)
    def verify(self,report):
        return self.reader.verify('providers',report)
    def _verify_fionread(self,report):
        return self.reader.verify('fionread',report)
    def _verify_cloexec(self,report):
        return self.reader.verify('cloexec',report)

