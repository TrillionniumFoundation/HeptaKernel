#!/usr/bin/env python3
"""Fresh source-only checks after exact recovery; not the lost prior receipt."""
import ast
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Source inspection requires unoptimized Python')
BASE=Path(__file__).resolve().parent
ROOT=BASE/'source'
PACKET=json.loads((BASE/'source-packet.json').read_bytes())
SOURCE=ROOT/'src/task_waitid_normal_siginfo_step.hepta'
ABI=ROOT/'compatibility/task-waitid-normal-siginfo-step-abi.json'
AUTHOR=ROOT/'tools/author_task_waitid_normal_siginfo_step.py'
FUNCTIONS=['native_task_waitid_normal_siginfo_step','wic_request_valid','wic_stage','wic_publish','wic_read64','wic_write64','wic_copy']
IMPORTS={'native_task_waitid_normal_step':(['readbuf','mutbuf','mutbuf'],'u64'),'native_task_waitid_siginfo_normal':(['readbuf','readbuf','mutbuf'],'u64')}
WIDTH={'readbuf':2,'mutbuf':2,'u64':1,'u32':1,'u8':1,'usize':1,'bool':1}
def identity(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def params(text):return [tuple(x.split(':')) for x in text.split(',')] if text else []
def parse(text):
    assert text.endswith('end\n') and '\n\n' not in text
    assert text.splitlines()[:2]==['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_task_waitid_normal_siginfo_step)']
    imports={};functions={};current=block=None
    for line in text.splitlines()[2:]:
        if line.startswith('import '):
            m=re.fullmatch(r'import (\w+)\((.*)\) -> \((\w+)\) effects\(read,write,trap\)',line)
            assert m and current is None and m[1] not in imports
            imports[m[1]]=(m[2].split(',') if m[2] else [],m[3]);continue
        if line.startswith('fn '):
            m=re.fullmatch(r'fn (\w+)\((.*)\) -> \((\w+)\) effects\(([^)]+)\) entry\((\w+)\)',line)
            assert m and current is None and m[1] not in functions
            current=dict(name=m[1],params=params(m[2]),result=m[3],entry=m[5],blocks={});functions[m[1]]=current;continue
        if line=='end':assert current is not None;current=block=None;continue
        if line.startswith('block '):
            m=re.fullmatch(r'block (\w+)\((.*)\)',line)
            assert current is not None and m and m[1] not in current['blocks']
            block=dict(name=m[1],params=params(m[2]),instructions=[]);current['blocks'][m[1]]=block;continue
        assert current is not None and block is not None and line.startswith('  ')
        block['instructions'].append(line)
    assert current is None and imports==IMPORTS and list(functions)==FUNCTIONS
    assert sum(len(f['blocks']) for f in functions.values())==23
    return functions
def assignment(line):
    m=re.fullmatch(r'  (\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (.*))?',line)
    return (m[1],m[2],m[3],m[4].split(',') if m[4] else [],json.loads(m[5]) if m[5] else {}) if m else None
def type_check(functions):
    signatures=dict(IMPORTS);signatures.update({k:([t for _,t in v['params']],v['result']) for k,v in functions.items()})
    operations=edges=max_words=0
    for f in functions.values():
        assert f['entry'] in f['blocks'] and f['blocks'][f['entry']]['params']==f['params']
        reached=set();pending=[f['entry']]
        while pending:
            name=pending.pop()
            if name in reached:continue
            reached.add(name);last=f['blocks'][name]['instructions'][-1]
            if last.startswith('  jump '):pending.append(re.fullmatch(r'  jump (\w+)\(([^)]*)\)',last)[1])
            elif last.startswith('  branch '):
                m=re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)',last);assert m;pending.extend((m[2],m[4]))
        assert reached==set(f['blocks'])
        names=set()
        for b in f['blocks'].values():
            env={};live=set();dead=set();terminals=[]
            for name,kind in b['params']:
                assert name not in names and kind in WIDTH;names.add(name);env[name]=kind
            words=sum(WIDTH[t] for _,t in b['params']);assert words<=6;max_words=max(max_words,words)
            for index,line in enumerate(b['instructions']):
                if line.startswith(('  ret(','  jump ','  branch ')):
                    terminals.append(index)
                    if line.startswith('  ret('):
                        m=re.fullmatch(r'  ret\((\w+)\)',line);assert m and m[1] not in dead and env[m[1]]==f['result']
                    else:
                        if line.startswith('  branch '):
                            m=re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)',line);assert m and env[m[1]]=='bool';targets=[(m[2],m[3]),(m[4],m[5])]
                        else:
                            m=re.fullmatch(r'  jump (\w+)\(([^)]*)\)',line);assert m;targets=[(m[1],m[2])]
                        for target,args in targets:
                            actual=args.split(',') if args else [];expected=f['blocks'][target]['params']
                            assert len(actual)==len(expected) and all(a not in dead and env[a]==t for a,(_,t) in zip(actual,expected));edges+=1
                    assert not live,(f['name'],b['name'],live);continue
                ended=re.fullmatch(r'  _ = loan.end\((\w+)\)',line)
                if ended:assert ended[1] in live and ended[1] not in dead;live.remove(ended[1]);dead.add(ended[1]);operations+=1;continue
                stored=re.fullmatch(r'  _ = buffer.store\((\w+),(\w+),(\w+)\)',line)
                if stored:
                    args=list(stored.groups());assert all(a not in dead for a in args) and [env[a] for a in args]==['mutbuf','usize','u8'];operations+=1;continue
                parsed=assignment(line);assert parsed,line
                name,kind,op,args,attrs=parsed
                assert name not in names and kind in WIDTH and all(a in env and a not in dead for a in args)
                actual=[env[a] for a in args]
                if op=='const':
                    assert not args and list(attrs)==['value']
                    if kind=='bool':assert type(attrs['value']) is bool
                    else:assert type(attrs['value']) is int and 0<=attrs['value']<2**{'u8':8,'u32':32,'u64':64,'usize':64}[kind]
                elif op=='call':assert set(attrs)=={'function'} and attrs['function'] in signatures and (actual,kind)==signatures[attrs['function']]
                elif op=='buffer.len':assert len(actual)==1 and actual[0] in ('readbuf','mutbuf') and kind=='usize' and not attrs
                elif op=='buffer.load':assert actual==['readbuf','usize'] and kind=='u8' and not attrs
                elif op in ('borrow.read_range','borrow.mut_range'):
                    assert len(actual)==3 and actual[1:]==['usize','usize'] and not attrs
                    if op=='borrow.mut_range':assert actual[0]=='mutbuf' and kind=='mutbuf'
                    else:assert actual[0] in ('readbuf','mutbuf') and kind=='readbuf'
                    live.add(name)
                elif op.startswith('compare.'):
                    assert op in ('compare.eq','compare.ne','compare.lt','compare.le','compare.gt') and len(actual)==2 and actual[0]==actual[1] and kind=='bool' and not attrs
                elif op=='bool.and':assert actual==['bool','bool'] and kind=='bool' and not attrs
                elif op=='int.cast':assert len(actual)==1 and actual[0] in ('u8','u32','u64','usize') and kind in ('u8','u32','u64','usize') and attrs=={'mode':'wrap'}
                elif op in ('int.add.wrap','int.mul.wrap','int.shl.checked','int.shr.checked','bit.or'):assert actual==[kind,kind] and kind=='u64' and not attrs
                else:raise AssertionError(op)
                names.add(name);env[name]=kind;operations+=1
            assert terminals==[len(b['instructions'])-1]
    return dict(functions=len(functions),blocks=sum(len(x['blocks']) for x in functions.values()),typed_operations=operations,control_flow_edges=edges,max_block_register_words=max_words)
@dataclass(frozen=True)
class Region:
    root:str
    at:int
    size:int
    mode:str
    def row(self):return [self.root,self.at,self.size,self.mode]
def phases(functions):
    top=functions[FUNCTIONS[0]];text='\n'.join(line for b in top['blocks'].values() for line in b['instructions'])
    for required in (
        'branch start_shapes_ok header(start_request,start_ledger,start_work) invalid()',
        'branch header_valid stage(header_request,header_ledger,header_work) invalid()',
        'branch normal_ok format(normal_ledger,normal_work) refused(normal_status)',
        'branch format_ok commit(format_ledger,format_work) refused(format_status)',
        'normal_ok:bool = compare.eq(normal_status,normal_zero)',
        'format_ok:bool = compare.eq(format_status,format_zero)',
        'normal_zero:u64 = const() {"value":0}',
        'format_zero:u64 = const() {"value":0}',
        'commit_success:u64 = const() {"value":0}',
        'normal_status_written:u32 = call(normal_work,normal_status_at,normal_status) {"function":"wic_write64"}'):
        assert required in text,required
    assert text.index('normal_status:u64 = call(')<text.index('normal_status_written:u32 = call(')<text.index('branch normal_ok format(')
    assert top['blocks']['commit']['instructions'][-1]=='  ret(commit_success)'
    assert top['blocks']['refused']['instructions']==['  ret(refused_status)']
    consts={row[0]:row[4]['value'] for line in top['blocks']['start']['instructions'] if (row:=assignment(line)) and row[2]=='const'}
    assert all(consts[k]==v for k,v in {'start_request_wanted':96,'start_ledger_wanted':128,'start_work_wanted':1088}.items())
    for stem in ('start_request','start_ledger','start_work'):assert f'{stem}_ok:bool = compare.eq({stem}_bytes,{stem}_wanted)' in text
    header='\n'.join(functions['wic_request_valid']['blocks']['start']['instructions'])
    for required in ('header_uid_max:u64 = const() {"value":4294967295}',
        'header_uid_ok:bool = compare.le(header_uid,header_uid_max)',
        'header_version_ok:bool = compare.eq(header_version,header_one)',
        'header_reserved0_ok:bool = compare.eq(header_reserved0,header_zero)',
        'header_reserved1_ok:bool = compare.eq(header_reserved1,header_zero)',
        'header_valid:bool = bool.and(header_identity_ok,header_reserved_ok)'):assert required in header
    calls=[];borrows=[]
    def block(function,b,roots):
        values=dict(roots);active={}
        for line in b['instructions']:
            ended=re.fullmatch(r'  _ = loan.end\((\w+)\)',line)
            if ended:del active[ended[1]];continue
            parsed=assignment(line)
            if not parsed:continue
            name,kind,op,args,attrs=parsed
            if op=='const':values[name]=attrs['value'];continue
            if op in ('borrow.read_range','borrow.mut_range'):
                original,at,size=values[args[0]],values[args[1]],values[args[2]]
                assert isinstance(original,Region) and type(at) is int and type(size) is int and 0<=at and size>0 and at+size<=original.size
                view=Region(original.root,original.at+at,size,'mut' if op=='borrow.mut_range' else 'read')
                for other in active.values():
                    if other.root==view.root and 'mut' in (other.mode,view.mode):assert max(other.at,view.at)>=min(other.at+other.size,view.at+view.size)
                values[name]=view;active[name]=view;borrows.append(dict(function=function,block=b['name'],loan=name,region=view.row()))
            elif op=='call':
                callee=attrs['function'];actual=[values.get(a,('value',a)) for a in args]
                for arg,value in zip(args,actual):
                    if isinstance(value,Region) and arg not in active:
                        for loan in active.values():
                            if value.root==loan.root:assert max(value.at,loan.at)>=min(value.at+value.size,loan.at+loan.size)
                calls.append(dict(function=function,block=b['name'],callee=callee,args=[v.row() if isinstance(v,Region) else v for v in actual]))
                if callee=='wic_copy':assert len(actual)==2 and all(isinstance(v,Region) for v in actual) and actual[0].size==actual[1].size and actual[0].mode=='read' and actual[1].mode=='mut' and actual[0].size in (4,8,120,128)
                elif callee in ('wic_read64','wic_write64'):
                    assert isinstance(actual[0],Region) and type(actual[1]) is int and 0<=actual[1] and actual[1]+8<=actual[0].size
                    assert actual[0].mode==('read' if callee=='wic_read64' else 'mut')
                elif callee in functions:
                    child=functions[callee];assert len(child['blocks'])==1
                    block(callee,child['blocks']['start'],{n:v for (n,_),v in zip(child['params'],actual)})
                values[name]=('result',callee)
        assert not active
    request=Region('request',0,96,'read');ledger=Region('ledger',0,128,'mut');work=Region('work',0,1088,'mut')
    roots={'start':dict(start_request=request,start_ledger=ledger,start_work=work),
        'header':dict(header_request=request,header_ledger=ledger,header_work=work),
        'stage':dict(stage_request=request,stage_ledger=ledger,stage_work=work),
        'normal':dict(normal_request=request,normal_ledger=ledger,normal_work=work),
        'format':dict(format_ledger=ledger,format_work=work),'commit':dict(commit_ledger=ledger,commit_work=work),'refused':{},'invalid':{}}
    for name,b in top['blocks'].items():block(top['name'],b,roots[name])
    native=[x for x in calls if x['callee'] in IMPORTS]
    assert native==[dict(function=top['name'],block='normal',callee='native_task_waitid_normal_step',args=[['request',0,64,'read'],['work',256,128,'mut'],['work',384,544,'mut']]),dict(function=top['name'],block='format',callee='native_task_waitid_siginfo_normal',args=[['work',928,32,'read'],['work',384,128,'read'],['work',960,128,'mut']])]
    before=[x['args'] for x in calls if x['function']=='wic_stage' and x['callee']=='wic_copy']
    assert before==[[['ledger',0,128,'read'],['work',256,128,'mut']],[['work',128,128,'read'],['work',960,128,'mut']]]
    writes=[x['args'] for x in calls if x['callee']=='wic_write64']
    assert [x[1] for x in writes]==[928,936,944,952,936] and all(x[0]==['work',0,1088,'mut'] for x in writes)
    assert writes[-1][2]==('result','native_task_waitid_normal_step')
    assert [x['args'][1] for x in calls if x['function']=='wic_request_valid' and x['callee']=='wic_read64']==[64,72,80,88]
    assert [x['args'][1] for x in calls if x['function']=='wic_stage' and x['callee']=='wic_read64']==[72]
    publish=[x['args'] for x in calls if x['function']=='wic_publish' and x['callee']=='wic_copy']
    wanted=[[['work',392,120,'read'],['work',8,120,'mut']]]
    wanted.extend([[['work',960+at,4,'read'],['work',128+at,4,'mut']] for at in (0,4,8,16,20,24)])
    wanted.extend([[['work',256,128,'read'],['ledger',0,128,'mut']],[['work',384,8,'read'],['work',0,8,'mut']]])
    assert publish==wanted
    footprint={byte for _,destination in publish if destination[0]=='work' for byte in range(destination[1],destination[1]+destination[2])}
    assert footprint==set(range(128))|set(range(128,140))|set(range(144,156))
    assert set(range(128,256))-footprint==set(range(140,144))|set(range(156,256))
    assert len([x for x in calls if x['callee']=='wic_publish'])==1
    assert not any(x.startswith(('  branch ','  jump ')) for x in functions['wic_publish']['blocks']['start']['instructions'])
    return dict(borrow_regions=borrows,calls=calls,public_copy_order=publish,public_mutated_bytes=len(footprint),siginfo_preserved_bytes=104,
        normal_nonzero_preserved=dict(live_ledger=128,public_workspace=256,request=96),source_only=True)
def inspect(text):
    functions=parse(text);return functions,type_check(functions),phases(functions)
source=SOURCE.read_text();functions,typing,intervals=inspect(source)
copy=source.split('fn wic_copy(',1)[1]
for required in ('start_length_usize:usize = buffer.len(start_source)',
    'start_length:u64 = int.cast(start_length_usize) {"mode":"wrap"}',
    'start_index:u64 = const() {"value":0}','loop_more:bool = compare.lt(loop_index,loop_length)',
    'byte_at:usize = int.cast(byte_index) {"mode":"wrap"}',
    'byte_value:u8 = buffer.load(byte_source,byte_at)','_ = buffer.store(byte_destination,byte_at,byte_value)',
    'byte_one:u64 = const() {"value":1}','byte_next:u64 = int.add.wrap(byte_index,byte_one)'):assert required in copy
original=Path('/workspace/scratch/284970d60e09/wait-family-100/caller-sources/src/task_waitid_normal_step.hepta').read_text()
for old,new in (('wid_step_read','wic_read64'),('wid_step_write','wic_write64')):
    prior=re.search(r'^fn '+old+r'\(.*?^end\n',original,re.M|re.S).group(0)
    actual=re.search(r'^fn '+new+r'\(.*?^end\n',source,re.M|re.S).group(0)
    assert actual.replace('fn '+new+'(','fn '+old+'(',1)==prior
controls=[]
def reject(name,before,after):
    assert source.count(before)==1
    candidate=source.replace(before,after,1)
    try:inspect(candidate)
    except (AssertionError,KeyError,ValueError):controls.append(dict(name=name,rejected=True,source_sha256=hashlib.sha256(candidate.encode()).hexdigest()));return
    raise AssertionError('Undetected source control '+name)
reject('direct_live_ledger_consume','call(normal_raw,normal_staged_ledger,normal_staged_work) {"function":"native_task_waitid_normal_step"}','call(normal_raw,normal_ledger,normal_staged_work) {"function":"native_task_waitid_normal_step"}')
reject('private_ledger_replaced_by_public_prefix','normal_staged_ledger_at:usize = const() {"value":256}','normal_staged_ledger_at:usize = const() {"value":0}')
reject('fabricated_producer_status','call(normal_work,normal_status_at,normal_status) {"function":"wic_write64"}','call(normal_work,normal_status_at,normal_status_at) {"function":"wic_write64"}')
reject('producer_failure_gate_bypass','normal_ok:bool = compare.eq(normal_status,normal_zero)','normal_ok:bool = compare.eq(normal_zero,normal_zero)')
reject('old_public_result_substitution','format_result_at:usize = const() {"value":384}','format_result_at:usize = const() {"value":0}')
reject('formatter_writes_public_output_before_commit','format_siginfo_at:usize = const() {"value":960}','format_siginfo_at:usize = const() {"value":128}')
reject('formatter_failure_gate_bypass','format_ok:bool = compare.eq(format_status,format_zero)','format_ok:bool = compare.eq(format_zero,format_zero)')
reject('public_siginfo_padding_overwrite','publish_pid_destination_at:usize = const() {"value":144}','publish_pid_destination_at:usize = const() {"value":140}')
reject('return_error_after_commit','commit_success:u64 = const() {"value":0}','commit_success:u64 = const() {"value":1}')
reject('wrong_UID_source_word','stage_uid_at:u64 = const() {"value":72}','stage_uid_at:u64 = const() {"value":64}')
reject('UID_high_bits_accepted','header_uid_ok:bool = compare.le(header_uid,header_uid_max)','header_uid_ok:bool = compare.le(header_zero,header_uid_max)')
reject('shape_off_by_one','start_work_wanted:usize = const() {"value":1088}','start_work_wanted:usize = const() {"value":1087}')
reject('loan_not_ended','  _ = loan.end(normal_staged_work)\n','')
abi=json.loads(ABI.read_bytes())
assert abi['source_sha256']==hashlib.sha256(SOURCE.read_bytes()).hexdigest() and abi['functions']==FUNCTIONS and abi['blocks']==23
assert abi['exports'][0]['root_bytes']==[96,128,1088] and abi['exports'][0]['register_words']==6
assert abi['graph']['expected_abi_records']==15 and abi['graph']['expected_metadata_bytes']==992+1632+352+1632+352==4960
assert abi['scope']['full_linux_acceptance']=='HOLD'
files={}
for path,row in PACKET['files'].items():
    actual=identity((ROOT/path).read_bytes());assert actual=={k:row[k] for k in ('bytes','sha256','git_blob')};files[path]=actual
ast.parse(AUTHOR.read_text());compile(AUTHOR.read_text(),str(AUTHOR),'exec')
commands=[]
for args,wanted in (([sys.executable,'-I','-S','-B',str(AUTHOR),'--check',str(SOURCE)],0),([sys.executable,'-I','-S','-B','-O',str(AUTHOR),'--check',str(SOURCE)],1)):
    result=subprocess.run(args,capture_output=True,text=True,check=False)
    commands.append(dict(argv=args,exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr));assert result.returncode==wanted
assert 'unoptimized Python' in commands[1]['stderr']
providers={}
for key,row in PACKET['provider_pins'].items():
    base=Path('/workspace/scratch/284970d60e09/wait-family-100/caller-sources' if key.startswith('normal') else '/workspace/scratch/284970d60e09/wait-family-100/publication105/files')
    actual=identity((base/row['path']).read_bytes());assert actual=={k:row[k] for k in ('bytes','sha256','git_blob')};providers[key]=dict(path=str(base/row['path']),**actual,unchanged=True)
report=dict(schema='heptakernel.waitid-normal-siginfo-composition-source-recheck-recovery108.v1',status='SOURCE_CHECK_PASS',
    qualification='SOURCE_ONLY_NOT_COMPILED',files=files,syntax_and_types=typing,phase_and_intervals=intervals,
    helper_bounds=dict(copy_lengths=[4,8,120,128],maximum_loop_increment=128,byte_helper_originals_equal_except_function_names=True),
    source_contract_controls=controls,source_contract_controls_rejected=len(controls),provider_inputs=providers,commands=commands,
    prior_original_report=dict(status='HISTORICAL_ORIGINAL_BYTES_LOST_DURING_ENVIRONMENT_REBUILD',bytes=24630,
        sha256='371bf904e4947a4dc04d221484ed54aa4aa8bc43ea3b6afd57fa92b6bcb3a183',not_recreated_as_original=True),
    actual_counts=dict(Python_author_AST=1,Python_author_compile_source=1,author_check=1,author_optimized_mode_refusal=1,
        HIA_source_static_inspections=14,project_module_imports=0,HIA_compiler=0,C_compiler=0,HIA_interpreter=0,native_entries=0,Linux_wait=0,h=0,Git_API=0,guest=0),
    limitations=['The narrow source analyzer is not the released verifier/compiler.','No native object, stack, execution or Linux qualification is granted.','Owned stable disjoint roots and serialized ledger ownership are required; no concurrent atomicity or hard-fault rollback.'],full_linux_acceptance='HOLD')
target=BASE/'source-check-recovery108-report.json';target.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],syntax_and_types=typing,controls_rejected=len(controls),report=identity(target.read_bytes()),path=str(target),actual_counts=report['actual_counts']),sort_keys=True))
