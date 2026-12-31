#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay saved fs-mask evidence with bytes and integer arithmetic only.

This standalone reader imports no project modules, loads no native library,
starts no child process, and invokes no target function or Linux syscall.
It also supports relocated copies of the complete original build/host trees.
"""
from __future__ import annotations
import argparse
from collections import Counter
import copy
import gzip
import hashlib
import json
from pathlib import Path
import stat
import struct

ROLES=('request','owner','output')
SIZES=(64,64,16)
MAX=(1<<64)-1
MAGIC=3544415702255487304
EXPORT='native_fs_umask_owner_exchange_v1'
PINS={
 'src/disk_init_brk_plan.hepta':(23253,'009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29'),
 'compatibility/disk-init-brk-plan-abi.json':(8553,'22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1'),
 'src/fs_umask_owner_v1.hepta':(11849,'83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c'),
 'compatibility/native-fs-umask-owner-v1-abi.json':(21535,'73eb0fcba626075b1f91eecbd2efe8443cb276d127d101f22a4fc2bb9ffd0aef'),
 'docs/native-fs-umask-owner-v1.md':(13232,'69b5dc83f3fbfede4b396590d05196e1fa95fe3efb8fa2c8f3983e503f1fa6a3'),
 'tools/author_fs_umask_owner_v1.py':(24527,'61f3f8c95fbc64db0bd38010db665acb611119e2d0a675a54e536a9ce53f60c6'),
 'tests/fs_umask_owner_v1_reference.py':(7776,'1bd6d725b7322e25b0868c2531d7b4eaa4337e0c58735227096a4554b4f35f40'),
 'tests/fs_umask_owner_v1_cases.json':(64288,'bd0b4b4ce9f52e9cf84d8129c75fb66c4325f9e58a478796c28a1f10d55c0932'),
 'tests/fs_umask_owner_v1_build_support.py':(12367,'bd9b741a87a8e6cd6f347547e782d37cabc8a78734c657147175f827de7094ea'),
 'tests/test_fs_umask_owner_v1.py':(17179,'0df6784d1328938fdca77206edfe1620a094e63feac694166b94ac17f8fc4424'),
 'compatibility/disk-init-boot-stack-abi.json':(2251,'a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972'),
}
EDITS={
 'mask-eight-bits':(b'permission_bits:u64 = const() {"value":511}',b'permission_bits:u64 = const() {"value":255}'),
 'ignore-context':(b'context_matches:bool = compare.eq(binding_context,expected_context)',b'context_matches:bool = compare.eq(binding_context,binding_context)'),
 'ignore-revision':(b'revision_matches:bool = compare.eq(binding_revision,expected_revision)',b'revision_matches:bool = compare.eq(binding_revision,binding_revision)'),
 'revision-step-two':(b'revision_one:u64 = const() {"value":1}',b'revision_one:u64 = const() {"value":2}'),
 'return-new-mask':(b'old_result_store:u32 = call(publish_output,publish_old_at,publish_old)',b'old_result_store:u32 = call(publish_output,publish_old_at,publish_mask)'),
 'always-change-revision':(b'unchanged_mask:bool = compare.eq(normalized_mask,mask_old)',b'unchanged_mask:bool = compare.ne(normalized_mask,normalized_mask)'),
}


class ReplayError(ValueError): pass
class ModelDomainError(ValueError): pass
def require(value,message):
    if not value: raise ReplayError(message)
def digest(raw): return hashlib.sha256(raw).hexdigest()
def numeric(value): return type(value) is int and 0<=value<=MAX
def pairs(rows):
    result={}
    for k,v in rows:
        require(k not in result,'duplicate JSON key: '+k); result[k]=v
    return result
def loads(raw):
    def constant(value): raise ReplayError('non-finite JSON value: '+value)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
def decode(value):
    if isinstance(value,dict):
        if set(value)=={'hex'}:
            raw=bytes.fromhex(value['hex']); require(raw.hex()==value['hex'],'noncanonical hex'); return raw
        return {k:decode(v) for k,v in value.items()}
    if isinstance(value,list): return [decode(v) for v in value]
    return value
def encode(value):
    if isinstance(value,bytes): return {'hex':value.hex()}
    if isinstance(value,(tuple,list)): return [encode(v) for v in value]
    if isinstance(value,dict): return {k:encode(v) for k,v in value.items()}
    return value
def pack(words): return b''.join(int(v).to_bytes(8,'little') for v in words)
def word(raw,at): return int.from_bytes(raw[at:at+8],'little')
def put(raw,at,value):
    result=bytearray(raw); result[at:at+8]=value.to_bytes(8,'little'); return bytes(result)


def source_pin(relative,raw):
    require((len(raw),digest(raw))==PINS[relative],'immutable source differs: '+relative)


def needed(raw,size,role):
    if type(raw) is not bytes or len(raw)!=size: raise ModelDomainError(role+' needs a complete admitted snapshot')
    return raw


def oracle(before,lengths=SIZES,variant='correct'):
    """Independent ordinary-value equations; no HIA or reference execution."""
    request,owner,output=before
    require(len(lengths)==3 and all(numeric(x) for x in lengths),'invalid lengths in saved observation')
    def result(code,decision,normal=None,old=None,revision=None,after=None):
        values=before if after is None else after
        return dict(schema='heptakernel.fs-umask-owner-v1.value-result.v1',kind='PRIVATE_RETURN',
            private_status_u64=code,decision=decision,normalized_mask_u64=normal,linux_old_mask_u64=old,
            resulting_private_revision_u64=revision,request_after=values[0],owner_after=values[1],
            output_after=values[2],declared_lengths_u64=list(lengths),
            interpretation='ordinary supplied values; no native observation')
    if tuple(lengths)!=SIZES: return result(MAX-21,'shape')
    needed(request,64,'request')
    if word(request,0)!=1 or word(request,48)!=0 or word(request,56)!=0: return result(MAX-21,'format')
    if word(request,8)!=95: return result(MAX-37,'number')
    needed(owner,64,'owner')
    magic,version,context,incarnation,revision,old=(word(owner,i) for i in range(0,48,8))
    if magic!=MAGIC or version!=1 or not context or not incarnation or not revision or old>511:
        return result(MAX-4,'owner')
    if ((variant!='ignore-context' and word(request,16)!=context) or word(request,24)!=incarnation
            or (variant!='ignore-revision' and word(request,32)!=revision)):
        return result(MAX-10,'binding')
    normal=word(request,40)&(255 if variant=='mask-eight-bits' else 511)
    if normal==old and variant!='always-change-revision':
        needed(output,16,'output')
        return result(0,'unchanged',normal,old,revision,(request,owner,pack((old,revision))))
    if revision==MAX: return result(MAX-74,'revision-exhausted',normal)
    needed(output,16,'output')
    new_revision=(revision+(2 if variant=='revision-step-two' else 1))&MAX
    changed=owner[:32]+pack((new_revision,normal))+owner[48:]
    published=pack((normal if variant=='return-new-mask' else old,new_revision))
    return result(0,'changed',normal,old,new_revision,(request,changed,published))


def target_result(result):
    return dict(status=result['private_status_u64'],decision=result['decision'],
                after=[result[r+'_after'] for r in ROLES])


def fixture_cases(fixture):
    seed=fixture['seed']; cases=[]
    for group in fixture['groups']:
        for row in group['rows']:
            case_id,changes,template,reason,status,observed=row
            require(status=='UNEXECUTED' and observed is None,'historical case was modified')
            before=[pack(seed['request_words_u64_le']),pack(seed['owner_words_u64_le']),bytes.fromhex(seed['output_hex'])]
            lengths=list(map(int,changes.get('lengths_u64',seed['lengths_u64'])))
            for i,role in enumerate(ROLES):
                for at,value in changes.get(role+'_words',[]): before[i]=put(before[i],at,int(value))
                if role in changes.get('snapshot_prefix_bytes',{}): before[i]=before[i][:changes['snapshot_prefix_bytes'][role]]
                if role in changes.get('omitted_snapshots',[]): before[i]=None
            data=fixture['expected_templates'][template]
            require(data['status']=='UNEXECUTED' and data['observed'] is None,'historical expectation was modified')
            expected={k:v for k,v in data.items() if k not in ('status','observed')}
            if expected['kind']=='PRIVATE_RETURN':
                for key in ('private_status_u64','normalized_mask_u64','linux_old_mask_u64','resulting_private_revision_u64'):
                    expected[key]=None if expected[key] is None else int(expected[key])
                for i,role in enumerate(ROLES):
                    recipe=expected[role+'_after']
                    if recipe['kind']=='SAME_AS_INPUT': value=before[i]
                    elif recipe['kind']=='LITERAL_U64_LE': value=pack(recipe['words'])
                    else:
                        require(recipe['kind']=='INPUT_WITH_LITERAL_U64_WRITES','unknown literal recipe'); value=before[i]
                        for at,literal in recipe['writes']: value=put(value,at,int(literal))
                    expected[role+'_after']=value
            cases.append(dict(id=case_id,group=group['id'],before=before,lengths=lengths,expected=expected))
    require(len(cases)==107 and len({c['id'] for c in cases})==107,'literal case inventory')
    return cases

def same(actual,expected,label):
    """Compare JSON-shaped values without treating bool as an integer."""
    def key(value): return json.dumps(encode(value),sort_keys=True,separators=(',',':'),allow_nan=False)
    require(key(actual)==key(expected),label)


def check_literal_model(saved,cases):
    require(len(saved['rows'])==107,'literal model row count')
    kinds=Counter()
    for row,case in zip(saved['rows'],cases,strict=True):
        try: expected=oracle(case['before'],case['lengths'])
        except ModelDomainError as error:
            expected=dict(kind='MODEL_DOMAIN_ERROR',exception='ModelDomainError',message=str(error))
            same(dict(**expected,private_status_u64=None,linux_old_mask_u64=None),case['expected'],
                 'literal domain expectation '+case['id'])
        else:
            same({k:expected[k] for k in case['expected']},case['expected'],'literal ordinary expectation '+case['id'])
        same(row,dict(id=case['id'],group=case['group'],before=case['before'],lengths=case['lengths'],
                      observed=expected),'saved model observation '+case['id'])
        kinds[expected['kind']]+=1
    summary=dict(status='PASS',cases=107,kinds=dict(kinds))
    same({k:v for k,v in saved.items() if k!='rows'},summary,'literal model summary')
    same(dict(kinds),dict(PRIVATE_RETURN=101,MODEL_DOMAIN_ERROR=6),'literal model outcome totals')
    return summary


def native_cases(cases):
    return [c for c in cases if c['expected']['kind']=='PRIVATE_RETURN' and all(x is not None for x in c['before'])]


def check_literal_native(saved,cases):
    admitted=native_cases(cases); require(len(admitted)==96 and len(saved['rows'])==96,'literal native row count')
    shapes=0
    for row,case in zip(saved['rows'],admitted,strict=True):
        result=target_result(oracle(case['before'],case['lengths']))
        raw_shape=tuple(case['lengths'])!=SIZES; shapes+=raw_shape
        same(row,dict(id=case['id'],before=case['before'],lengths=case['lengths'],raw_shape_probe=raw_shape,
                      **result),'saved native observation '+case['id'])
    omitted=[c['id'] for c in cases if c not in admitted]
    summary=dict(calls=96,raw_shape_calls=shapes,omitted_mathematical_cases=omitted)
    same({k:v for k,v in saved.items() if k!='rows'},summary,'literal native summary')
    require(shapes==22 and len(omitted)==11,'literal native shape/omission inventory')
    return summary


def seed_values(fixture):
    seed=fixture['seed']
    return [pack(seed['request_words_u64_le']),pack(seed['owner_words_u64_le']),bytes.fromhex(seed['output_hex'])]


def check_retained(saved,fixture):
    state=seed_values(fixture)
    actions=[('A-change',1,0),('B-stale',1,511),('B-retry',2,511),('A-stale',2,18),
             ('A-current',3,18),('B-same',4,(1<<32)+18),('B-change',4,511),('A-same',5,MAX),('A-zero',5,0),
             ('C-to-max',MAX-1,511),('C-max-same',MAX,MAX),('C-max-change',MAX,0),('C-stale',MAX-1,0)]
    require(len(saved['rows'])==13,'retained row count')
    decisions=Counter()
    for index,(row,(label,revision,raw)) in enumerate(zip(saved['rows'],actions,strict=True)):
        if index==9:
            state[1]=pack((MAGIC,1,(1<<63)+17,MAX,MAX-1,18,0x0102030405060708,MAX))
            state[0]=pack((1,95,(1<<63)+17,MAX,MAX-1,511,0,0))
        before=[put(put(state[0],32,revision),40,raw),state[1],state[2]]
        same(row['before'],before,'retained preceding state '+label)
        expected=target_result(oracle(before))
        same(row,dict(label=label,before=before,**expected),'retained transition '+label)
        state=expected['after']; decisions[expected['decision']]+=1
    same({k:v for k,v in saved.items() if k!='rows'},
         dict(calls=13,retained_allocations=True,caller_initializations=2),'retained summary')
    return dict(calls=13,caller_initializations=2,decisions=dict(decisions),final_state=state)


BOUNDARIES=[1<<31,(1<<31)+511,(1<<32)-1,1<<32,(1<<32)+18,1<<63,(1<<63)+511,
            MAX,MAX-1,MAX-511,MAX-512,0,18,511]


def check_linux_row(row,index,state,previous_linux):
    raw=index if index<65536 else BOUNDARIES[index-65536]
    before=[put(put(state[0],32,word(state[1],32)),40,raw),state[1],state[2]]
    same(row['before'],before,'Linux trace preceding state '+str(index))
    expected=target_result(oracle(before))
    require(expected['status']==0 and word(expected['after'][2],0)==previous_linux,'independent Linux/HIA old-mask disagreement')
    same(row,dict(id=index,raw_u64=raw,linux_old=previous_linux,before=before,native=expected),
         'Linux trace observation '+str(index))
    return expected['after'],raw&511,expected['decision']


def check_linux_trace(path,metadata,fixture):
    state=seed_values(fixture); previous_linux=18; decisions=Counter(); count=0; sample=None
    with gzip.open(path,'rb') as stream:
        while raw:=stream.readline(8193):
            require(len(raw)<=8192 and raw.endswith(b'\n'),'overlong or incomplete Linux evidence row')
            require(count<65550,'extra Linux evidence row')
            row=decode(loads(raw))
            if count==17: sample=(copy.deepcopy(row),copy.deepcopy(state),previous_linux)
            state,previous_linux,decision=check_linux_row(row,count,state,previous_linux)
            decisions[decision]+=1; count+=1
    require(count==65550,'missing Linux evidence rows')
    expected=dict(hia_calls=count,linux_calls=count,setup_restore_calls=2,decisions=dict(decisions),
                  retained_state=True,complete_low16=True,original_host_umask_restored=True,
                  host_kernel=metadata['host_kernel'],pinned_linux_source_reexecuted=False)
    same({k:v for k,v in metadata.items() if k!='evidence'},expected,'Linux trace summary')
    same(dict(decisions),dict(changed=65548,unchanged=2),'Linux changed/unchanged totals')
    require(type(metadata['host_kernel']) is str and bool(metadata['host_kernel']),'missing original host kernel')
    return dict(rows=count,decisions=dict(decisions),final_state=state,last_linux_mask=previous_linux),sample


def check_protected(saved,cases):
    groups={'request_format','syscall_number','owner_canonical','binding_full_width','mask_int32','revision_edges'}
    selected=[c for c in native_cases(cases) if c['group'] in groups]
    expected=[dict(id=c['id'],placement=side,wait_status=0) for side in ('start','end') for c in selected]
    raw=[dict(lengths=list(lengths),wait_status=0) for lengths in
         ((0,0,0),(MAX,64,16),(64,(1<<32)+64,16),(64,64,(1<<63)+16))]
    require(len(expected)==118,'protected fixture inventory')
    same(saved,dict(allocated_calls=118,raw_shape_calls=4,allocated_rows=expected,raw_rows=raw),
         'protected child completion metadata')
    return dict(allocated_calls=118,raw_shape_calls=4,metadata_only=True)


def check_negative(saved,cases,build):
    candidates=[c for c in native_cases(cases) if tuple(c['lengths'])==SIZES]
    require(len(candidates)==74,'negative candidate inventory')
    expected_rows=[]
    for name in sorted(EDITS):
        detected=None
        for count,case in enumerate(candidates,1):
            wrong=target_result(oracle(case['before'],variant=name))
            right=target_result(oracle(case['before']))
            observed=[wrong['status'],wrong['after']]; expected=[right['status'],right['after']]
            if observed!=expected:
                detected=dict(case=case['id'],before=case['before'],observed=observed,expected=expected); break
        require(detected is not None,'independent undetected variant '+name)
        expected_rows.append(dict(name=name,calls=count,detected=detected,library=build['modules'][name]['library']))
    expected=dict(modules=6,calls=sum(r['calls'] for r in expected_rows),rows=expected_rows)
    same(saved,expected,'compiled negative-control observations and stopping counts')
    require(expected['calls']==196,'negative-control total')
    return dict(modules=6,calls=196,first_differences=[dict(name=r['name'],case=r['detected']['case'],calls=r['calls']) for r in expected_rows])


def check_counts(host,model,literal,retained,protected,negative,linux):
    same({k:v for k,v in host['literal_model'].items() if k!='evidence'},
         {k:model[k] for k in ('cases','kinds')},'host literal-model totals')
    for label,expected in (('literal_native',dict(calls=literal['calls'],raw_shape_calls=literal['raw_shape_calls'])),
            ('retained',dict(calls=retained['calls'])),
            ('protected',dict(allocated_calls=protected['allocated_calls'],raw_shape_calls=protected['raw_shape_calls'])),
            ('negative_controls',dict(calls=negative['calls'],modules=negative['modules']))):
        same({k:v for k,v in host[label].items() if k!='evidence'},expected,'host '+label+' totals')
    total=literal['calls']+retained['calls']+protected['allocated_calls']+protected['raw_shape_calls']+linux['rows']
    same(host['native_hia_calls'],total,'host correct native call total')
    same(host['incorrect_hia_calls'],negative['calls'],'host incorrect native call total')
    same(host['actual_linux_calls'],linux['rows']+2,'host actual Linux call total')
    require(total==65781,'correct native fixed campaign total')
    return dict(native_hia_calls=total,incorrect_hia_calls=negative['calls'],actual_linux_calls=linux['rows']+2)

BUILD_PIN=(116253,'055fc6bb4af34e627a42ba4e7e74cc1f6b1d6f7b07585f1497af16d095141795')
HOST_PIN=(3480,'3f10492532fb5552b1e90f4d0fc84ccbd833f685becc192313cdf6df1f3c8c42')


def check_digest(raw,expected,label):
    require((len(raw),digest(raw))==expected,'byte identity differs: '+label)


class Evidence:
    """Read only regular saved files; recorded paths cannot escape a remap."""
    def __init__(self,build_path,host_path):
        self.build_path=build_path.resolve(strict=True); self.host_path=host_path.resolve(strict=True)
        self.checked={}
        self.build_raw=self.read(self.build_path); self.host_raw=self.read(self.host_path)
        check_digest(self.build_raw,BUILD_PIN,'original build report')
        check_digest(self.host_raw,HOST_PIN,'original host report')
        self.build=loads(self.build_raw); self.host=loads(self.host_raw)
        self.original_build=Path(self.build['output'])
        require(self.original_build.is_absolute(),'build output path is not absolute')

    def read(self,path,identity=None):
        path=Path(path)
        require(stat.S_ISREG(path.lstat().st_mode),'not a regular evidence file: '+str(path))
        raw=path.read_bytes()
        if identity is not None:
            require(set(identity)=={'path','bytes','sha256'},'invalid identity fields')
            require(numeric(identity['bytes']) and type(identity['sha256']) is str,'invalid identity values')
            check_digest(raw,(identity['bytes'],identity['sha256']),str(path))
        observed=dict(path=str(path.resolve()),bytes=len(raw),sha256=digest(raw))
        if observed['path'] in self.checked: same(self.checked[observed['path']],observed,'evidence changed during replay')
        self.checked[observed['path']]=observed
        return raw

    @staticmethod
    def relative(path,root):
        path=Path(path); root=Path(root)
        require(path.is_absolute() and '..' not in path.parts,'invalid recorded absolute path')
        require(path.is_relative_to(root),'recorded path leaves root: '+str(path))
        return path.relative_to(root)

    @staticmethod
    def child(root,relative):
        require(not relative.is_absolute() and '..' not in relative.parts,'invalid artifact relative path')
        root=root.resolve(strict=True); path=root/relative
        require(path.resolve(strict=True).is_relative_to(root),'artifact symlink leaves root')
        return path

    def build_file(self,identity):
        relative=self.relative(identity['path'],self.original_build)
        return self.read(self.child(self.build_path.parent,relative),identity)

    def host_file(self,key,filename):
        identity=self.host[key]['evidence']
        require(identity['path']==str(self.original_build.parent/'host'/filename),'host artifact path mismatch')
        path=self.child(self.host_path.parent,Path(filename))
        raw=self.read(path,identity)
        return path,raw

    def unchanged(self):
        for row in list(self.checked.values()): self.read(row['path'],row)

def static_elf(raw):
    """Small bounds-checked ELF64 reader; never maps executable memory."""
    require(len(raw)>=64 and raw[:7]==b'\x7fELF\x02\x01\x01','not ELF64 LE')
    def unpack(fmt,at):
        require(0<=at and at+struct.calcsize(fmt)<=len(raw),'ELF structure bounds')
        return struct.unpack_from(fmt,raw,at)
    kind,machine=unpack('<HH',16); require(kind in (1,3) and machine==62,'ELF kind/machine')
    offset=unpack('<Q',40)[0]; entry,count,names=unpack('<HHH',58)
    require(entry==64 and 0<count<4096 and names<count and offset+count*entry<=len(raw),'ELF section table')
    records=[]
    for index in range(count):
        values=unpack('<IIQQQQIIQQ',offset+index*entry)
        row=dict(zip(('name','type','flags','address','offset','size','link','info','alignment','entry_size'),values))
        row['index']=index
        if row['type']!=8:
            require(row['offset']+row['size']<=len(raw),'ELF section bounds')
            row['data']=raw[row['offset']:row['offset']+row['size']]
        else: row['data']=b''
        records.append(row)
    def string(table,at):
        require(0<=at<len(table),'ELF string offset'); end=table.find(b'\0',at)
        require(end>=at,'ELF unterminated string'); return table[at:end].decode('ascii')
    strings=records[names]['data']; sections={}
    for row in records:
        name=string(strings,row['name']); require(name not in sections,'duplicate ELF section')
        sections[name]=row
    symbols={}
    require('.symtab' in sections,'missing complete ELF symbol table')
    table=sections['.symtab']; require(table['entry_size']==24 and table['size']%24==0,'ELF symbol size')
    require(table['link']<count,'ELF symbol string link'); names=records[table['link']]['data']
    for at in range(0,table['size'],24):
        name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',table['data'],at)
        label=string(names,name)
        if label:
            require(label not in symbols,'duplicate ELF symbol')
            symbols[label]=dict(info=info,section=section,value=value,size=size,index=at//24)
    return dict(kind=kind,sections=sections,symbols=symbols)


def check_object_and_link(object_raw,library_raw,module):
    original=static_elf(object_raw); linked=static_elf(library_raw)
    require(original['kind']==1 and linked['kind']==3,'object/shared ELF types')
    section=original['sections']['.text']; text=section['data']; export=original['symbols'][EXPORT]
    public={name for name,row in original['symbols'].items() if row['info']==18 and row['section']==section['index']}
    require(public=={EXPORT} and 0<=export['value']<export['value']+export['size']<=len(text),'object export range')
    require(all(s['size']==0 for s in original['sections'].values() if s['type'] in (4,9)),'unexpected object relocation')
    record=original['sections']['.hia.abi']; data=record['data']
    same((record['type'],record['flags'],record['alignment'],record['size']),(1,0,8,352),'object ABI section')
    require(data[:8]==b'HIALVW01' and struct.unpack_from('<QQQ',data,8)==(1,1,320),'object ABI header')
    kind,length,arity,result,effects=struct.unpack_from('<QQQQQ',data,32)
    require(arity==3 and length==len(EXPORT),'object ABI shape')
    parameters=list(struct.unpack_from('<QQQ',data,72))
    symbol,calls,contract=struct.unpack_from('<QQQ',data,328)
    abi=dict(kind=kind,name=data[200:200+length].decode('ascii'),parameters=parameters,result=result,effects=effects,
             register_words=sum(2 if p in (6,7) else 1 for p in parameters),symbol=symbol,calls=calls,contract=contract)
    wanted=dict(kind=2,name=EXPORT,parameters=[6,7,7],result=1,effects=14,register_words=6,symbol=export['index'],calls=0,contract=1)
    same(abi,wanted,'object ABI fields'); same(module['caller']['abi'],[abi],'saved object ABI')
    final_export=linked['symbols'][EXPORT]; base=final_export['value']-export['value']
    final=linked['sections']['.text']; delta=base-final['address']
    require(0<=delta and delta+len(text)<=len(final['data']),'linked text range')
    require(final['data'][delta:delta+len(text)]==text,'complete linked original text differs')
    require(linked['sections']['.hia.abi']['data']==data,'linked ABI bytes differ')
    expected=dict(object_sha256=digest(object_raw),text_base=base,text_bytes=len(text),
        original_text_sha256=digest(text),linked_text_sha256=digest(text),export_address=final_export['value'],
        abi_records=[abi],relocation_sites=0,complete_original_object_text_bound=True)
    same(module['text_binding'],expected,'saved complete text binding')
    same(module['caller']['text_bytes'],len(text),'caller text size')
    same(module['caller']['text_sha256'],digest(text),'caller text hash')
    return dict(text_bytes=len(text),text_sha256=digest(text),export_address=final_export['value'])

def check_build(evidence,toolchain_root):
    build,host=evidence.build,evidence.host
    same((build['schema'],build['status']),('heptakernel.fs-umask-owner-native-build.v1','COMPILED'),'build schema/status')
    same((host['schema'],host['status'],host['mode']),('heptakernel.fs-umask-owner-native.v1','PASS','native'),'host schema/status/mode')
    for name,report in (('build',build),('host',host)):
        same((report['guest_executions'],report['default_runtime_adopted'],report['full_linux_acceptance']),
             (0,False,'HOLD'),name+' qualification boundary')
    same(build['native_subject_calls'],0,'builder target call count')
    same(host['build_report'],dict(path=str(evidence.original_build/'report.json'),bytes=BUILD_PIN[0],sha256=BUILD_PIN[1]),
         'host original build-report binding')
    sources={}; origin=Path(build['binding']['original_source_check']['root'])
    require(len(build['source_inputs'])==175,'frozen source closure count')
    require('tools/replay_fs_umask_owner_v1_saved.py' not in build['source_inputs'],'reader entered frozen native inputs')
    for relative,row in build['source_inputs'].items():
        require(row['path']==str(origin/relative),'source original root mismatch')
        sources[relative]=evidence.read(evidence.child(evidence.build_path.parent/'inputs',Path(relative)),row)
    require(sum(map(len,sources.values()))==2675927,'frozen source closure bytes')
    for relative in PINS: source_pin(relative,sources[relative])
    original=build['binding']['original_source_check']; rows=original['source_inputs']
    same(original['source_inputs_after'],rows,'original source before/after identities')
    require(original['schema']=='heptakernel.fs-umask-owner-v1.source-check.v1' and original['status']=='SOURCE_BOUND','original source-check status')
    require(len(rows)==original['source_input_count']==6 and original['source_bytes']==102949,'original source-check counts')
    require({r['path'] for r in rows}==set(list(PINS)[:6]),'original source-check path inventory')
    for row in rows:
        raw=sources[row['path']]
        blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        same(row,dict(path=row['path'],bytes=len(raw),sha256=digest(raw),git_blob=blob,mode=420),'original immutable Git/source binding')
    for field,relative in [('source','src/fs_umask_owner_v1.hepta'),('abi','compatibility/native-fs-umask-owner-v1-abi.json')]:
        same(build['binding'][field],build['source_inputs'][relative],'build original '+field+' identity')
    for field,relative in [('source_cases','tests/fs_umask_owner_v1_cases.json'),('test_driver','tests/test_fs_umask_owner_v1.py'),
                           ('model','tests/fs_umask_owner_v1_reference.py')]:
        same(host[field],build['source_inputs'][relative],'host frozen '+field+' binding')
    abi=loads(sources['compatibility/native-fs-umask-owner-v1-abi.json']); export=abi['exports'][0]
    same((abi['source_sha256'],abi['profile'],len(abi['exports']),abi['shapes']['exact_lengths']),
         (PINS['src/fs_umask_owner_v1.hepta'][1],'hepta.hia.program.disjoint.v1',1,[64,64,16]),'source ABI identity and shapes')
    same((export['name'],export['parameter_codes'],export['result_code'],export['effect_bits'],export['contract'],export['machine_argument_words']),
         (EXPORT,[6,7,7],1,14,1,6),'source ABI export')
    profile_root=Path(build['compiler_qualification']['directory']).parent
    toolchain_root=profile_root if toolchain_root is None else toolchain_root.resolve(strict=True)
    for name,filename in [('core','native-compiler-rebuilt-2'),('disjoint','compiler-rebuilt-2')]:
        row=build['compilers'][name]
        require(row['path']==str(profile_root/name/filename),'compiler profile identity path')
        evidence.read(evidence.child(toolchain_root,Path(name)/filename),row)
    lock=loads(sources['compatibility/hia-toolchain-lock.json'])
    same(build['compilers']['core']['sha256'],lock['compiler_sha256'],'locked core compiler identity')
    qualification=build['compiler_qualification']
    same(qualification['compiler_sha256'],build['compilers']['disjoint']['sha256'],'qualified disjoint compiler identity')
    require(qualification['native_successor_rebuilds']==3,'disjoint successor rebuild metadata')
    qualification_raw=evidence.read(evidence.child(toolchain_root,Path('disjoint/report.json')))
    same(digest(qualification_raw),qualification['report_sha256'],'disjoint qualification report hash')
    policy=loads(sources['compatibility/disk-init-boot-stack-abi.json'])
    require(set(build['modules'])=={'correct',*EDITS},'compiled module inventory')
    summaries={}; correct=sources['src/fs_umask_owner_v1.hepta']
    for name,module in build['modules'].items():
        expected_source=correct
        if name!='correct':
            old,new=EDITS[name]; require(correct.count(old)==1,'control source edit anchor')
            expected_source=correct.replace(old,new)
        compile_files={filename:evidence.build_file(row) for filename,row in module['compile_files'].items()}
        require(set(compile_files)==set(['fs-umask.hepta','fs-umask.o']+
             [f'fs-umask.compile-{i}.{stream}' for i in range(2) for stream in ('stdout','stderr')]),'compile artifact inventory')
        require(compile_files['fs-umask.hepta']==expected_source,'compiled source variant '+name)
        object_raw=compile_files['fs-umask.o']; caller=module['caller']
        same(caller['path'],module['compile_files']['fs-umask.o']['path'],'caller object path')
        same((caller['source_sha256'],caller['object_sha256'],caller['compiler_sha256'],caller['empty_PATH_identical_compiles']),
             (digest(expected_source),digest(object_raw),build['compilers']['disjoint']['sha256'],2),'compile source/object/producer binding')
        for generation in range(2):
            require(compile_files[f'fs-umask.compile-{generation}.stdout']==object_raw,'paired compiled object differs')
            require(compile_files[f'fs-umask.compile-{generation}.stderr']==b'','paired compiler stderr')
        library_raw=evidence.build_file(module['library']); linked=module['graph']['linked']
        same((linked['path'],linked['shared_sha256']),(module['library']['path'],digest(library_raw)),'linked library identity')
        same((linked['undefined_symbols'],linked['native_observations'],linked['admitted_objects_match_linked_objects'],
              linked['complete_loaded_text_unchanged'],linked['ctypes_result_bits']),([],[],True,True,64),'linked object metadata')
        text=check_object_and_link(object_raw,library_raw,module)
        same(linked['bindings'],[dict(object_sha256=digest(object_raw),original_text_sha256=text['text_sha256'],
            linked_text_sha256=text['text_sha256'],only_declared_rel32_changed=True,relocations=[])],'link admission text binding')
        gate=module['graph']['prelink']; gate_raw={filename:evidence.build_file(row) for filename,row in module['gate_files'].items()}
        require(set(gate_raw)=={'bundle.bin','gate-output.bin','gate-workspace.bin'},'prelink artifact inventory')
        same((gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']),
             (1,1,0,24,0),'prelink saved counts and result')
        same(gate['admitted_object_sha256'],[digest(object_raw)],'admitted object identity')
        require(gate_raw['bundle.bin']==b'HIALVS01'+pack((1,32,len(object_raw)))+object_raw,'prelink bundle/object bytes')
        for filename,field in [('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')]:
            same(digest(gate_raw[filename]),gate[field],'prelink byte identity '+filename)
        same((len(gate_raw['gate-output.bin']),len(gate_raw['gate-workspace.bin'])),(256,65536),'prelink storage extents')
        stack=module['stack']; same(stack['library'],module['library'],'stack library binding')
        same(stack['checker'],build['source_inputs']['tools/check_disk_init_boot_stack.py'],'stack checker source binding')
        same(stack['policy'],build['source_inputs']['compatibility/disk-init-boot-stack-abi.json'],'stack policy binding')
        require(numeric(stack['export_stack_bytes']),'invalid saved stack measurement')
        call_stack=stack['export_stack_bytes']+8
        required=call_stack*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
        same((stack['export'],stack['with_call_return_bytes'],stack['required_stack_bytes'],stack['fixed_stack_bytes'],
              stack['standalone_only'],stack['actual_syscall_stack_qualified']),
             (EXPORT,call_stack,required,65536,True,False),'stack arithmetic and scope')
        require(required<=65536 and stack['export_stack_bytes']==4680,'saved stack admission')
        summaries[name]=dict(**text,object_sha256=digest(object_raw),library_sha256=digest(library_raw),
                             saved_export_stack_bytes=stack['export_stack_bytes'],required_stack_bytes=required)
    same(host['library'],build['modules']['correct']['library'],'host correct library binding')
    return sources,summaries

def corruption_controls(evidence,fixture,cases,saved,summaries,linux_sample,trace_raw):
    """Inject internally consistent local changes where a chain must reject."""
    controls=[]
    def reject(name,check):
        try: check()
        except ReplayError as error: controls.append(dict(name=name,status='REJECTED',reason=str(error)))
        else: raise ReplayError('corruption control was accepted: '+name)
    corrupted=copy.deepcopy(saved['literal_native'])
    row=next(r for r in corrupted['rows'] if r['status']!=0)
    row['after'][1]=put(row['after'][1],48,word(row['after'][1],48)^1)
    reject('refusal-opaque-byte-write',lambda:check_literal_native(corrupted,cases))
    corrupted=copy.deepcopy(saved['literal_native'])
    row=next(r for r in corrupted['rows'] if r['status']==0 and word(r['after'][2],0)!=0)
    row['status']=word(row['after'][2],0)
    reject('private-status-replaced-by-linux-old-mask',lambda:check_literal_native(corrupted,cases))
    corrupted=copy.deepcopy(saved['retained']); row=corrupted['rows'][2]
    row['before'][1]=put(row['before'][1],48,word(row['before'][1],48)^1)
    row.update(target_result(oracle(row['before'])))
    reject('retained-locally-consistent-predecessor-substitution',lambda:check_retained(corrupted,fixture))
    corrupted=copy.deepcopy(saved['retained'])
    row=corrupted['rows'][0]; row['after'][1]=put(row['after'][1],32,word(row['after'][1],32)+1)
    row['after'][2]=put(row['after'][2],8,word(row['after'][2],8)+1)
    reject('retained-revision-double-step',lambda:check_retained(corrupted,fixture))
    linux_row,previous,old=linux_sample; corrupted=copy.deepcopy(linux_row)
    corrupted['before'][1]=put(corrupted['before'][1],48,word(corrupted['before'][1],48)^1)
    corrupted['native']=target_result(oracle(corrupted['before']))
    reject('linux-locally-consistent-predecessor-substitution',lambda:check_linux_row(corrupted,17,previous,old))
    corrupted=copy.deepcopy(linux_row); corrupted['linux_old']^=1
    reject('linux-old-mask-return-corruption',lambda:check_linux_row(corrupted,17,previous,old))
    corrupted=copy.deepcopy(linux_row); corrupted['id']+=1
    reject('linux-missing-or-reordered-index',lambda:check_linux_row(corrupted,17,previous,old))
    corrupted=copy.deepcopy(evidence.host); corrupted['native_hia_calls']+=1
    reject('host-native-total-increment',lambda:check_counts(corrupted,**summaries))
    corrupted=copy.deepcopy(evidence.host); corrupted['actual_linux_calls']-=2
    reject('host-setup-restore-count-omission',lambda:check_counts(corrupted,**summaries))
    corrupted=copy.deepcopy(saved['protected']); corrupted['allocated_rows'][0]['wait_status']=9
    reject('protected-child-signal-status',lambda:check_protected(corrupted,cases))
    corrupted=copy.deepcopy(saved['negative_controls']); corrupted['rows'][0]['calls']+=1
    reject('incorrect-module-stopping-count',lambda:check_negative(corrupted,cases,evidence.build))
    corrupted=copy.deepcopy(saved['negative_controls']); observed=corrupted['rows'][0]['detected']['observed']
    observed[1][2]=put(observed[1][2],0,word(observed[1][2],0)^1)
    reject('incorrect-module-output-corruption',lambda:check_negative(corrupted,cases,evidence.build))
    corrupted=copy.deepcopy(saved['literal_model']); corrupted['rows'][-1]['observed']['kind']='PRIVATE_RETURN'
    reject('model-domain-exception-as-private-return',lambda:check_literal_model(corrupted,cases))
    source=evidence.build_file(evidence.build['modules']['correct']['compile_files']['fs-umask.hepta'])
    reject('immutable-source-single-byte-change',lambda:source_pin('src/fs_umask_owner_v1.hepta',source[:-1]+b' '))
    identity=evidence.host['linux_comparisons']['evidence']
    reject('compressed-trace-byte-change',lambda:check_digest(trace_raw[:-1]+bytes([trace_raw[-1]^1]),
           (identity['bytes'],identity['sha256']),'compressed Linux trace'))
    module=evidence.build['modules']['correct']; library=evidence.build_file(module['library'])
    object_raw=evidence.build_file(module['compile_files']['fs-umask.o'])
    parsed=static_elf(library); location=parsed['sections']['.text']['offset']
    corrupted_library=library[:location]+bytes([library[location]^1])+library[location+1:]
    reject('linked-text-byte-change',lambda:check_object_and_link(object_raw,corrupted_library,module))
    require(len(controls)==16,'corruption-control inventory')
    return controls

def replay(args):
    output=args.output.resolve()
    require(not output.exists(),'output must be a new file')
    reader=Path(__file__).resolve(); initial_reader=reader.read_bytes()
    evidence=Evidence(args.build_report,args.host_report)
    sources,modules=check_build(evidence,args.toolchain_root)
    fixture=loads(sources['tests/fs_umask_owner_v1_cases.json']); cases=fixture_cases(fixture)
    saved={}
    for key,filename in [('literal_model','literal-model.json'),('literal_native','literal-native.json'),
                         ('retained','retained.json'),('protected','protected.json'),('negative_controls','negative-controls.json')]:
        path,raw=evidence.host_file(key,filename); saved[key]=decode(loads(raw))
    trace_path,trace_raw=evidence.host_file('linux_comparisons','linux-comparisons.jsonl.gz')
    model=check_literal_model(saved['literal_model'],cases)
    literal=check_literal_native(saved['literal_native'],cases)
    retained=check_retained(saved['retained'],fixture)
    protected=check_protected(saved['protected'],cases)
    negative=check_negative(saved['negative_controls'],cases,evidence.build)
    linux,sample=check_linux_trace(trace_path,evidence.host['linux_comparisons'],fixture)
    summaries=dict(model=model,literal=literal,retained=retained,protected=protected,negative=negative,linux=linux)
    counts=check_counts(evidence.host,**summaries)
    controls=corruption_controls(evidence,fixture,cases,saved,summaries,sample,trace_raw)
    evidence.unchanged(); require(reader.read_bytes()==initial_reader,'reader changed during replay')
    result=dict(schema='heptakernel.fs-umask-owner-saved-replay.v1',status='PASS',
        reader=dict(path=str(reader),bytes=len(initial_reader),sha256=digest(initial_reader)),
        build_report=evidence.checked[str(evidence.build_path)],host_report=evidence.checked[str(evidence.host_path)],
        source_files=175,source_bytes=sum(map(len,sources.values())),immutable_pins=len(PINS),
        checked_files=len(evidence.checked),checked_bytes=sum(r['bytes'] for r in evidence.checked.values()),
        files=[evidence.checked[k] for k in sorted(evidence.checked)],modules=modules,
        observations=summaries,original_recorded_calls=counts,corruption_controls=controls,
        replay_native_calls=0,replay_linux_subject_calls=0,child_processes_started=0,native_libraries_loaded=0,
        stack_scope='saved measurement/policy arithmetic and exact library binding; no decoder executed',
        protected_scope='saved ordered child exit metadata; native protected-memory probes are not rerun',
        source_reference_executed=False,default_runtime_adopted=False,guest_executions=0,full_linux_acceptance='HOLD')
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',encoding='utf-8') as handle: handle.write(json.dumps(encode(result),sort_keys=True,indent=2)+'\n')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('build-report','host-report','output'): parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--toolchain-root',type=Path,help='relocated directory containing core/ and disjoint/; defaults to original qualified profiles')
    result=replay(parser.parse_args())
    print(json.dumps(dict(status=result['status'],checked_files=result['checked_files'],
        literal_cases=result['observations']['model']['cases'],linux_rows=result['observations']['linux']['rows'],
        corruption_controls=len(result['corruption_controls']),replay_native_calls=0)))


if __name__=='__main__': main()
