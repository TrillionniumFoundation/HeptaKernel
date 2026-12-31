#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded source model for the shared-v2 configuration adapter; no native calls."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('source-model assertions must remain enabled')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_shared_config_v2 as author
MAX=(1<<64)-1
EINVAL,EBUSY=MAX-21,MAX-15
CLEAR=((0,4096),(8192,40960))
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def pack(values):
    return struct.pack('<'+'Q'*len(values),*values)

def word(raw,at):
    return int.from_bytes(raw[at:at+8],'little')

def put(raw,at,value):
    result=bytearray(raw);result[at:at+8]=value.to_bytes(8,'little')
    return bytes(result)

def fixture(*,sizes=(65600,8,32),phase=8,request=(0x200000,0x180000,0x400000,1),dirty=None):
    state=bytearray((i*29+83)&255 for i in range(sizes[0]))
    for begin,end in CLEAR:
        if begin<len(state):state[begin:min(end,len(state))]=bytes(min(end,len(state))-begin)
    if dirty is not None:state[dirty]=0x81
    p=pack((phase,)) if sizes[1]==8 else bytes(sizes[1])
    q=pack(request) if sizes[2]==32 else bytes(sizes[2])
    return (bytes(state),p,q)

def geometry(base,root,end):
    return (0x100000<=end<=0x5df000 and all(v%4096==0 for v in (base,root,end)) and
        0x100000<=base and base+65600<=end and 0x100000<=root and root+24576<=end and
        (base+65600<=root or root+24576<=base))

def original_header(base,root,end):
    return pack((int.from_bytes(b'HKVMC001','little'),1,0x100000,end,
        root,root+4096,root+8192,root+16384,base,40960,base+32768,base+36864,
        0x40200000,64,0xc01000,0x4000000,base+40960,12288,base+53312,12288,
        4096,544,4096,0,0,0,0,0,0,0,0,0))

def original_expected(before):
    state,phase,request=before
    if tuple(map(len,before))!=(65600,8,32):return EINVAL,tuple(before)
    if word(phase,0)!=8:return EBUSY,tuple(before)
    base,root,end,version=struct.unpack('<4Q',request)
    if version!=1 or not geometry(base,root,end):return EINVAL,tuple(before)
    if any(any(state[a:b]) for a,b in CLEAR):return EBUSY,tuple(before)
    return 0,(original_header(base,root,end)+state[256:],phase,request)

def wanted(before):
    status,after=original_expected(before)
    if status:return status,after
    # Independent semantic oracle: do not obtain words from author.UPDATES.
    state=after[0]
    for at,value in ((0,int.from_bytes(b'HKVMC002','little')),(8,2),(184,752),(192,8736),
        (200,16928),(208,2048),(216,24576),(224,0x40008000),(232,0x40048000),(240,5184),(248,0)):
        state=put(state,at,value)
    return 0,(state,after[1],after[2])

class Model:
    """Closed HIA-source evaluator; no machine code is loaded or emitted."""
    def __init__(self,sources,provider):
        self.functions={};self.provider=provider;self.calls=0;self.steps=0
        for source in sources:
            for match in re.finditer(r'(?ms)^fn (\w+)\((.*?)\) -> \((\w+)\).*? entry\((\w+)\)\n(.*?)^end\n',source):
                name,parameters,result,entry,body=match.groups()
                assert name not in self.functions
                blocks={}
                for block in re.finditer(r'(?ms)^block (\w+)\((.*?)\)\n(.*?)(?=^block |\Z)',body):
                    label,args,content=block.groups()
                    blocks[label]=([item.split(':')[0] for item in args.split(',') if item],
                                   [line.strip() for line in content.splitlines() if line.strip()])
                assert entry in blocks
                self.functions[name]=(entry,blocks)
    def run(self,name,args):
        if name==author.PROVIDER:
            self.calls+=1
            status,after=self.provider(tuple(bytes(value) for value in args))
            assert after[1:]==tuple(bytes(value) for value in args[1:])
            args[0][:]=after[0]
            return status
        entry,blocks=self.functions[name];label=entry;values=list(args)
        while True:
            parameters,lines=blocks[label]
            assert len(parameters)==len(values),(name,label)
            env=dict(zip(parameters,values,strict=True));transfer=None
            for line in lines:
                self.steps+=1;assert self.steps<=2000000,'source-model step budget'
                if line.startswith('ret('):return env[line[4:-1]]
                match=re.fullmatch(r'jump (\w+)\((.*?)\)',line)
                if match:
                    transfer=(match[1],[env[x] for x in match[2].split(',') if x]);break
                match=re.fullmatch(r'branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)',line)
                if match:
                    destination,arguments=(match[2],match[3]) if env[match[1]] else (match[4],match[5])
                    transfer=(destination,[env[x] for x in arguments.split(',') if x]);break
                match=re.fullmatch(r'(?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?',line)
                assert match,('unsupported model syntax',line)
                output,typ,discard,operation,arguments,attributes=match.groups()
                arguments=[env[x] for x in arguments.split(',') if x]
                value=self.operation(operation,arguments,json.loads(attributes) if attributes else {},typ)
                if output:env[output]=value
            assert transfer is not None,('unterminated model block',name,label)
            label,values=transfer
    def operation(self,op,args,attr,typ):
        bits={'u8':8,'u32':32,'u64':64,'usize':64}.get(typ)
        if op=='const':return attr['value']
        if op=='call':return self.run(attr['function'],args)
        if op=='buffer.len':return len(args[0])
        if op=='buffer.load':
            assert 0<=args[1]<len(args[0]);return args[0][args[1]]
        if op=='buffer.store':
            assert 0<=args[1]<len(args[0]) and 0<=args[2]<=255
            args[0][args[1]]=args[2];return None
        if op=='int.cast':assert attr=={'mode':'wrap'};return args[0]&((1<<bits)-1)
        if op.startswith('compare.'):
            a,b=args
            return {'eq':lambda:a==b,'ne':lambda:a!=b,'lt':lambda:a<b,
                    'le':lambda:a<=b,'ge':lambda:a>=b,'gt':lambda:a>b}[op[8:]]()
        if op=='bool.and':return bool(args[0] and args[1])
        if op=='bool.or':return bool(args[0] or args[1])
        if op=='bit.and':return args[0]&args[1]
        if op=='bit.or':return args[0]|args[1]
        if op in ('int.shl.checked','int.shr.checked'):
            assert 0<=args[1]<bits
            return ((args[0]<<args[1]) if op=='int.shl.checked' else (args[0]>>args[1]))&((1<<bits)-1)
        if op in ('int.add.wrap','int.sub.wrap','int.mul.wrap'):
            a,b=args;value={'int.add.wrap':lambda:a+b,'int.sub.wrap':lambda:a-b,'int.mul.wrap':lambda:a*b}[op]()
            return value&((1<<bits)-1)
        raise AssertionError(('unsupported model operation',op))

def cases():
    rows=[]
    accepted=((0x200000,0x180000,0x400000,1),(0x100000,0x111000,0x117000,1),
              (0x106000,0x100000,0x117000,1),(0x5ce000,0x100000,0x5df000,1))
    for index,request in enumerate(accepted):rows.append((f'valid-{index}',fixture(request=request)))
    for role,size in enumerate((65600,8,32)):
        for length in sorted({0,1,size-1,size+1}):
            sizes=[65600,8,32];sizes[role]=length
            rows.append((f'shape-{role}-{length}',fixture(sizes=tuple(sizes))))
    for phase in (0,1,7,9,MAX):rows.append((f'phase-{phase}',fixture(phase=phase)))
    for role in range(3):
        for value in (0,0xfffff,0x100000,0x100001,0x5defff,0x5df000,0x5df001,MAX):
            request=[0x200000,0x180000,0x400000,1];request[role]=value
            rows.append((f'geometry-{role}-{value}',fixture(request=tuple(request))))
    for version in (0,2,MAX):
        rows.append((f'version-{version}',fixture(request=(0x200000,0x180000,0x400000,version))))
    dirty=(0,7,128,184,255,256,752,1168,1200,1216,1279,1280,1407,1408,1575,
           1584,1743,4095,8192,8736,9280,16928,32768,40959)
    for at in dirty:rows.append((f'dirty-{at}',fixture(dirty=at)))
    for at in (4096,8191,40960,53248,53312,65599):
        rows.append((f'preserved-nonzero-{at}',fixture(dirty=at)))
    rows.append(('phase-precedes-dirty',fixture(phase=7,dirty=1280)))
    rows.append(('geometry-precedes-dirty',fixture(request=(0,0x180000,0x400000,1),dirty=1280)))
    assert len({name for name,_ in rows})==len(rows)
    return rows

def helper_source(root):
    original=(root/author.PROVIDER_SOURCE).read_bytes()
    consumer=(root/author.CONSUMER).read_bytes()
    return (author.function(original,'config_geometry')+
            b''.join(author.function(consumer,name) for name in
                     ('ac_config','sc_config_extra','ac_numeric','ac_disjoint','ac_read'))).decode()

def observe(source,helpers,before):
    machine=Model([source,helpers],original_expected)
    roots=[bytearray(raw) for raw in before]
    status=machine.run(author.EXPORT,roots)
    return status,tuple(bytes(raw) for raw in roots),machine

def source_controls(source):
    edits={
        'skip-original':('original_status:u64 = call(state,phase,request) {"function":"native_disk_init_anon_config"}',
                         'original_status:u64 = const() {"value":0}'),
        'ignore-original-failure':('branch original_ok publish(state) refused(original_status)','jump publish(state)'),
        'wrong-shared-book':('update_1_value:u64 = const() {"value":8736}','update_1_value:u64 = const() {"value":8192}'),
        'truncate-private-status':('block refused(refusal:u64)\n  ret(refusal)',
            'block refused(refusal:u64)\n  low:u32 = int.cast(refusal) {"mode":"wrap"}\n  wide:u64 = int.cast(low) {"mode":"wrap"}\n  ret(wide)'),
    }
    result={}
    for name,(old,new) in edits.items():
        assert source.count(old)==1
        result[name]=source.replace(old,new)
    return result

def check(root=ROOT):
    root=Path(root);generated=author.generated(root)
    for path,raw in generated.items():assert (root/path).read_bytes()==raw,path
    source=generated[author.SOURCE].decode();helpers=helper_source(root)
    assert source.count('{"function":"native_disk_init_anon_config"}')==1
    assert source.count('{"function":"shared_config_v2_write"}')==11
    assert source.index('call(state,phase,request)')<source.index('block publish(')
    rows=[];counts={};consumer_calls=0
    for name,before in cases():
        status,after,machine=observe(source,helpers,before)
        assert (status,after)==wanted(before),name
        assert machine.calls==1,name
        if status:assert after==before,name
        else:
            assert after[0][256:]==before[0][256:] and after[1:]==before[1:]
            assert machine.run('ac_config',[bytearray(after[0])]) is True,name
            consumer_calls+=1
        if tuple(map(len,before))==(65600,8,32):
            base,root_address,end,version=struct.unpack('<4Q',before[2])
            assert machine.run('config_geometry',[base,root_address,end])==geometry(base,root_address,end)
        counts[str(status)]=counts.get(str(status),0)+1
        rows.append(dict(id=name,status=str(status),before_sha256=[sha(x) for x in before],
            after_sha256=[sha(x) for x in after],source_steps=machine.steps,provider_model_calls=machine.calls))
    before=fixture();status,after,machine=observe(source,helpers,before);assert status==0
    repeat=observe(source,helpers,after);assert repeat[:2]==(EBUSY,after)
    with_policy=list(after);with_policy[0]=put(with_policy[0],1280,0x0102030405060708)
    assert machine.run('ac_config',[bytearray(with_policy[0])]) is True
    assert observe(source,helpers,tuple(with_policy))[:2]==(EBUSY,tuple(with_policy))
    assert wanted(fixture(dirty=1280))[0]==EBUSY
    corrupt=[]
    for index in range(32):
        raw=put(after[0],index*8,word(after[0],index*8)^1)
        assert machine.run('ac_config',[bytearray(raw)]) is False,index
        corrupt.append(index*8)
    controls=[]
    for name,wrong in source_controls(source).items():
        detected=None
        for case_name,before in cases():
            try:
                status,result,model=observe(wrong,helpers,before)
                failed=(status,result)!=wanted(before) or model.calls!=1
            except (AssertionError,IndexError,KeyError):
                failed=True
            if failed:detected=case_name;break
        assert detected is not None,name
        controls.append(dict(name=name,detected_by=detected,source_sha256=sha(wrong.encode())))
    paths=set(author.PINNED)|{str(p) for p in generated}|{
        'tools/author_disk_init_shared_config_v2.py','tests/test_disk_init_shared_config_v2.py'}
    return dict(schema='heptakernel.disk-init-shared-config-source-model.v2',status='MODEL_PASS',
        cases=len(rows),statuses=counts,consumer_admission_cases=consumer_calls,
        header_corruption_controls=corrupt,incorrect_source_controls=controls,
        retained_reinitialization_refusals=2,policy_bootstrap_order_checked=True,
        provider_execution='Independent v1 contract model; no native provider invocation.',
        source_interpretation='New adapter plus unchanged ac_config/sc_config_extra/numeric/read helpers and original config_geometry.',
        source_inputs={path:dict(bytes=len((root/path).read_bytes()),sha256=sha((root/path).read_bytes())) for path in sorted(paths)},
        rows=rows,native_compilations=0,native_target_calls=0,guest_executions=0,
        physical_brk_campaigns=0,boot_coupling=False,full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=ROOT);parser.add_argument('--output',type=Path)
    args=parser.parse_args();result=check(args.root)
    if args.output:
        assert not args.output.exists()
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:result[k] for k in ('status','cases','consumer_admission_cases','native_target_calls','guest_executions')}))

if __name__=='__main__':
    main()
