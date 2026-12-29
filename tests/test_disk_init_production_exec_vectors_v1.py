#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay the ordinary default-layout exec vector/stack owner."""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,secrets,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Native vector checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_production_exec_vectors_v1_build_support as native
Q,R,G=4152,4224,64
COPY,STACK,CODE,PHDR=0x600000,0x40002000,0x40000000,0x40000040
MASK=(1<<64)-1;READY=3544386054146837320
SCHEMA='heptakernel.disk-init-production-exec-vectors-host.v1'
sha,identity,write_json=native.sha,native.identity,native.write_json
def words(*values):return struct.pack('<'+'Q'*len(values),*(v&MASK for v in values))
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def noise(seed,label,n):return hashlib.shake_256(seed+label.encode()).digest(n)

def model(q,lengths,before):
    if lengths!=(Q,R):return (-22)&MASK,before
    version,number,argv,envp,entry,phdr,reserved=struct.unpack_from('<7Q',q)
    if version!=1 or number!=59 or reserved or phdr!=PHDR or not CODE<=entry<CODE+4096:
        return (-22)&MASK,before
    page=q[56:]
    class Refusal(Exception):
        def __init__(self,code):self.code=code
    def span(pointer,size):
        if not COPY<=pointer<COPY+4096 or size>COPY+4096-pointer:raise Refusal(-14)
        return pointer-COPY
    def vector(pointer):
        if not pointer:return []
        values=[];total=0
        while True:
            address=word(page,span(pointer,8))
            if not address:return values
            value=bytearray()
            while True:
                octet=page[span(address,1)];value.append(octet);address+=1
                if not octet:break
            total+=len(value)
            if total>4096:raise Refusal(-7)
            values.append(bytes(value));pointer+=8
    try:args=vector(argv);env=vector(envp)
    except Refusal as error:return error.code&MASK,before
    if not args:args=[b'\0']
    strings=b''.join(args+env);used=8*(len(args)+len(env)+15)+len(strings)
    if used>4096:return (-7)&MASK,before
    sp=(4096-used)&~15;cursor=4096-len(strings)
    stack=bytearray(4096);stack[cursor:]=strings;positions=[]
    for value in args+env:positions.append(STACK+cursor);cursor+=len(value)
    argc=len(args);frame=words(argc,*positions[:argc],0,*positions[argc:],0,
        3,PHDR,4,56,5,2,6,4096,9,entry,0,0)
    stack[sp:sp+len(frame)]=frame
    encoded=(1<<62)|(argc<<32)|(len(env)<<16)|len(strings)
    return 0,words(READY,1,Q,R,argc,len(env),len(strings),STACK+sp,entry,PHDR,encoded,0,0,0,0,0)+stack

def request(page,argv=0,envp=0):
    assert len(page)==4096
    return words(1,59,argv,envp,CODE+176,PHDR,0)+page

def captured(seed,label,args,env,*,null_argv=False,null_env=False):
    page=bytearray(noise(seed,label,4096));av=32;ev=av+8*(len(args)+1)+16
    cursor=ev+8*(len(env)+1)+32
    for vector,items in ((av,args),(ev,env)):
        for index,value in enumerate(items):
            value+=b'\0';assert cursor+len(value)<=4096
            put(page,vector+8*index,COPY+cursor);page[cursor:cursor+len(value)]=value;cursor+=len(value)
        put(page,vector+8*len(items),0)
    return request(bytes(page),0 if null_argv else COPY+av,0 if null_env else COPY+ev)

def planned(seed):
    rows=[]
    def add(name,q,*,lengths=(Q,R),reuse=False):
        assert len(q)==Q
        rows.append(dict(name=name,input=q,lengths=lengths,reuse=reuse,
            before=None if reuse else noise(seed,name+'-output',R)))
    for argc in (0,1,2,8,24):
        for envc in (0,1,8):
            for width in (0,7,79):
                name=f'matrix-{argc}-{envc}-{width}'
                add(name,captured(seed,name,[bytes([65+i%26])*width for i in range(argc)],
                    [bytes([97+i%26])*width for i in range(envc)]))
    add('null-argv-null-env',captured(seed,'null',[],[],null_argv=True,null_env=True))
    add('null-argv-live-env',captured(seed,'null-env',[],[b'A=1',b'B=two'],null_argv=True))
    add('empty-string-arguments',captured(seed,'empty',[b'',b'',b''],[b'',b'Z=']))
    for count in (1,127,496,497,510):
        page=bytearray(noise(seed,'repeat-'+str(count),4096))
        for i in range(count):put(page,8*i,COPY+4095)
        put(page,8*count,0);page[4095]=0
        add('repeated-empty-'+str(count),request(bytes(page),COPY))
    for width,count in ((128,31),(128,32),(128,33),(1024,3),(1024,4),(1024,5)):
        page=bytearray(noise(seed,f'sum-{width}-{count}',4096))
        for i in range(count):put(page,i*8,COPY+1024)
        put(page,count*8,0);page[1024:1024+width]=b'x'*(width-1)+b'\0'
        add(f'string-budget-{width}-{count}',request(bytes(page),COPY))
    page=bytearray(noise(seed,'exact',4096));put(page,0,COPY+128);put(page,8,0);page[128:]=b'a'*3967+b'\0'
    add('exact-full-stack',request(bytes(page),COPY))
    for at in range(4080,4097):
        page=bytearray(noise(seed,'vector-boundary-'+str(at),4096))
        if at+8<=4096:put(page,at,0)
        add('vector-boundary-'+str(at),request(bytes(page),COPY+at))
    for at in range(4088,4097):
        page=bytearray(noise(seed,'string-boundary-'+str(at),4096));put(page,0,COPY+at);put(page,8,0)
        if at<4096:page[at:]=b'z'*(4095-at)+b'\0'
        add('string-boundary-'+str(at),request(bytes(page),COPY))
    valid=captured(seed,'base',[b'alpha',b'argument'],[b'K=value'])
    for pointer in (COPY-1,COPY+4095,COPY+4096,1<<63,MASK):
        for offset,label in ((16,'argv'),(24,'envp')):
            q=bytearray(valid);put(q,offset,pointer);add(f'invalid-{label}-{pointer}',bytes(q))
        page=bytearray(valid[56:]);put(page,32,pointer);put(page,40,0)
        add('invalid-string-'+str(pointer),request(bytes(page),COPY+32))
    page=bytearray(noise(seed,'no-nul',4096));put(page,0,COPY+4095);put(page,8,0);page[4095]=65
    add('unterminated-last-byte',request(bytes(page),COPY))
    for offset,value in ((0,0),(0,2),(8,0),(8,(1<<32)|59),(32,CODE-1),(32,CODE+4096),(40,0),(48,1)):
        q=bytearray(valid);put(q,offset,value);add(f'bad-header-{offset}-{value}',bytes(q))
    for qn in (0,Q-1,Q+1,(1<<32)|Q,MASK):add('input-shape-'+str(qn),valid,lengths=(qn,R))
    for rn in (0,R-1,R+1,(1<<32)|R,MASK):add('output-shape-'+str(rn),valid,lengths=(Q,rn))
    add('reuse-ready',valid);q=bytearray(valid);put(q,16,MASK)
    add('reuse-failure-retains-ready',bytes(q),reuse=True)
    add('reuse-new-success',captured(seed,'last',[b'different'],[]),reuse=True)
    assert len({row['name'] for row in rows})==len(rows)
    return rows

def guarded(raw,seed,label):return noise(seed,label+'-left',G)+raw+noise(seed,label+'-right',G)
def invoke(library,fixtures,seed,output,match):
    lib=C.CDLL(str(library));function=getattr(lib,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64];function.restype=C.c_uint64
    qb=C.create_string_buffer(Q+2*G);rb=C.create_string_buffer(R+2*G);rows=[]
    for index,fixture in enumerate(fixtures):
        directory=output/f'{index:04d}';directory.mkdir()
        qbefore=guarded(fixture['input'],seed,fixture['name']+'-input');C.memmove(C.addressof(qb),qbefore,len(qbefore))
        if not fixture['reuse']:
            rbefore=guarded(fixture['before'],seed,fixture['name']+'-output');C.memmove(C.addressof(rb),rbefore,len(rbefore))
        else:rbefore=bytes(rb.raw)
        qn,rn=fixture['lengths'];code,value=model(fixture['input'],(qn,rn),rbefore[G:-G])
        result=int(function(C.addressof(qb)+G,qn,C.addressof(rb)+G,rn))
        before=qbefore+rbefore;after=bytes(qb.raw)+bytes(rb.raw);wanted=qbefore+rbefore[:G]+value+rbefore[-G:]
        actual_match=result==code and after==wanted
        assert actual_match==match,(fixture['name'],result,code,
            next((i for i,(a,b) in enumerate(zip(after,wanted)) if a!=b),None))
        bp,ap=directory/'buffers-before.bin',directory/'buffers-after.bin';bp.write_bytes(before);ap.write_bytes(after)
        row=dict(index=index,name=fixture['name'],lengths=[qn,rn],reuse_output=fixture['reuse'],result=result,
            expected_result=code,buffers_before=identity(bp),buffers_after=identity(ap),complete_match=actual_match,
            actual_input_address=C.addressof(qb)+G,actual_output_address=C.addressof(rb)+G,
            input_and_output_disjoint=True,whole_guards_and_roots_compared=True)
        write_json(directory/'report.json',row);rows.append(row)
    return rows

def mutant_source(name):
    raw=native.SOURCE.read_bytes()
    if name=='wrong-auxiliary-phdr':
        before=b'  c4:u64 = const() {"value":1073741888}';after=b'  c4:u64 = const() {"value":4194368}'
    elif name=='missing-empty-argv-normalization':
        before=b'select(layout_empty,layout_one,layout_rawargc)';after=b'select(layout_empty,layout_zero,layout_rawargc)'
    else:raise AssertionError(name)
    assert raw.count(before)==1
    return raw.replace(before,after)

def run(native_report,output):
    built=native.verify(json.loads(native_report.read_bytes()));output.mkdir(parents=True,exist_ok=False)
    seed=secrets.token_bytes(32);fixtures=planned(seed)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),seed=seed.hex(),native_report=identity(native_report),
        cases=[],controls=[],default_runtime_adopted=False,guest_executions=0,actual_image_replacements=0,full_linux_acceptance='HOLD')
    try:
        positive=output/'original';positive.mkdir()
        report['cases']=invoke(built['shared_library']['path'],fixtures,seed,positive,True)
        challenge=next(row for row in fixtures if row['name']=='null-argv-null-env')
        for name in ('wrong-auxiliary-phdr','missing-empty-argv-normalization'):
            directory=output/name;directory.mkdir()
            obj=native.compile_source(directory,Path(built['compiler']['path']),mutant_source(name),name=name)
            native.inspect_object(obj);gate=directory/'admission';gate.mkdir()
            graph=native.base.unified.admit_and_link(Path(built['core_compiler']['path']),gate,
                [Path(obj['path'])],exported=native.EXPORT,expected_object_sha256=[obj['object_sha256']])
            observed=directory/'observed';observed.mkdir();calls=invoke(graph['linked']['path'],[challenge],seed,observed,False)
            assert calls[0]['result']==calls[0]['expected_result']==0
            report['controls'].append(dict(name=name,status='DETECTED',object=obj,graph=graph,calls=calls,
                native_text_binding=native.text_binding(obj,graph['linked']['path'])))
        native.verify(built)
        report.update(status='PASS',native_calls=len(fixtures),control_native_calls=2,
            input_bytes_compared=Q*len(fixtures),output_bytes_compared=R*len(fixtures),
            guard_bytes_compared=4*G*len(fixtures),same_output_allocation_reused=True,
            error_counts={str(e):sum(row['expected_result']==(e&MASK) for row in report['cases']) for e in (0,-7,-14,-22)})
    except BaseException as error:report.update(error=repr(error));raise
    finally:write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_calls','control_native_calls','error_counts')}));return report

def replay(report_path,output):
    report=json.loads(report_path.read_bytes());assert report['schema']==SCHEMA and report['status']=='PASS'
    assert report['default_runtime_adopted'] is False and report['guest_executions']==report['actual_image_replacements']==0
    assert report['full_linux_acceptance']=='HOLD' and identity(report['native_report']['path'])==report['native_report']
    built=native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    seed=bytes.fromhex(report['seed']);fixtures=planned(seed);assert len(report['cases'])==len(fixtures)==report['native_calls']
    def check(row,fixture,match,previous=None):
        for field in ('buffers_before','buffers_after'):assert identity(row[field]['path'])==row[field]
        before=Path(row['buffers_before']['path']).read_bytes();after=Path(row['buffers_after']['path']).read_bytes()
        qsize=Q+2*G;assert len(before)==len(after)==Q+R+4*G
        assert row['name']==fixture['name'] and row['lengths']==list(fixture['lengths'])
        qbefore=guarded(fixture['input'],seed,fixture['name']+'-input');assert before[:qsize]==qbefore
        if fixture['reuse']:assert previous is not None and before[qsize:]==previous[qsize:]
        else:assert before[qsize:]==guarded(fixture['before'],seed,fixture['name']+'-output')
        rb=before[qsize:];code,value=model(fixture['input'],fixture['lengths'],rb[G:-G])
        assert row['expected_result']==code and row['complete_match']==match
        assert (row['result']==code and after==qbefore+rb[:G]+value+rb[-G:])==match
        return after
    previous=None
    for row,fixture in zip(report['cases'],fixtures,strict=True):previous=check(row,fixture,True,previous)
    assert [row['name'] for row in report['controls']]==['wrong-auxiliary-phdr','missing-empty-argv-normalization']
    challenge=next(row for row in fixtures if row['name']=='null-argv-null-env')
    for control in report['controls']:
        obj=control['object'];native.inspect_object(obj)
        assert obj['source_sha256']==sha(mutant_source(control['name'])) and obj['compiler_sha256']==built['compiler']['sha256']
        assert obj['empty_PATH_identical_compiles']==2 and control['status']=='DETECTED'
        assert native.text_binding(obj,control['graph']['linked']['path'])==control['native_text_binding']
        assert len(control['calls'])==1 and control['calls'][0]['result']==control['calls'][0]['expected_result']==0
        check(control['calls'][0],challenge,False)
    output.mkdir(parents=True,exist_ok=False)
    saved=dict(schema=SCHEMA+'.saved-replay',status='PASS',source_report=identity(report_path),
        complete_guarded_buffer_records=len(fixtures)+2,native_calls_reexecuted=0,
        controls_replayed=2,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    write_json(output/'report.json',saved);print(json.dumps(saved));return saved

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--native-report',type=Path)
    p.add_argument('--replay-report',type=Path);p.add_argument('--output',required=True,type=Path);args=p.parse_args()
    if args.replay_report:
        assert not args.native_report;replay(args.replay_report.resolve(),args.output.resolve())
    else:
        assert args.native_report;run(args.native_report.resolve(),args.output.resolve())
if __name__=='__main__':main()
