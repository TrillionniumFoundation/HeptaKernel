#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary sort/priority arrays: independent fixed-frame analysis and real 16KiB host guarded stack."""
import argparse,hashlib,json,re,struct,subprocess,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];PARENT="e671ca4dbda46193af26c044238846df7c909610"
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
SOURCES={"linux_sort_s32_values_v1":("20600a3fcbae3da75d2aaa7817daf5b9d7b1925030e7f9c92ab06a52766ee96e","f6cf137604e08112616b627241cea5e89a41ce182f8194399ea3305148717b63"),"linux_min_heap_s32_values_v1":("4a4ffdac0782e5be0d1582fd7e87196baf66f04097fa002909cd17221b6495f3","ca8f133ae9a05277415e093c8e4ca39739e7a9a0e0feea98a237b16abaf8e09e")}
NAMES={"native_linux_sort_s32_values_v1",*["native_linux_min_heap_s32_"+x+"_values_v1" for x in ("heapify","pop","push","pop_push","del")]}
HOST=ROOT/"tests/fixtures/linux_priority_arrays_stack_v1/consumer.c"

def sha(x):return hashlib.sha256(x).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f"command exit {p.returncode}: {p.stderr.decode(errors='replace')[:3000]}")
    return p.stdout
def text(*a):return run(*a).decode()

def exact_cmov(raw,operand):
    # 48 0f 45 c1 = CMOVNE rax,rcx (ModRM mod=3, reg=rax, r/m=rcx).
    # Neither operand is SP/BP; no memory operand or implicit stack change.
    return raw==bytes.fromhex('480f45c1') and operand=='%rcx,%rax'

def analyze(lib,allfn):
    # Narrow independent ordinary-only decoder adapted from verified math v15
    # 4382246b3f555a9ce19dbcc548112505fa9c3b1d. No boot or kernel code involved.
    line=re.search(r'^\s*\[\s*\d+\]\s+\.text\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)',text('readelf','-SW',lib),re.M)
    assert line,'missing .text'
    start,size=(int(x,16) for x in line.groups())
    stackline=next(l for l in text('readelf','-Wl',lib).splitlines() if 'GNU_STACK' in l);assert re.search(r'\bRW\b',stackline) and 'RWE' not in stackline
    assert not text('nm','-u',lib).strip() and 'NEEDED' not in text('readelf','-Wd',lib)
    ins=[];exact_cmovs=0
    for row in text('objdump','-d','-w','-z',lib).splitlines():
        m=re.match(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} +)+)\s*\t(\S+)(?:\s+(.*))?$',row)
        if not m:
            assert not re.match(r'^\s*[0-9a-f]+:',row),row
            continue
        raw=bytes.fromhex(m[2]);operand=(m[4] or '').strip()
        if m[3]=='cmovne':
            assert exact_cmov(raw,operand),('non-qualified cmovne',raw.hex(),operand)
            exact_cmovs+=1
        ins.append((int(m[1],16),len(raw),m[3],operand))
    assert ins[0][0]==start and ins[-1][0]+ins[-1][1]==start+size and all(a[0]+a[1]==b[0] for a,b in zip(ins,ins[1:]))
    allowed={'add','and','call','cmovne','cmp','cqto','cs','div','idiv','imul','jb','je','jmp','jne','lea','leave','mov','movabs','movslq','movzbl','nop','nopl','nopw','or','push','ret','sar','seta','setae','setb','setbe','sete','setg','setl','setle','setne','shl','shr','sub','test','ud2','xchg','xor'}
    assert {x[2] for x in ins}<=allowed,('unknown opcode',sorted({x[2] for x in ins}-allowed))
    starts=[i for i,x in enumerate(ins) if x[2:]==('push','%rbp')];assert len(starts)==allfn+len(NAMES),('unexpected frames',len(starts),allfn)
    byaddr={ins[i][0]:j for j,i in enumerate(starts)};frames=[];slots=probes=returns=branches=0
    for j,i in enumerate(starts):
        end=starts[j+1] if j+1<len(starts) else len(ins);assert ins[i+1][2:]==('mov','%rsp,%rbp')
        k=i+2;allocated=0;chunks=[]
        while k<end:
            a,nb,m,o=ins[k]
            if m=='sub' and re.fullmatch(r'\$0x[0-9a-f]+,%rsp',o):
                v=int(o.split(',')[0][1:],16);allocated+=v;chunks.append(v);k+=1
            elif (m,o)==('mov','(%rsp),%rax'):assert allocated>0;probes+=1;k+=1
            else:break
        assert allocated>0 and allocated%16==0 and chunks
        body=ins[k:end];last=len(body)-1
        while body[last][2] in ('nop','nopl','nopw','cs','xchg'):
            if body[last][2]=='cs':assert body[last][3].startswith('nop')
            if body[last][2]=='xchg':assert body[last][3]=='%ax,%ax'
            last-=1
        assert body[last][2]=='ret'
        bodyaddr={v[0]:v[2] for v in body[:last+1]};calls=[];retcount=0
        for q,(a,nb,m,o) in enumerate(body):
            if m=='call':target=int(o.split()[0],16);assert target in byaddr;calls.append(byaddr[target])
            if m.startswith('j'):target=int(o.split()[0],16);assert target in bodyaddr and bodyaddr[target]!='ret';branches+=1
            if m=='ret':assert not o and q>0 and body[q-1][2]=='leave';retcount+=1
            if m=='leave':assert q+1<len(body) and body[q+1][2]=='ret'
            assert m!='push' and not o.endswith('%rsp') and not o.endswith('%rbp') and '(%rsp' not in o and '(%rbp,' not in o,(m,o)
            direct=re.sub(r'(-?0x[0-9a-f]+)?\(%rbp\)','',o);assert '%rbp' not in direct and '%rsp' not in direct,(m,o)
            for offset in re.findall(r'(-?0x[0-9a-f]+)?\(%rbp\)',o):
                disp=int(offset,16) if offset else 0;assert -allocated<=disp<=-8,(allocated,disp);slots+=1
        assert retcount>0;returns+=retcount
        frames.append({'ordinal':j,'frame_bytes':allocated,'allocation_chunks':chunks,'calls':calls,'return_sites':retcount})
    cache={};visiting=set()
    def bound(i):
        if i in cache:return cache[i]
        assert i not in visiting,'recursive frame';visiting.add(i)
        child=max((bound(x) for x in frames[i]['calls']),default=(0,0,[]),key=lambda x:x[0]);out=(16+frames[i]['frame_bytes']+child[0],1+child[1],[i]+child[2]);cache[i]=out;visiting.remove(i);return out
    names={int(l.split()[0],16):l.split()[2] for l in text('nm','-n',lib).splitlines() if len(l.split())==3 and l.split()[1]=='T'}
    assert set(names.values())==NAMES
    entries={}
    for addr,name in names.items():
        assert addr in byaddr;b,h,path=bound(byaddr[addr]);engineering=3*(b+8)+4096
        entries[name]={'native_SP_excursion_bound':b,'max_byte_path_depth':h,'max_byte_path_frames':path,'old_engineering_formula_bytes':engineering,'old_16KiB_engineering_bound_pass':engineering<=16384}
    assert len(cache)==len(frames),'unreachable frame'
    return {'status':'PURE_ORDINARY_FIXED_FRAME_ANALYSIS_PASS','decoded_text_bytes':size,'decoded_instructions':len(ins),'frames':len(frames),'branches':branches,'calls':sum(len(f['calls']) for f in frames),'returns':returns,'frame_slots':slots,'page_probes':probes,'exact_register_only_cmovne_sites':exact_cmovs,'frame_graph_sha256':sha(json.dumps(frames,sort_keys=True).encode()),'entries':entries,'engineering_pass':sum(x['old_16KiB_engineering_bound_pass'] for x in entries.values()),'engineering_hold':sum(not x['old_16KiB_engineering_bound_pass'] for x in entries.values())}

def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert exact_cmov(bytes.fromhex('480f45c1'),'%rcx,%rax')
    assert not exact_cmov(bytes.fromhex('480f4501'),'(%rcx),%rax')
    assert not exact_cmov(bytes.fromhex('480f45e1'),'%rcx,%rsp')
    assert not exact_cmov(bytes.fromhex('480f45c1'),'%rcx,%rsp')
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);objs=[];allfn=0;records=[];modules=[]
        for name,(s,o) in SOURCES.items():
            raw=(ROOT/'src'/(name+'.hepta')).read_bytes();assert sha(raw)==s;allfn+=len(re.findall(rb'^fn ',raw,re.M))
            objdata=run(comp,input=raw,env={'PATH':''});assert sha(objdata)==o and objdata==run(comp,input=raw,env={'PATH':''})
            obj=d/(name+'.o');obj.write_bytes(objdata);objs.append(obj);abi=d/(name+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),obj,d/(name+'-copy.o'))
            data=abi.read_bytes();assert data[:8]==b'HIALVW01';v,n,stride=struct.unpack_from('<QQQ',data,8);assert v==1 and stride==320
            for i in range(n):
                at=32+i*320;k,l,arity,r,e=struct.unpack_from('<5Q',data,at);params=list(struct.unpack_from('<'+'Q'*arity,data,at+40));export=data[at+168:at+168+l].decode()
                assert (k,r,e)==(2,1,14) and export in NAMES;records.append({'name':export,'parameters':params,'result':r,'effects':e})
            assert not re.search(rb'R_X86_64_\w+',run('readelf','-Wr',obj));modules.append({'module':name,'source_sha256':s,'object_sha256':o,'object_bytes':len(objdata)})
        assert {x['name'] for x in records}==NAMES and len(records)==6 and allfn==18
        (d/'consumer.c').write_bytes(HOST.read_bytes());results=[]
        for order,inputs in [('forward',objs),('reverse',objs[::-1])]:
            lib=d/('priority-'+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*inputs,'-o',lib)
            assert not text('nm','-u',lib).strip() and 'There are no relocations' in text('readelf','-Wr',lib)
            try:static=analyze(lib,allfn)
            except (AssertionError,ValueError,IndexError,subprocess.CalledProcessError) as exc: static={'status':'STATIC_ANALYSIS_HOLD','reason':str(exc)}
            exe=d/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread','-I.','-ffile-prefix-map='+str(d)+'=.','consumer.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+lib.name,'-o',exe.name,cwd=d)
            imports=text('nm','-D',exe);assert all(re.search(r'\bU '+n+r'$',imports,re.M) for n in NAMES)
            proc=subprocess.run([str(exe)],capture_output=True)
            assert proc.returncode==0,(order,proc.returncode,proc.stderr)
            guard=json.loads(proc.stdout);assert guard=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':2,'array_max_count':8192},guard
            results.append({'order':order,'library_sha256':sha(lib.read_bytes()),'consumer_sha256':sha(exe.read_bytes()),'ordinary_guard':guard,'static_analysis':static})
        q={'schema':'hepta-priority-arrays-ordinary-stack-v1','status':'ACTUAL_HOST_GUARD_PASS','fixed_candidate':PARENT,'compiler_sha256':COMPILER_SHA,'host_adapter_sha256':sha(HOST.read_bytes()),'modules':modules,'abi':records,'results':results,'decoder_history':'First actual two guarded host runs passed while the unchanged narrow math opcode set correctly held on cmovne. Only exact register-only bytes 48 0f 45 c1 (rcx to rax) were then admitted, not memory or SP forms; three exact rejection checks above. Original stack budget and binary code unchanged.','scope':'Fixed exact user-space library, six ordinary scalar-array entry calls on caller-owned arrays, 8192-element boundary. Original 16KiB stack, 4KiB caller reserve, both real guard faults. Independent narrow fixed-frame raw stack analysis and exact engineering formula reported separately; no kernel stack/IRQ/production, arbitrary pointer proof, or actual allocator operation.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+'\n')
        print(json.dumps({'status':q['status'],'calls':24,'static':[x['static_analysis'].get('status') for x in results],'engineering_hold':[x['static_analysis'].get('engineering_hold') for x in results]}))
if __name__=='__main__':main()
