#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actually co-link six ordinary pure-value modules, exercise 13 ABI entries on fixed host arrays."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-ordinary-array-packing-taus-joint-v1-input-lock.json'
LOCK_SHA='f0c861b50f2e1a14622b2da672ca66366dadaa444f6d983a0f3a577568929ed9'
COMPILER='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U=ctypes.c_uint64;P=ctypes.c_void_p;MASK=(1<<32)-1
NAMES={'native_linux_sort_s32_values_v1',*['native_linux_min_heap_s32_'+q+'_values_v1' for q in ('heapify','pop','push','pop_push','del')],'native_linux_pack_u64_values_v1','native_linux_unpack_u64_values_v1','native_linux_pack_fields_values_v1','native_linux_unpack_fields_values_v1','native_linux_taus113_supplied_seed_v1','native_linux_taus113_supplied_step_v1','native_linux_taus113_supplied_bytes_v1'}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-4000:]))
    return p.stdout
def step(words):
    w=[((((x&c)<<d)^((((x<<a)&MASK)^x)>>b))&MASK) for x,a,b,c,d in zip(words,[6,2,13,3],[13,27,21,12],[4294967294,4294967288,4294967280,4294967168],[18,2,7,13])]
    return w,w[0]^w[1]^w[2]^w[3]
def seed(n):
    v=((n>>32)^(n<<10)^n)&MASK
    return [v+x if v<x else v for x in [2,8,16,128]]
def abcd(w):return w[0]|w[1]<<32,w[2]|w[3]<<32
def addr(bit,n,q):
    box,off=divmod(bit,8);g,i=divmod(box,4);p=g*4 if q&4 else n-(g+1)*4
    return p+(i if q&2 else 3-i),7-off if q&1 else off
def pack_model(data,bits,start,end,q):
    out=bytearray(data)
    for i in range(start-end+1):
        p,b=addr(end+i,len(data),q);out[p]=(out[p]&~(1<<b))|(((bits>>i)&1)<<b)
    return bytes(out)
class Copy:
    def __init__(self,b):self.n=len(b);self.b=ctypes.create_string_buffer(b'\x91'*16+b+b'\x83'*16,len(b)+32);self.p=ctypes.addressof(self.b)+16
    def value(self):
        assert self.b.raw[:16]==b'\x91'*16 and self.b.raw[-16:]==b'\x83'*16
        return self.b.raw[16:-16]
def smoke(so):
    lib=ctypes.CDLL(str(so));calls=0;stream=hashlib.sha256()
    def fn(name,args):
        f=getattr(lib,name);f.argtypes=args;f.restype=U;return f
    def invoke(f,*a):
        nonlocal calls;calls+=1;return f(*a)
    nseed=fn('native_linux_taus113_supplied_seed_v1',[U,P,U]);nstep=fn('native_linux_taus113_supplied_step_v1',[U,U,P,U]);nbytes=fn('native_linux_taus113_supplied_bytes_v1',[U,U,P,U,U])
    sort=fn('native_linux_sort_s32_values_v1',[P,U,U]);hp={q:fn('native_linux_min_heap_s32_'+q+'_values_v1',[P,U,U,U,U]+([U] if q in ('push','pop_push','del') else [])) for q in ('heapify','pop','push','pop_push','del')}
    pack=fn('native_linux_pack_u64_values_v1',[P,U,U,U,U,U]);unpack=fn('native_linux_unpack_u64_values_v1',[P,U,P,U,U,U]);pf=fn('native_linux_pack_fields_values_v1',[P,U,P,U,P,U]);uf=fn('native_linux_unpack_fields_values_v1',[P,U,P,U,P,U])
    rng=random.Random(20261224)
    for k in range(128):
        v=rng.getrandbits(64);q=k%8;mode=k%2;w=seed(v);s=Copy(bytes(16));assert invoke(nseed,v,s.p,16)==0 and s.value()==struct.pack('<4I',*w)
        ab,cd=abcd(w);w,x=step(w);assert invoke(nstep,ab,cd,s.p,16)==x and s.value()==struct.pack('<4I',*w)
        ab,cd=abcd(w);raw=bytearray()
        for _ in range(16):
            w,x=step(w);raw+=x.to_bytes(4,'little')
        b=Copy(bytes(80));assert invoke(nbytes,ab,cd,b.p,80,0)==0 and b.value()==struct.pack('<4I',*w)+raw
        values=list(struct.unpack('<16i',raw));want=sorted(values);arr=Copy(raw);assert invoke(sort,arr.p,64,16)==0 and arr.value()==struct.pack('<16i',*want)
        # Heap operations compare multiset and order invariant, not an arbitrary layout.
        heap=Copy(raw+bytes(8));state=list(values);n=16
        def check(n):
            a=list(struct.unpack('<18i',heap.value()))[:n];assert sorted(a)==sorted(state)
            for j in range(1,n):assert (a[(j-1)//2]>=a[j] if mode else a[(j-1)//2]<=a[j])
            return a
        assert invoke(hp['heapify'],heap.p,72,n,18,mode)==n;check(n)
        extra=(k*7919-20000);assert invoke(hp['push'],heap.p,72,n,18,mode,extra&MASK)==n+1;n+=1;state.append(extra);check(n)
        root=max(state) if mode else min(state);assert invoke(hp['pop'],heap.p,72,n,18,mode)==n-1;n-=1;state.remove(root);check(n)
        extra2=20000-k*1009;root=max(state) if mode else min(state);assert invoke(hp['pop_push'],heap.p,72,n,18,mode,extra2&MASK)==n;state.remove(root);state.append(extra2);a=check(n)
        index=(k% (n-1))+1;state.remove(a[index]);assert invoke(hp['del'],heap.p,72,n,18,mode,index)==n-1;n-=1;check(n)
        p=Copy(bytes(8));scalar=(want[0]&MASK)|((want[-1]&MASK)<<32);expect=pack_model(bytes(8),scalar,63,0,q);assert invoke(pack,p.p,8,scalar,63,0,q)==0 and p.value()==expect
        out=Copy(bytes(8));assert invoke(unpack,p.p,8,out.p,8,63<<32,q)==0 and out.value()==struct.pack('<Q',scalar)
        data=struct.pack('<8i',*want[:8]);pd=Copy(bytes(32));vd=Copy(data)
        table=Copy(struct.pack('<Q',8|(q<<16))+b''.join(struct.pack('<HHHH',32*i+31,32*i,4*i,4) for i in range(8)))
        expect=bytes(32)
        for i,x in enumerate(want[:8]):expect=pack_model(expect,x&MASK,32*i+31,32*i,q)
        assert invoke(pf,pd.p,32,vd.p,32,table.p,72)==0 and pd.value()==expect and vd.value()==data
        back=Copy(bytes(32));assert invoke(uf,pd.p,32,back.p,32,table.p,72)==0 and back.value()==data
        stream.update(s.value()+b.value()+arr.value()+struct.pack('<'+str(n)+'i',*sorted(state))+p.value()+out.value()+pd.value()+back.value())
    return {'cases':128,'actual_calls':calls,'transcript_sha256':stream.hexdigest()}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER
    raw=LOCK.read_bytes();assert sha(raw)==LOCK_SHA;lock=json.loads(raw)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for r in lock['inputs']:
            src=(ROOT/r['path']).resolve();assert src.is_relative_to(ROOT);b=src.read_bytes();assert (len(b),sha(b))==(r['bytes'],r['sha256'])
            p=d/r['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        objs=[];fns=[]
        for r in lock['inputs'][:10]:
            src=(d/r['path']).read_bytes();b=run(comp,input=src,env={'PATH':''});assert b==run(comp,input=src,env={'PATH':''}) and sha(b)==r['object_sha256'];o=d/(Path(r['path']).stem+'.o');o.write_bytes(b);objs.append(o);fns.append(len(re.findall(rb'^fn ',src,re.M)))
        stack=d/lock['inputs'][14]['path'];s=importlib.util.spec_from_file_location('stack',stack);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);m.NAMES=NAMES
        data=[];canonical=None
        for variant in ('old','new'):
            choice=lock[variant+'_choices'];fncount=sum(fns[i] for i in choice)
            for order in ('forward','reverse'):
                inputs=choice if order=='forward' else choice[::-1];so=d/f'{variant}-{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*[objs[i] for i in inputs],'-o',so)
                assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
                static=m.analyze(so,fncount);assert static['engineering_pass']==(4 if variant=='old' else 13),static
                guards=[]
                for i,calls in zip(range(10,14),(12,6,4,10)):
                    name=f'{variant}-{order}-guard-{i}';source=d/lock['inputs'][i]['path'];guard=d/(name+'.c');guard.write_bytes(source.read_bytes())
                    run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','-I.',guard.name,'-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',name,cwd=d)
                    actual=json.loads(run(d/name));assert actual['status']=='PASS' and actual['actual_calls']==calls and actual['guard_faults']==2 and actual['stack_bytes']==16384 and actual['caller_reserve_bytes']==4096
                    guards.append(actual)
                sm=smoke(so)
                if canonical is None:canonical=sm
                else:assert sm==canonical
                data.append({'variant':variant,'order':order,'library_sha256':sha(so.read_bytes()),'fixed_frame_analysis':static,'actual_guard':guards,'ordinary_composition':sm})
        out={'schema':'ordinary-array-packing-taus-same-ABI-joint-v1','status':'PASS','input_lock_sha256':LOCK_SHA,'compiler_sha256':COMPILER,'object_count_per_variant':6,'unique_exports':13,'profiles':data,'total_composed_actual_calls':sum(x['ordinary_composition']['actual_calls'] for x in data),'total_guard_actual_calls':sum(sum(g['actual_calls'] for g in x['actual_guard']) for x in data),'scope':'Real isolated user-space joint old-vs-alternate objects, four guard corpora with unchanged 16KiB/4KiB allowance, independent composed caller-owned copied data. Same-named alternatives never co-linked with their old providers; no kernel allocator, RNG, devices, hardware, kernel, system or production acceptance. Original source-specific semantic receipts preserved unchanged; composition is an additional synthetic test, not stock KUnit.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','exports':13,'profiles':4,'actual_composed_calls':out['total_composed_actual_calls'],'actual_guard_calls':out['total_guard_actual_calls']}))
if __name__=='__main__':main()
