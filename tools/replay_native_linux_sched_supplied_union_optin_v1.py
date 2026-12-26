#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline replay from exact remote ordinary numerical source bundle; no kernel runtime."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-union-optin-v1.json'
MASK32=(1<<32)-1;MASK64=(1<<64)-1;ERR=(1<<64)-22
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def run(cmd,**kw):return subprocess.run([str(x) for x in cmd],check=True,capture_output=True,**kw).stdout
def verify_bytes(r,d):
    assert (len(d),sha(d),blob(d))==(r['bytes'],r['sha256'],r['git_blob'])
def main():
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    bundle=a.bundle.resolve();b=a.build.resolve();co=a.compiler.resolve();m=json.loads(MANIFEST.read_text());assert m['deployment'] is False
    assert sha(co.read_bytes())==m['compiler_sha256']
    assert b!=bundle and bundle not in b.parents;b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    rows=m['rows'];assert len(rows)==46 and len({r['bundle_path'] for r in rows})==46
    assert {str(x.relative_to(bundle)) for x in bundle.rglob('*') if x.is_file()}=={r['bundle_path'] for r in rows}
    for r in rows:verify_bytes(r,(bundle/r['bundle_path']).read_bytes())
    try:verify_bytes(rows[0],(bundle/rows[0]['bundle_path']).read_bytes()+b'\n')
    except AssertionError:pass
    else:raise AssertionError('changed blob accepted')
    mods=[r for r in rows if r['kind']=='hia'];assert len(mods)==27
    objects=[];cold=[]
    for tag in ('a','b'):
        d=b/tag;d.mkdir();paths=[]
        for r in mods:
            n=r['module'];src=(bundle/r['bundle_path']).read_bytes();o=d/(n+'.o');o.write_bytes(run([co],input=src,env={'PATH':''}));assert sha(o.read_bytes())==r['object_sha256']
            syms=run(['nm','-u',o]).decode().split();assert set(syms[1::2])==set(r['typed_relocations'])
            rel=run(['readelf','-Wr',o]).decode();assert rel.count('R_X86_64_PLT32')==sum(r['typed_relocations'].values())
            for sym,count in r['typed_relocations'].items():assert len(re.findall(r'R_X86_64_PLT32[^\n]*\b'+re.escape(sym)+r'\b',rel))==count
            paths.append(o)
        objects.append(paths);so=d/'bundle.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*paths]);cold.append(so)
    assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*objects)) and cold[0].read_bytes()==cold[1].read_bytes()
    rev=b/'reverse.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',rev,*reversed(objects[0])])
    libs=[C.CDLL(str(x)) for x in cold+[rev]]
    project=MANIFEST.parents[1];byname={r['module']:i for i,r in enumerate(mods)}
    defined={}
    for obj in objects[0]:
        for line in run(['nm','-g','--defined-only',obj]).decode().splitlines():
            symbol=line.split()[-1];assert symbol not in defined,(symbol,defined.get(symbol),obj.name);defined[symbol]=obj.name
    subsets={}
    for n,closure in m['closures'].items():
        for k in ('manifest','receipt','remote_replay'):
            p=project/closure[k+'_path'];assert sha(p.read_bytes())==closure[k+'_sha256']
        sub=b/('subset-'+n+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',sub,*[objects[0][byname[x]] for x in closure['ordered_modules']]])
        assert sha(sub.read_bytes())==closure['cold_link_sha256'];subsets[n]=C.CDLL(str(sub))
    def get(l,n,nviews):
        f=getattr(l,n);f.argtypes=[C.c_void_p,C.c_size_t]*nviews;f.restype=C.c_uint64;return f
    def providers(closure,entry,nviews):
        return [get(l,entry,nviews) for l in libs+[subsets[closure]]]
    def native(f,raw,cap,scratch_len=None,il=None,sl=None,skew=0,fill=0xa5):
        off=17+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+bytes([fill])*cap+b'\x61'*40);i0,o0=bytes(i),bytes(o)
        if scratch_len is None:n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,cap)
        else:
            w=C.create_string_buffer(b'\x71'*off+b'\xa5'*(scratch_len+40)+b'\x61'*20);w0=bytes(w);n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(w)+off,scratch_len if sl is None else sl,C.addressof(o)+off,cap);z=bytes(w)
            assert z[:off]==w0[:off] and z[off+scratch_len:]==w0[off+scratch_len:]
            if n==ERR:assert z==w0
        x=bytes(o);assert bytes(i)==i0 and x[:off]==o0[:off] and x[off+cap:]==o0[off+cap:]
        if n==ERR:assert x==o0;return (n,None) if scratch_len is None else (n,None,None)
        return (n,x[off:off+cap]) if scratch_len is None else (n,x[off:off+cap],z[off:off+scratch_len])
    sys.path.insert(0,str(bundle/'peer/tests'));import test_linux_loadavg_math_ilp32_values_v1_native as mathpeer
    def fields(v,bits):
        mask=(1<<bits)-1;return tuple(z for t in v for z in (((t+10)&mask)>>11,((((t+10)&mask)&2047)*100)>>11))
    rng=random.Random(0x7740);digest=hashlib.sha256();counts={};guards=0
    for bits,entry in zip((64,32),m['closures']['horizon-count']['entries']):
        fs=providers('horizon-count',entry,3);M=(1<<bits)-1;code='I' if bits==32 else 'Q';scratch_len=148 if bits==32 else 92
        for mode in (0,1):
            key=f'horizon-{bits}-{mode}';counts[key]=0
            rows=[(v,v,v,v) for v in (0,1,10,2048,M-1,M)]+[tuple(rng.randrange(1<<bits) for _ in range(4)) for _ in range(58)]
            for j,x in enumerate(rows):
                n=0 if mode==0 else (0,1,MASK32)[j%3] if j<18 else rng.randrange(1<<32);req=[(x[i],e,x[3],n,11) for i,e in enumerate((1884,2014,2037))];mr=[mathpeer.model(r,bits) for r in req];vals=tuple(v[2+mode] for v in mr);w=fields(vals,bits)
                u=MASK32 if j%3==0 else rng.randrange(1<<32);sg=-(1<<31) if j%5==0 else rng.randrange(-(1<<31),1<<31);raw=struct.pack('<'+code*(4+mode)+'Ii',*(x if mode==0 else x+(n,)),u,sg)
                want=(' '.join(f'{w[i]}.{w[i+1]:02d}' for i in (0,2,4))+f' {u}/{sg}').encode();sr=struct.pack('<6QIi',*w,u,sg)+b' \0/\0'
                scratch=(struct.pack('<3IIi',*vals,u,sg)+struct.pack('<6I',*w)+sr+struct.pack('<5I',*req[-1])+struct.pack('<6I',*mr[-1])) if bits==32 else struct.pack('<3QIi',*vals,u,sg)+sr
                expected=(len(want),want+b'\xa5'*(95-len(want)),scratch);assert all(native(f,raw,95,scratch_len,skew=j%8)==expected for f in fs);counts[key]+=1;digest.update(raw+scratch+want)
            assert all(native(f,raw,95,scratch_len,il=len(raw)-1)==(ERR,None,None) for f in fs);guards+=1
    labs4=tuple(x.encode() for x in ('Active(anon):   ','Inactive(anon): ','Active(file):   ','Inactive(file): '));labs5=tuple(x.encode() for x in ('Active:         ','Inactive:       ','LowTotal:       ','LowFree:        ','Slab:           '));labs6=labs5[:2]+labs4;suffix=b' kB\n'
    lit=lambda ll:b''.join(x+b'\0' for x in ll)+suffix
    def label_model(vals,labels,cap):
        buf=bytearray(b'\x91'*cap);pos=0
        for label,v in zip(labels,vals):
            if pos+2>=cap:pos=cap;continue
            if pos+len(label)>=cap:pos=cap;continue
            buf[pos:pos+len(label)]=label;pos+=len(label)
            if pos+8>=cap:pos=cap;continue
            raw=str(v).encode();t=b' '*max(0,8-len(raw))+raw
            if pos+len(t)>cap:pos=cap;continue
            buf[pos:pos+len(t)]=t;pos+=len(t)
            if pos+4>=cap:pos=cap;continue
            buf[pos:pos+4]=suffix;pos+=4
        return pos,bytes(buf)
    fs=providers('category-summary',m['closures']['category-summary']['entries'][0],3);gs=providers('category-summary',m['closures']['category-summary']['entries'][1],2);counts['category_summary']=counts['direct_labels']=0
    for profile in (12,14,16):
        rows=[(0,)*4,(MASK64,)*4]+[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(30)]
        for row in rows:
            vals=tuple((v<<(profile-10))&MASK64 for v in ((row[0]+row[2])&MASK64,(row[1]+row[3])&MASK64,*row));raw=struct.pack('<5Q',*row,profile);scratch=struct.pack('<6Q',*vals)+lit(labs6);L=sum(20+max(8,len(str(x))) for x in vals)
            for cap in (0,L,L+1):
                want=label_model(vals,labs6,cap);assert all(native(f,raw,cap,154,fill=0x91)==(*want,scratch) for f in fs);counts['category_summary']+=1;digest.update(raw+scratch+want[1])
    assert all(native(f,struct.pack('<5Q',0,0,0,0,13),259,154,fill=0x91)==(ERR,None,None) for f in fs);guards+=1
    for labels in (labs4,labs5,labs6):
        rows=[(0,)*len(labels),(MASK64,)*len(labels)]+[tuple(rng.randrange(1<<64) for _ in labels) for _ in range(14)]
        for vals in rows:
            raw=struct.pack('<'+'Q'*len(vals),*vals)+lit(labels);L=sum(20+max(8,len(str(x))) for x in vals)
            for cap in (0,L,L+1):
                want=label_model(vals,labels,cap);assert all(native(g,raw,cap,fill=0x91)==want for g in gs);counts['direct_labels']+=1;digest.update(raw+want[1])
        corrupt=raw[:-1]+b'X';assert all(native(g,corrupt,259,fill=0x91)==(ERR,None) for g in gs);guards+=1
    sf=providers('statistical',m['closures']['statistical']['entries'][0],3);counts['statistical']=0
    coeff=(bundle/'linux/kernel/sched/sched-pelt.h').read_text();coef=tuple(int(x,16) for x in re.findall(r'0x[0-9a-f]{8}',coeff));assert len(coef)==32
    def stats(row):
        delta,period,ol,orr,ou,load,runnable,running,w=row
        def decay(v,n):return 0 if n>2016 else ((v>>(n//32))*coef[n%32])>>32
        n,p=divmod((delta+period)&MASK64,1024);c=delta&MASK32
        if n:
            ol,orr,ou=(decay(v,n) for v in (ol,orr,ou))
            if load:c=(decay(1024-period,n)+47742-decay(47742,n)-1024+p)&MASK32
        l=(ol+load*c)&MASK64;rr=(orr+runnable*c*1024)&MASK64;u=(ou+running*c*1024)&MASK32;d=47742-1024+p
        return (n&MASK32,l,rr,u,p,d,((w*l)&MASK64)//d,rr//d,u//d),(w,l,rr,u,p)
    rows=[(d,p,MASK64,MASK64-1,MASK32,1,1,1,MASK64) for p in (0,1,511,1023) for d in (0,1023-p,1024-p,2017*1024-p,MASK64)]+[(rng.randrange(1<<64),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1,1<<64),rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64)) for _ in range(236)]
    for row in rows:
        z,x=stats(row);raw=struct.pack('<9Q',*row);want=(0,struct.pack('<9Q',*z),struct.pack('<5Q',*x));assert all(native(f,raw,72,40)==want for f in sf);counts['statistical']+=1;digest.update(raw+want[1]+want[2])
    assert all(native(f,struct.pack('<9Q',1,1024,0,0,0,0,0,0,0),72,40)==(ERR,None,None) for f in sf);guards+=1
    missing=[]
    for name,symbol in (('linux_div_u64_scalar_v1','native_linux_div_u64_scalar_v1'),('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ll_v1'),('linux_loadavg_math_ilp32_values_v1','native_linux_loadavg_math_ilp32_values_v1')):
        proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(x) for x in objects[0] if x.stem!=name]],capture_output=True);assert proc.returncode and symbol in proc.stderr.decode();missing.append(name)
    duplicate=objects[0][byname['linux_div_u64_scalar_v1']]
    proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'duplicate.so'),*[str(x) for x in objects[0]],str(duplicate)],capture_output=True);assert proc.returncode and 'multiple definition' in proc.stderr.decode()
    result=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths_verified=len(m['rows']),native_objects=len(mods),typed_relocations=sum(sum(r['typed_relocations'].values()) for r in mods),unique_global_definitions=len(defined),same_order_link_sha256=sha(cold[0].read_bytes()),reverse_order_link_sha256=sha(rev.read_bytes()),identical_cold_objects_and_images=True,exact_prior_subset_images_verified=3,case_counts=counts,comparison_cases=sum(counts.values()),union_vs_subset_native_bytes=True,independent_numeric_model=True,fresh_original_c_replay=False,historical_original_c_receipts_verified=3,shape_domain_literal_refusals=guards,missing_provider_refusals=missing,duplicate_canonical_object_rejected=True,changed_blob_rejected=True,transcript_sha256=digest.hexdigest(),compiler_sha256=m['compiler_sha256'],live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
