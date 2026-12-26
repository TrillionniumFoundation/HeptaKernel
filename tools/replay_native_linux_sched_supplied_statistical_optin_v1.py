#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline replay from exact remote ordinary numerical source bundle; no kernel runtime."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-statistical-optin-v1.json'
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
    rows=m['rows'];assert len(rows)==11 and len({r['bundle_path'] for r in rows})==11
    assert {str(x.relative_to(bundle)) for x in bundle.rglob('*') if x.is_file()}=={r['bundle_path'] for r in rows}
    for r in rows:verify_bytes(r,(bundle/r['bundle_path']).read_bytes())
    try:verify_bytes(rows[0],(bundle/rows[0]['bundle_path']).read_bytes()+b'\n')
    except AssertionError:pass
    else:raise AssertionError('changed blob accepted')
    mods=[r for r in rows if r['kind']=='hia'];assert len(mods)==6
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
    def get(l):
        f=getattr(l,m['entries'][0]);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs];linux=bundle/'linux';text=lambda p:(linux/p).read_text()
    pelt=text('kernel/sched/pelt.c');hp=text('kernel/sched/pelt.h');coeff=text('kernel/sched/sched-pelt.h');math=text('include/linux/math64.h');sched=text('include/linux/sched.h')
    def extract(s,pattern):v=re.search(pattern,s,re.S|re.M);assert v;return v.group(0)+'\n'
    parsed=tuple(int(x,16) for x in re.findall(r'0x[0-9a-f]{8}',coeff));assert len(parsed)==32 and parsed[0]==MASK32
    loadavgmax=int(re.search(r'#define LOAD_AVG_MAX\s+(\d+)',coeff).group(1));assert loadavgmax==47742
    c='''#include <stdint.h>
typedef uint64_t u64;typedef uint32_t u32;
#define ____cacheline_aligned __attribute__((aligned(64)))
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
_Static_assert(sizeof(unsigned long)==8,"LP64 only");
'''+coeff.replace('#include <linux/types.h>','')+extract(sched,r'^# define SCHED_FIXEDPOINT_SHIFT[^\n]*')+extract(sched,r'^# define SCHED_CAPACITY_SHIFT[^\n]*')+extract(sched,r'struct sched_avg \{[\s\S]*?\} ____cacheline_aligned;')+extract(math,r'static __always_inline u64 mul_u64_u32_shr[\s\S]*?\n\}')+extract(pelt,r'static u64 decay_load[\s\S]*?\n\}')+extract(pelt,r'static u32 __accumulate_pelt_segments[\s\S]*?\n\}')+extract(pelt,r'static __always_inline u32\naccumulate_sum[\s\S]*?\n\}')+extract(hp,r'#define PELT_MIN_DIVIDER[^\n]*\n\nstatic inline u32 get_pelt_divider[\s\S]*?\n\}')+extract(math,r'static inline u64 div_u64_rem[\s\S]*?\n\}')+extract(math,r'static inline u64 div_u64\(u64 dividend[\s\S]*?\n\}')+extract(pelt,r'static __always_inline void\n___update_load_avg[\s\S]*?\n\}')+'''
void oracle(const u64 *in,u64 *out){
 struct sched_avg sa={.period_contrib=(u32)in[1],.load_sum=in[2],.runnable_sum=in[3],.util_sum=(u32)in[4]};
 out[0]=accumulate_sum(in[0],&sa,in[5],in[6],(int)in[7]);
 out[1]=sa.load_sum;out[2]=sa.runnable_sum;out[3]=sa.util_sum;out[4]=sa.period_contrib;
 ___update_load_avg(&sa,in[8]);out[5]=get_pelt_divider(&sa);out[6]=sa.load_avg;out[7]=sa.runnable_avg;out[8]=sa.util_avg;
}
'''
    ref=[];cp=b/'original-copied-statistical.c';cp.write_text(c)
    for opt,san in [('O0',False),('O2',False),('O1',True)]:
        so=b/f'orig-{opt}.so';run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),cp,'-o',so]);f=C.CDLL(str(so)).oracle;f.argtypes=[C.POINTER(C.c_uint64)]*2;f.restype=None;ref.append(f)
    def model(row):
        delta,period,oldl,oldr,oldu,load,runnable,running,w=row
        if period>1023 or oldu>MASK32 or running>1 or (not load and (runnable or running)):return ERR,None,None
        total=(delta+period)&MASK64;n,p=divmod(total,1024);contrib=delta&MASK32
        def decay(v,n):return 0 if n>2016 else ((v>>(n//32))*parsed[n%32])>>32
        if n:
            oldl,oldr,oldu=(decay(v,n) for v in (oldl,oldr,oldu))
            if load:contrib=(decay(1024-period,n)+loadavgmax-decay(loadavgmax,n)-1024+p)&MASK32
        l=(oldl+load*contrib)&MASK64;r=(oldr+runnable*contrib*1024)&MASK64;u=(oldu+running*contrib*1024)&MASK32
        d=loadavgmax-1024+p
        return 0,(n&MASK32,l,r,u,p,d,((w*l)&MASK64)//d,r//d,u//d),(w,l,r,u,p)
    def original(f,row):
        v=(C.c_uint64*9)(*row);o=(C.c_uint64*9)();f(v,o);return tuple(o)
    def native(f,row,il=72,sl=40,ol=72,skew=0):
        off=19+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<9Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*80+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*112+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
        n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);x,z=bytes(w),bytes(o)
        assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+40:]==w0[off+40:] and z[:off]==o0[:off] and z[off+72:]==o0[off+72:]
        if n==ERR:assert x==w0 and z==o0;return n,None,None
        assert n==0;return n,struct.unpack('<9Q',z[off:off+72]),struct.unpack('<5Q',x[off:off+40])
    rng=random.Random(0x7732);digest=hashlib.sha256();cases=guards=0;periods=set();wrapped=0;long=0
    inputs=[(d,p,MASK64,MASK64-1,MASK32,load,runnable,running,w) for p in range(1024) for d in (1023-p,1024-p) for load,runnable,running,w in ((0,0,0,MASK64),(1,1,1,1024))]
    inputs += [(d,p,MASK64,MASK64-1,MASK32,1,1,1,MASK64) for p in (0,1,511,1023) for d in (2016*1024-p,2017*1024-p,((1<<32)*1024-p)&MASK64,(-p)&MASK64,MASK64)]
    inputs += [(rng.randrange(1<<64),rng.randrange(1024),rng.randrange(1<<64),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1,1<<64),rng.randrange(1<<64),rng.randrange(2),rng.randrange(1<<64)) for _ in range(128)]
    for j,row in enumerate(inputs):
        want=model(row);assert want[0]==0 and all(original(f,row)==want[1] for f in ref) and all(native(f,row,skew=j%8)==want for f in fs);cases+=1
        periods.add(row[1]);wrapped+=int(row[0]+row[1]>MASK64);long+=int(((row[0]+row[1])&MASK64)//1024>2016);digest.update(struct.pack('<23Q',*row,*want[1],*want[2]))
    for row in ((1,1024,0,0,0,0,0,0,0),(1,0,0,0,MASK32+1,0,0,0,0),(1,0,0,0,0,0,0,2,0),(1,0,0,0,0,0,1,0,0)):
        assert all(native(f,row)==(ERR,None,None) for f in fs);guards+=1
    for il,sl,ol in ((71,40,72),(73,40,72),(72,39,72),(72,41,72),(72,40,71),(72,40,73)):
        assert all(native(f,inputs[0],il,sl,ol)==(ERR,None,None) for f in fs);guards+=1
    missing=[]
    for name in ('linux_sched_pelt_accumulate_values_lp64_v2','linux_sched_pelt_average_lp64_v2','linux_div_u64_scalar_v1'):
        proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(x) for x in objects[0] if x.stem!=name]],capture_output=True);assert proc.returncode and name in proc.stderr.decode();missing.append(name)
    result=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths_verified=len(m['rows']),native_objects=len(mods),typed_relocations=sum(sum(r['typed_relocations'].values()) for r in mods),cold_same_order_link_sha256=sha(cold[0].read_bytes()),reverse_order_link_sha256=sha(rev.read_bytes()),cold_objects_and_images_identical=True,reverse_order_semantics_pass=True,comparison_cases=cases,all_initial_period_residues=len(periods),wrapped_delta_plus_period_cases=wrapped,decay_beyond_cutoff_cases=long,original_c_source_sha256=sha(c.encode()),original_c_profiles=['O0','O2','UBSan'],shape_domain_refusals=guards,missing_provider_refusals=missing,changed_blob_rejected=True,transcript_sha256=digest.hexdigest(),compiler_sha256=m['compiler_sha256'],live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
