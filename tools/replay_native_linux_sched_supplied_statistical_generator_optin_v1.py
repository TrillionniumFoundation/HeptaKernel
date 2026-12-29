#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline replay from exact remote ordinary numerical source bundle; no kernel runtime."""
import argparse,ctypes as C,decimal,hashlib,json,random,re,struct,subprocess,sys
from pathlib import Path
sys.dont_write_bytecode=True
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-statistical-generator-optin-v1.json'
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
    rows=m['rows'];assert len(rows)==6 and len({r['bundle_path'] for r in rows})==6
    assert {str(x.relative_to(bundle)) for x in bundle.rglob('*') if x.is_file()}=={r['bundle_path'] for r in rows}
    for r in rows:verify_bytes(r,(bundle/r['bundle_path']).read_bytes())
    try:verify_bytes(rows[0],(bundle/rows[0]['bundle_path']).read_bytes()+b'\n')
    except AssertionError:pass
    else:raise AssertionError('changed blob accepted')
    mods=[r for r in rows if r['kind']=='hia'];assert len(mods)==2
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
    linux=bundle/'linux';gen=linux/'Documentation/scheduler/sched-pelt.c';header=(linux/'kernel/sched/sched-pelt.h').read_text()
    table=tuple(int(z,16) for z in re.findall(r'0x[0-9a-f]{8}',header));assert len(table)==32
    period=int(re.search(r'#define LOAD_AVG_PERIOD\s+(\d+)',header).group(1));maximum=int(re.search(r'#define LOAD_AVG_MAX\s+(\d+)',header).group(1))
    assert period==32 and maximum==47742
    wrapper=b/'generator-wrapper.c';wrapper.write_text('void original_generator_main(void);\nint main(void){original_generator_main();return 0;}\n')
    outputs=[]
    for tag,opt,san in [('O0','O0',False),('O2','O2',False),('UBSan','O1',True)]:
        flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
        o=b/f'generator-{tag}.o';exe=b/f'generator-{tag}';run(['gcc','-'+opt,*flags,'-Dmain=original_generator_main','-c',gen,'-o',o]);run(['gcc','-'+opt,*flags,wrapper,o,'-lm','-o',exe]);out=run([exe]);(b/f'generator-{tag}.stdout').write_bytes(out);outputs.append(out)
        gt=tuple(int(z,16) for z in re.findall(rb'0x\s*([0-9a-f]+)',out));assert gt==table
        assert int(re.search(rb'#define LOAD_AVG_PERIOD\s+(\d+)',out).group(1))==period and int(re.search(rb'#define LOAD_AVG_MAX\s+(\d+)',out).group(1))==maximum
    assert outputs[0]==outputs[1]==outputs[2]
    with decimal.localcontext() as ctx:
        ctx.prec=100;D=decimal.Decimal
        independent=tuple(int(D(MASK32)*(D(2)**(-D(i)/D(period)))) for i in range(period))
    assert independent==table
    x=1024;steps=0
    while True:
        z=((x*table[1])>>32)+1024;steps+=1
        if z==x:break
        assert z>x;x=z
    assert x==maximum
    pelt=(linux/'kernel/sched/pelt.c').read_text();math=(linux/'include/linux/math64.h').read_text()
    def extract(s,pattern):v=re.search(pattern,s,re.S|re.M);assert v;return v.group(0)+'\n'
    c='''#include <stdint.h>
typedef uint64_t u64;typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define unlikely(x) (x)
'''+header.replace('#include <linux/types.h>','')+extract(math,r'static __always_inline u64 mul_u64_u32_shr[\s\S]*?\n\}')+extract(pelt,r'static u64 decay_load[\s\S]*?\n\}')+extract(pelt,r'static u32 __accumulate_pelt_segments[\s\S]*?\n\}')+'''
u64 decay(u64 v,u64 n){return decay_load(v,n);}
u32 segments(u64 n,u32 a,u32 b){return __accumulate_pelt_segments(n,a,b);}
'''
    ref=[];cp=b/'original-scalars.c';cp.write_text(c)
    for opt,san in [('O0',False),('O2',False),('O1',True)]:
        so=b/f'orig-{opt}.so';run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),cp,'-o',so]);lib=C.CDLL(str(so));f=lib.decay;f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64;g=lib.segments;g.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];g.restype=C.c_uint32;ref.append((f,g))
    native=[]
    for l in libs:
        f=getattr(l,m['entries'][0]);f.argtypes=[C.c_uint64]*2;f.restype=C.c_uint64
        g=getattr(l,m['entries'][1]);g.argtypes=[C.c_uint64,C.c_uint32,C.c_uint32];g.restype=C.c_uint32
        native.append((f,g))
    def decay(v,n):return 0 if n>period*63 else ((v>>(n//period))*table[n%period])>>32
    digest=hashlib.sha256();nd=ns=0;coefficient_observed=0
    for n in list(range(period*63+1))+[period*63+1,MASK64]:
        for v in (0,1,1<<32,1<<63,MASK64):
            z=decay(v,n);assert all(f(v,n)==z for f,g in ref+native);nd+=1;digest.update(struct.pack('<3Q',v,n,z))
            if v==(1<<32) and n<period:assert z==table[n];coefficient_observed+=1
        for a,d in ((0,0),(1024,1023),(MASK32,MASK32)):
            z=(decay(a,n)+maximum-decay(maximum,n)-1024+d)&MASK32;assert all(g(n,a,d)==z for f,g in ref+native);ns+=1;digest.update(struct.pack('<QI3I',n,a,d,z,0))
    proc=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(x) for x in objects[0] if 'segments' in x.stem]],capture_output=True);assert proc.returncode and 'native_linux_sched_pelt_decay_scalar_v1' in proc.stderr.decode()
    result=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths_verified=len(m['rows']),native_objects=len(mods),typed_relocations=sum(sum(r['typed_relocations'].values()) for r in mods),cold_same_order_link_sha256=sha(cold[0].read_bytes()),reverse_order_link_sha256=sha(rev.read_bytes()),cold_objects_and_images_identical=True,reverse_order_semantics_pass=True,upstream_generator_stdout_sha256=sha(outputs[0]),upstream_generator_O0_O2_UBSan_identical=True,table_entries=len(table),native_generator_coefficient_observations=coefficient_observed,independent_decimal_table_matches=True,derived_integer_recurrence_steps=steps,derived_fixed_point=maximum,decay_cases=nd,segment_cases=ns,comparison_cases=nd+ns,original_c_source_sha256=sha(c.encode()),actual_missing_provider_link_refused=True,changed_blob_rejected=True,transcript_sha256=digest.hexdigest(),compiler_sha256=m['compiler_sha256'],live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
