#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied arithmetic reduction of one bounded statistical lane, no CPU/state access."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_psi_avgs_lp64_v1_native import FIX as AVG_FIX,LOCK as AVG_LOCK
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_psi_weighted_sample_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-psi-weighted-sample-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_psi_weighted_sample_locked';M32=(1<<32)-1
PROVIDER='linux_div_u64_scalar_v1'
def model(row):
    n=row[0]
    if n>8:return ERR,None
    pairs=list(zip(row[1::2],row[2::2]))[:n]
    if any(t>M32 or w>M32 for t,w in pairs):return ERR,None
    total=sum(w for t,w in pairs)&MAX;delta=sum(t*w for t,w in pairs)&MAX
    denom=max(total,1)&M32
    if not denom:return ERR,None
    return 0,(delta,total,delta//denom)
def pack(pairs,n=None):
    pairs=list(pairs);assert len(pairs)<=8
    return (len(pairs) if n is None else n,)+tuple(v for pair in pairs+[(0,0)]*(8-len(pairs)) for v in pair)
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        d=p.read_bytes();assert (len(d),sha(d),blob(d))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    base=json.loads(AVG_LOCK.read_text())
    for e in base['fixtures']:ident(ROOT/e['path'],e)
    if a.psi_original:
        p=a.psi_original/'psi.c';h=a.minmax_original/'minmax.h';m=a.math_original/'math64.h'
        ident(p,l['originals']['kernel/sched/psi.c']);ident(h,l['originals']['include/linux/minmax.h'])
        ident(m,base['originals']['include/linux/math64.h'])
        d=p.read_bytes()
        assert re.search(rb'\t\tnonidle_total \+= nonidle;\n\n\t\tfor \(s = 0; s < PSI_NONIDLE; s\+\+\)\n\t\t\tdeltas\[s\] \+= \(u64\)times\[s\] \* nonidle;',d).group(0)+b'\n'==(FIX/'weighted-statements.c').read_bytes()
        assert re.search(rb'div_u64\(deltas\[s\], max\(nonidle_total, 1UL\)\)',d).group(0)+b'\n'==(FIX/'normalize-expression.c').read_bytes()
    ext=base['external_div_provider'];p=ROOT/ext['source_path'];r=ROOT/ext['receipt_path']
    assert blob(p.read_bytes())==ext['source_blob'] and sha(p.read_bytes())==ext['source_sha256'] and blob(r.read_bytes())==ext['receipt_blob']
    return ext
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U','native_'+PROVIDER]
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==1 and 'R_X86_64_PLT32' in rel[0] and 'native_'+PROVIDER in rel[0];return obj
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint64_t u64;typedef uint32_t u32;
_Static_assert(sizeof(long)==8,"LP64 only");
#define PSI_NONIDLE 1
/* Original operands are unsigned long: typed single-evaluation max shim. */
#define max(a,b) ({__typeof__(a) _a=(a);__typeof__(b) _b=(b);_a>_b?_a:_b;})
'''+(AVG_FIX/'div-u64.c').read_bytes()+b'''
void oracle(const u64 *in,u64 *out){
 unsigned long nonidle_total=0;u64 deltas[1]={0};int s;
 for(u64 i=0;i<in[0];i++){
   u32 times[1]={(u32)in[1+2*i]},nonidle=(u32)in[2+2*i];
'''+(FIX/'weighted-statements.c').read_bytes()+b'''
 }
 s=0;out[0]=deltas[0];out[1]=nonidle_total;out[2]=
'''+(FIX/'normalize-expression.c').read_bytes()+b''';
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*17)(*row);o=(C.c_uint64*3)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    for n in ('psi','minmax','math'):p.add_argument('--'+n+'-original',type=Path)
    a=p.parse_args();vs=[getattr(a,n+'_original') for n in ('psi','minmax','math')];assert all(vs) or not any(vs)
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext=check(a)
    src=SRC.read_bytes();pb=(ROOT/ext['source_path']).read_bytes()
    ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')];xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and xs[0].read_bytes()==xs[1].read_bytes() and sha(ps[0].read_bytes())==ext['object_sha256']
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    libs=[linked([xs[i],ps[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    rng=random.Random(0x7153)
    rows=[pack([]),pack([(M32,0)]*8),pack([(M32,M32)]*8),pack([(1,M32),(1,1)]),pack([(1,M32),(1,2)])]
    edge=[0,1,2,1023,1024,1<<31,M32-1,M32]
    rows.extend(pack([(t,w)]*n) for t in edge for w in edge for n in range(9))
    rows.extend(pack([(rng.randrange(1<<32),rng.randrange(1<<32)) for _ in range(rng.randrange(9))]) for _ in range(4096))
    rows.extend([pack([],9),pack([],MAX),pack([(M32+1,0)]),pack([(0,M32+1)]),pack([(1,1),(MAX,MAX)],1)])
    digest=hashlib.sha256();valid=invalid=narrow=wrap=empty=0
    for i,row in enumerate(rows):
        want=model(row)
        if want[0]==0:
            valid+=1;assert all(cref(c,row)==want[1] for c in cs)
            pairs=list(zip(row[1::2],row[2::2]))[:row[0]]
            narrow+=int(want[1][1]>M32);wrap+=int(sum(t*w for t,w in pairs)>MAX);empty+=int(want[1][1]==0)
        else:invalid+=1
        assert all(call(f,row,3,skew=i%8)==want for f in fs)
        digest.update(struct.pack('<21Q',*row,want[0],*(want[1] if want[1] else (0,0,0))))
    shapes=0
    for il in (0,1,135,136,137,200):
        for ol in (0,1,23,24,25,48):
            if (il,ol)!=(136,24):assert call(fs[0],rows[0],3,il,ol)==(ERR,None);shapes+=1
    muts={
       'product':(b'product:u64 = int.mul.wrap(at,awt)',b'product:u64 = int.add.wrap(at,awt)',pack([(2,3)])),
       'sum':(b'sum:u64 = int.add.wrap(asum,product)',b'sum:u64 = int.sub.wrap(asum,product)',pack([(2,3)])),
       'weight_sum':(b'weights:u64 = int.add.wrap(aw,awt)',b'weights:u64 = int.sub.wrap(aw,awt)',pack([(2,3)])),
       'width_max':(b'tok:bool = compare.le(time,max32)',b'tok:bool = compare.lt(time,max32)',pack([(M32,1)]))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=caller(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo,ps[0]],b,'mut-'+label),NAME);assert call(mut,row,3)!=model(row),label;detected.append(label)
    report={'status':'PASS','scope':'pure bounded supplied weighted statistical reduction of one lane only, no CPU enumeration, actual PSI or state update',
      'comparison_cases':len(rows),'valid_original_c_cases':valid,'domain_refusals':invalid,'narrowed_nonzero_weight_sum_cases':narrow,
      'wrapped_weighted_sum_cases':wrap,'zero_weight_sum_cases':empty,'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'typed_relocations':1,'missing_provider_link_rejected':True,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'provider_identities':{'div_u64':{'source':sha(pb),'object':sha(ps[0].read_bytes()),'remote_commit':ext['commit'],'remote_blob':ext['source_blob']}},
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.psi_original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
