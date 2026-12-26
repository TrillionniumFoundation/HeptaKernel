#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied 3-sample window min/max statistics only; no live clock/network."""
import argparse,ctypes as C,hashlib,json,random,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1];M32=(1<<32)-1
NAME='linux_sched_win_minmax_copy_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-win-minmax-v1-source-lock.json';FIX=ROOT/'tests/linux_reference/sched_win_minmax_locked'
def model(row,hits=None):
    mode,win,t,v,*raw=row
    if mode>1 or any(x>M32 for x in row[1:]):return ERR,None
    s=[tuple(raw[i:i+2]) for i in range(0,6,2)];sample=(t,v)
    def better(x,y):return x<=y if mode==0 else x>=y
    def dt(s0):return (t-s0[0])&M32
    def hit(n):
        if hits is not None:hits[n]=hits.get(n,0)+1
    if better(v,s[0][1]) or dt(s[2])>win:
        s=[sample]*3;hit('reset')
    else:
        if better(v,s[1][1]):s[1:]=[sample,sample];hit('second_update')
        elif better(v,s[2][1]):s[2]=sample;hit('third_update')
        elapsed=dt(s[0])
        if elapsed>win:
            s=[s[1],s[2],sample]
            if dt(s[0])>win:s=[s[1],s[2],sample];hit('slide_twice')
            else:hit('slide_once')
        elif s[1][0]==s[0][0] and elapsed>win//4:s[1:]=[sample,sample];hit('quarter')
        elif s[2][0]==s[1][0] and elapsed>win//2:s[2]=sample;hit('half')
        else:hit('unchanged_subwindow')
    return 0,(s[0][1],)+tuple(v for pair in s for v in pair)
def check(orig):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if orig:
        for n,p in [('lib/win_minmax.c','win_minmax.c'),('include/linux/win_minmax.h','win_minmax.h')]:
            ident(orig/p,l['originals'][n]);assert (orig/p).read_bytes()==(FIX/p).read_bytes()
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    c=(FIX/'win_minmax.c').read_bytes().replace(b'#include <linux/module.h>',b'').replace(b'#include <linux/win_minmax.h>',b'')
    h=(FIX/'win_minmax.h').read_bytes().replace(b'#include <linux/types.h>',b'')
    p.write_bytes(b'''
#include <stdint.h>
typedef uint32_t u32;
#define unlikely(x) (x)
#define EXPORT_SYMBOL(x)
'''+h+c+b'''
void oracle(const uint64_t *in,uint64_t*out){
 struct minmax m={0};
 for(int i=0;i<3;i++){m.s[i].t=(u32)in[4+2*i];m.s[i].v=(u32)in[5+2*i];}
 out[0]=in[0]?minmax_running_max(&m,(u32)in[1],(u32)in[2],(u32)in[3]):
              minmax_running_min(&m,(u32)in[1],(u32)in[2],(u32)in[3]);
 for(int i=0;i<3;i++){out[1+2*i]=m.s[i].t;out[2+2*i]=m.s[i].v;}
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*10)(*row);o=(C.c_uint64*7)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,opt,san) for opt,san in [('O0',False),('O2',False),('O1',True)]]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    libs=[linked([z],b,'linked-'+str(i)) for i,z in enumerate((x,y))]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes();fs=[export(v,NAME) for v in libs]
    directed=[
       (0,8,1,0,0,5,0,5,0,5),(0,10,100,7,0,1,1,2,2,3),
       (0,10,12,4,0,1,5,2,8,3),(0,10,15,4,0,1,2,2,10,3),
       (0,8,3,4,0,1,0,1,0,1),(0,8,5,4,0,1,1,2,1,2),
       (0,10,1,2,0,1,0,3,0,4),(0,10,1,3,0,1,0,2,0,4),
       (0,10,1,1,0,1,0,1,0,1),(0,8,1,4,M32-3,1,M32-2,2,M32-1,3)]
    rows=directed+[tuple([1,]+[v if i not in (3,5,7,9) else M32-v for i,v in enumerate(row) if i!=0]) for row in directed]
    rng=random.Random(0x71a)
    rows.extend((rng.randrange(2),)+tuple(rng.randrange(1<<32) for _ in range(9)) for _ in range(8192))
    serial=0
    for mode in (0,1):
        for win in (0,1,8,31,1024,M32):
            t=M32-100;value=rng.randrange(1<<32);state=(t,value)*3
            for j in range(256):
                t=(t+rng.choice((0,1,2,4,16,64,1024)))&M32
                v=rng.choice([value,0,M32,rng.randrange(1<<32)])
                row=(mode,win,t,v)+state;rows.append(row);state=model(row)[1][1:];serial+=1
    hits={};digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(row,hits);assert all(cref(c,row)==want[1] for c in cs) and all(call(f,row,7,skew=i%8)==want for f in fs)
        digest.update(struct.pack('<17Q',*row,*want[1]))
    for category in ('reset','second_update','third_update','slide_once','slide_twice','quarter','half','unchanged_subwindow'):assert hits.get(category,0)>0,category
    bad=[]
    for index in range(10):
        row=[0]*10;row[index]=2 if index==0 else M32+1;bad.append(tuple(row))
    for row in bad:assert all(call(f,row,7)==(ERR,None) for f in fs)
    shapes=0
    for il in (0,1,79,80,81,100):
        for ol in (0,1,55,56,57,80):
            if (il,ol)!=(80,56):assert call(fs[0],rows[0],7,il,ol)==(ERR,None);shapes+=1
    muts={
      'min_tie':(b'r:bool = compare.le(ma,mb)',b'r:bool = compare.lt(ma,mb)',directed[8]),
      'second_slide':(b'twice:bool = compare.gt(dtnew,lw)',b'twice:bool = compare.lt(dtnew,lw)',directed[3]),
      'quarter':(b'qlimit:u64 = int.shr.checked(qw,two)',b'qlimit:u64 = int.shr.checked(qw,one)',directed[4]),
      'half':(b'late_elapsed:bool = compare.gt(adt,hlimit)',b'late_elapsed:bool = compare.lt(adt,hlimit)',directed[5]),
      'time_wrap':(b'r:u64 = bit.and(raw,mask)',b'r:u64 = bit.or(raw,mask)',directed[9])}
    detected=[]
    for label,(old,new,row) in muts.items():
        if label=='quarter':
            # Use literal shift constant changed, not an undefined value.
            old=b'two:u64 = const() {"value":2}';new=b'two:u64 = const() {"value":1}'
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,7)!=model(row),label;detected.append(label)
    report={'status':'PASS','scope':'ordinary supplied copied mathematical window min/max filter, no live time/network/kernel state',
      'comparison_cases':len(rows),'serial_copied_steps':serial,'branch_counts':hits,'domain_refusals':len(bad),'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
