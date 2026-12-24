#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied numerical proc loadavg fields only, no proc or process state access."""
import argparse,ctypes as C,hashlib,json,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_values_lp64_v1_native import check as check_base,FIX as BASE_FIX
from test_linux_sched_avenrun_values_lp64_v1_native import check as check_avr,FIX as AVR_FIX
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_loadavg_fields_lp64_v1'
SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-loadavg-fields-v1-source-lock.json'
FIX=ROOT/'tests/linux_reference/sched_loadavg_fields_locked'
def model(row):
    rounded=[(v+2048//200)&MAX for v in row]
    return tuple(v for x in rounded for v in (x//2048,((x%2048)*100)//2048))
def check(orig):
    check_base(orig);check_avr(orig)
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    for e in l['fixtures']:ident(ROOT/e['path'],e)
    if orig:
        for name,n in [('fs/proc/loadavg.c','proc-loadavg.c'),('kernel/sched/loadavg.c','loadavg.c'),('include/linux/sched/loadavg.h','loadavg.h')]:ident(orig/n,l['originals'][name])
        d=(orig/'proc-loadavg.c').read_bytes()
        assert re.search(rb'\tget_avenrun\(avnrun, FIXED_1/200, 0\);',d).group(0)+b'\n'==(FIX/'offset-statement.c').read_bytes()
        assert re.search(rb'\t\tLOAD_INT\(avnrun\[0\]\), LOAD_FRAC\(avnrun\[0\]\),\n\t\tLOAD_INT\(avnrun\[1\]\), LOAD_FRAC\(avnrun\[1\]\),\n\t\tLOAD_INT\(avnrun\[2\]\), LOAD_FRAC\(avnrun\[2\]\),',d).group(0)+b'\n'==(FIX/'numeric-fields.c').read_bytes()
def oracle(b,opt,san=False):
    label=opt+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
_Static_assert(sizeof(long)==8,"LP64 only");
'''+(BASE_FIX/'loadavg.h').read_bytes()+b'''
unsigned long avenrun[3];
'''+AVR_FIX.read_bytes()+b'''
void oracle(const uint64_t *in,uint64_t *out){
 for(int i=0;i<3;i++)avenrun[i]=in[i];
 unsigned long avnrun[3];
'''+(FIX/'offset-statement.c').read_bytes()+b'''
 unsigned long numeric[]={
'''+(FIX/'numeric-fields.c').read_bytes()+b'''
 };
 for(int i=0;i<6;i++)out[i]=numeric[i];
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*3)(*row);o=(C.c_uint64*6)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;check(a.original)
    cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)]
    src=SRC.read_bytes();x=objbuild(compiler,src,b,'cold-a');y=objbuild(compiler,src,b,'cold-b');assert x.read_bytes()==y.read_bytes()
    specs={'avenrun':('linux_sched_avenrun_values_lp64_v1','native-linux-sched-avenrun-values-v1-20261224'),
           'loadavg':('linux_sched_loadavg_values_lp64_v1','native-linux-sched-loadavg-values-v1-20261224')}
    providers={};objs=[]
    for k,(name,folder) in specs.items():
        s=(ROOT/'src'/(name+'.hepta')).read_bytes();o=objbuild(compiler,s,b,k)
        r=json.loads((ROOT/'validation'/folder/'receipt.json').read_text())
        assert sha(s)==r['source_sha256'] and sha(o.read_bytes())==r['native_object_sha256']
        providers[k]={'source':sha(s),'object':sha(o.read_bytes())};objs.append(o)
    libs=[linked([z,*objs],b,'linked-'+str(i)) for i,z in enumerate((x,y))]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(l,NAME) for l in libs];avr=export(libs[0],specs['avenrun'][0]);avg=export(libs[0],specs['loadavg'][0])
    rows=[(i,j,k) for i in (0,1,10,2037,2038,2047,2048,MAX-10,MAX-9,MAX)
            for j in (0,1023,1024,2047,2048,MAX)
            for k in (0,1,1023,2048,MAX)]
    # Sweep each residue on all distinct numeric lanes, including carry and full-width wrap.
    rows.extend((v,2048+v,MAX-2047+v) for v in range(2048))
    rng=random.Random(0x10f1);rows.extend(tuple(rng.randrange(1<<64) for _ in range(3)) for _ in range(4096))
    digest=hashlib.sha256()
    for i,row in enumerate(rows):
        want=model(row);assert all(cref(c,row)==want for c in cs)
        assert all(call(f,row,6,skew=i%8)==(0,want) for f in fs)
        rc,rounded=call(avr,row+(10,0),3);assert rc==0
        fields=[]
        for v in rounded:
            r,o=call(avg,(v,0,0,0,0),6);assert r==0;fields.extend(o[4:])
        assert tuple(fields)==want
        digest.update(struct.pack('<9Q',*row,*want))
    shapes=0
    for il in (0,1,23,24,25,80):
        for ol in (0,1,47,48,49,64):
            if (il,ol)!=(24,48):assert call(fs[0],rows[0],6,il,ol)==(ERR,None);shapes+=1
    muts={
       'round_offset':(b'rounding:u64 = const() {"value":10}',b'rounding:u64 = const() {"value":9}',(2038,0,0)),
       'decimal_scale':(b'hundred:u64 = const() {"value":100}',b'hundred:u64 = const() {"value":99}',(2037,0,0)),
       'frac_mask':(b'mask:u64 = const() {"value":2047}',b'mask:u64 = const() {"value":2046}',(11,0,0)),
       'lane_order':(b'ci2:u64 = call(cr)',b'ci2:u64 = call(br)',(0,0,2048))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=objbuild(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo],b,'mut-'+label),NAME);assert call(mut,row,6)!=(0,model(row)),label;detected.append(label)
    report={'status':'PASS','scope':'pure supplied three loadavg numeric presentation fields only, no proc/process/kernel access',
      'comparison_cases':len(rows),'shape_refusals':shapes,'compiled_mutants_detected':detected,
      'native_cold_objects_identical':True,'linked_shared_cold_identical':True,'crosschecked_provider_identities':providers,
      'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,
      'full_upstream_verified':bool(a.original),'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
