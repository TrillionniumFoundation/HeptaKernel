#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied five raw meminfo arithmetic fields via existing typed KiB provider."""
import argparse,ctypes as C,hashlib,json,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import objbuild,linked,export,call
ROOT=Path(__file__).resolve().parents[1]
NAME='linux_sched_meminfo_numeric_fields_lp64_v1';SRC=ROOT/'src'/(NAME+'.hepta')
LOCK=ROOT/'compatibility/native-linux-sched-meminfo-numeric-fields-v1-source-lock.json';FIX=ROOT/'tests/linux_reference/sched_meminfo_numeric_fields_locked'
PROVIDER='native_linux_meminfo_pages_kib_value_v1'
PROFILES=(12,14,16)
def model(row):
    aa,af,ia,iff,reclaim,unreclaim,total,high,free,highfree,p=row
    if p not in PROFILES:return ERR,None
    raw=(aa+af,ia+iff,total-high,free-highfree,reclaim+unreclaim)
    return 0,tuple((v<<(p-10))&MAX for v in raw)
def check(a):
    l=json.loads(LOCK.read_text());assert l['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    def ident(p,e):
        data=p.read_bytes();assert (len(data),sha(data),blob(data))==(e['bytes'],e['sha256'],e['blob'])
    ident(ROOT/l['fixture']['path'],l['fixture'])
    if a.original:
        for name,file in [('fs/proc/meminfo.c','meminfo.c'),('include/uapi/linux/sysinfo.h','sysinfo.h')]:ident(a.original/file,l['originals'][name])
        d=(a.original/'meminfo.c').read_bytes();h=(a.original/'sysinfo.h').read_bytes()
        patterns=[rb'\tshow_val_kb\(m, "Active:[^\n]*\n[^\n]*?\);',rb'\tshow_val_kb\(m, "Inactive:[^\n]*\n[^\n]*?\);',
          rb'\tshow_val_kb\(m, "LowTotal:[^\n]*\);',rb'\tshow_val_kb\(m, "LowFree:[^\n]*\);',rb'\tshow_val_kb\(m, "Slab:[^\n]*\);']
        assert b'\n'.join(re.search(p,d).group(0) for p in patterns)+b'\n'==(FIX/'statements.c').read_bytes()
        for n in (b'totalram',b'totalhigh',b'freeram',b'freehigh'):assert re.search(rb'__kernel_ulong_t\s+'+n+rb';',h)
        assert re.search(rb'unsigned long pages\[NR_LRU_LISTS\];',d) and re.search(rb'unsigned long sreclaimable, sunreclaim;',d)
    ext=l['external_provider'];root=a.provider_root
    pb=(root/ext['source_path']).read_bytes();el=(root/ext['source_lock_path']).read_bytes();rec=(root/ext['evidence_path']).read_bytes()
    assert sha(pb)==ext['source_sha256'] and blob(pb)==ext['source_blob'] and blob(el)==ext['source_lock_blob'] and blob(rec)==ext['evidence_blob']
    rr=json.loads(rec);assert rr['status']=='PASS' and rr['commands']['native-compiler-0']['stdout']['sha256']==ext['object_sha256']
    fixture=root/'tests/fixtures/linux_meminfo_display_values_v1';j=json.loads(el)
    show=(fixture/'show_kb.inc').read_bytes();page=(fixture/'page_shift.inc').read_bytes()
    for n,data in [('show_kb.inc',show),('page_shift.inc',page)]:
        assert sha(data)==j['exact_excerpts'][n]['sha256'] and len(data)==j['exact_excerpts'][n]['bytes']
    if a.original:
        d=(a.original/'meminfo.c').read_bytes();assert re.search(rb'static void show_val_kb[\s\S]*?\n\}',d).group(0)+b'\n'==show
    return ext,pb,show,page
def caller(compiler,src,b,label):
    obj=b/(label+'.o');obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert run(['nm','-u',obj]).decode().split()==['U',PROVIDER]
    rel=[l for l in run(['readelf','-Wr',obj]).decode().splitlines() if 'R_X86_64_' in l]
    assert len(rel)==5 and all('R_X86_64_PLT32' in l and PROVIDER in l for l in rel);return obj
def oracle(b,profile,opt,show,page,san=False):
    label=f'{profile}-{opt}'+('-ubsan' if san else '');p=b/(label+'.c')
    p.write_bytes(b'''
#include <stdint.h>
#include <stddef.h>
_Static_assert(sizeof(long)==8,"LP64 only");
enum { LRU_ACTIVE_ANON,LRU_ACTIVE_FILE,LRU_INACTIVE_ANON,LRU_INACTIVE_FILE };
struct seq_file { uint64_t *out;unsigned int index; };
static void seq_put_decimal_ull_width(struct seq_file*m,const char*s,unsigned long long n,unsigned int w){(void)s;(void)w;m->out[m->index++]=n;}
static void seq_write(struct seq_file*m,const char*s,size_t n){(void)m;(void)s;(void)n;}
'''+page+show+b'''
void oracle(const uint64_t *in,uint64_t*out){
 struct seq_file local={.out=out};struct seq_file*m=&local;
 unsigned long pages[]={in[0],in[1],in[2],in[3]};
 unsigned long sreclaimable=in[4],sunreclaim=in[5];
 struct {unsigned long totalram,totalhigh,freeram,freehigh;} i={in[6],in[7],in[8],in[9]};
'''+(FIX/'statements.c').read_bytes()+b'''
}
''')
    lib=b/(label+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,f'-DCONFIG_PAGE_SHIFT={profile}','-shared','-fPIC',*flags,p,'-o',lib])
    f=C.CDLL(str(lib)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    i=(C.c_uint64*11)(*row);o=(C.c_uint64*5)();f(i,o);return tuple(o)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--provider-root',type=Path,required=True,help='exact existing #434 checkout with provider source, lock, fixtures and evidence')
    p.add_argument('--original',type=Path);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
    compiler=a.compiler.resolve();assert sha(compiler.read_bytes())==PIN;ext,pb,show,page=check(a)
    src=SRC.read_bytes();ps=[objbuild(compiler,pb,b,'provider-'+v) for v in ('a','b')];xs=[caller(compiler,src,b,'caller-'+v) for v in ('a','b')]
    assert ps[0].read_bytes()==ps[1].read_bytes() and xs[0].read_bytes()==xs[1].read_bytes() and sha(ps[0].read_bytes())==ext['object_sha256']
    missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(xs[0])],capture_output=True)
    assert missing.returncode and PROVIDER in missing.stderr.decode()
    libs=[linked([xs[i],ps[i]],b,'linked-'+str(i)) for i in range(2)]
    assert (b/'linked-0.so').read_bytes()==(b/'linked-1.so').read_bytes()
    fs=[export(v,NAME) for v in libs];cs={pr:[oracle(b,pr,o,show,page,san) for o,san in [('O0',False),('O2',False),('O1',True)]] for pr in PROFILES}
    rng=random.Random(0x6b1)
    rows=[tuple([v]*10+[pr]) for v in (0,1,1024,1<<63,MAX) for pr in PROFILES]
    rows.extend(tuple([MAX,1,0,MAX,MAX,MAX,0,1,1,2,pr]) for pr in PROFILES)
    rows.extend(tuple([1 if i==j else 0 for i in range(10)]+[pr]) for j in range(10) for pr in PROFILES)
    rows.extend(tuple(rng.randrange(1<<64) for _ in range(10))+(rng.choice(PROFILES),) for _ in range(4096))
    digest=hashlib.sha256();wrap=underflow=0
    for k,row in enumerate(rows):
        want=model(row)
        assert all(cref(c,row)==want[1] for c in cs[row[-1]]) and all(call(f,row,5,skew=k%8)==want for f in fs)
        wrap+=int(any(row[i]+row[i+1]>MAX for i in (0,2,4)));underflow+=int(row[6]<row[7] or row[8]<row[9])
        digest.update(struct.pack('<16Q',*row,*want[1]))
    bad=[(0,)*10+(pr,) for pr in (0,10,11,13,15,17,MAX)]
    for row in bad:assert all(call(f,row,5)==(ERR,None) for f in fs)
    shapes=0
    for il in (0,1,87,88,89,100):
        for ol in (0,1,39,40,41,80):
            if (il,ol)!=(88,40):assert call(fs[0],rows[0],5,il,ol)==(ERR,None);shapes+=1
    muts={
      'active_sum':(b'active_sum:u64 = int.add.wrap(aa,af)',b'active_sum:u64 = int.sub.wrap(aa,af)',(1,2,0,0,0,0,0,0,0,0,12)),
      'low_total':(b'lowtotal:u64 = int.sub.wrap(total,high)',b'lowtotal:u64 = int.add.wrap(total,high)',(0,0,0,0,0,0,1,2,0,0,14)),
      'slab_sum':(b'slab_sum:u64 = int.add.wrap(reclaim,unreclaim)',b'slab_sum:u64 = int.sub.wrap(reclaim,unreclaim)',(0,0,0,0,1,2,0,0,0,0,16)),
      'page_profile':(b'p14:u64 = const() {"value":14}',b'p14:u64 = const() {"value":13}',(0,)*10+(14,))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert src.count(old)==1;mo=caller(compiler,src.replace(old,new),b,'mut-'+label)
        mut=export(linked([mo,ps[0]],b,'mut-'+label),NAME);assert call(mut,row,5)!=model(row),label;detected.append(label)
    wrong=pb.replace(b'ten:u64 = const() {"value":10}',b'ten:u64 = const() {"value":11}',1)
    mo=objbuild(compiler,wrong,b,'wrong-provider');assert sha(wrong)!=ext['source_sha256'] and sha(mo.read_bytes())!=ext['object_sha256']
    mut=export(linked([xs[0],mo],b,'wrong-provider'),NAME);row=(1,)*10+(12,)
    assert call(mut,row,5)!=model(row);detected.append('same_name_kib_provider')
    report={'status':'PASS','scope':'pure supplied five meminfo numeric sum/difference display fields only, no actual memory or system state',
      'comparison_cases':len(rows),'raw_add_wrap_rows':wrap,'raw_sub_underflow_rows':underflow,'domain_refusals':len(bad),'shape_refusals':shapes,
      'compiled_mutants_detected':detected,'page_shift_profiles':list(PROFILES),'typed_relocations':5,
      'provider_refusals':['missing_provider_link','wrong_provider_identity'],'native_cold_objects_identical':True,'linked_shared_cold_identical':True,
      'provider_identities':{'meminfo_kib':{'source':sha(pb),'object':sha(ps[0].read_bytes()),'remote_commit':ext['remote_commit'],'remote_blob':ext['source_blob']}},
      'source_sha256':sha(src),'native_object_sha256':sha(xs[0].read_bytes()),'linked_shared_sha256':sha((b/'linked-0.so').read_bytes()),
      'source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'full_upstream_verified':bool(a.original),
      'transcript_sha256':digest.hexdigest(),'live_scheduler_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
