#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied memory numeric fields→ordinary caller-supplied decimal lines, no real memory or proc."""
import argparse,ctypes as C,hashlib,json,random,subprocess,sys
from pathlib import Path
from test_linux_sched_meminfo_numeric_fields_lp64_v1_native import ROOT,NAME,check,model,PROFILES,PIN,MAX,ERR,sha,blob,run,FIX
from test_linux_sched_proc_stat_decimal_chain_v1_native import LOCK as SEQ_LOCK
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
KEY='linux_meminfo_display_values_v1';SEQ='linux_seq_decimal_values_v1'
LABELS=tuple(x.encode() for x in ('Active:         ','Inactive:       ','LowTotal:       ','LowFree:        ','Slab:           '))
SUFFIX=b' kB\n'
def line_model(values,cap):
    b=bytearray(b'\x91'*cap);count=0
    for delim,num in zip(LABELS,values):
        if count+2>=cap:count=cap;continue
        if count+len(delim)>=cap:count=cap;continue
        b[count:count+len(delim)]=delim;count+=len(delim)
        if count+8>=cap:count=cap;continue
        raw=str(num).encode();v=b' '*max(0,8-len(raw))+raw
        if count+len(v)>cap:count=cap;continue
        b[count:count+len(v)]=v;count+=len(v)
        if count+len(SUFFIX)>=cap:count=cap;continue
        b[count:count+len(SUFFIX)]=SUFFIX;count+=len(SUFFIX)
    return count,bytes(b)
def seq_export(lib):
    f=lib.native_linux_seq_put_decimal_ull_width_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;return f
def hline(f,values,cap):
    off=19;a=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(a);count=0
    for delim,num in zip(LABELS,values):
        d=C.create_string_buffer(delim+b'\0');d0=bytes(d)
        count=f(C.addressof(a)+off,cap,C.addressof(d),len(delim)+1,num,(8<<32)|count)
        assert count<=cap and bytes(d)==d0
        # Copied seq_write suffix's ordinary bounded host buffer operation; no native seq_write replacement.
        if count+len(SUFFIX)<cap:
            C.memmove(C.addressof(a)+off+count,SUFFIX,len(SUFFIX));count+=len(SUFFIX)
        else:count=cap
    z=bytes(a);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:]
    return count,z[off:off+cap]
def build_original(b,sd,show,page):
    cb=b/'original';cb.mkdir();sd.cbuild(cb)
    base=(cb/'original.c').read_bytes()
    # Actual original show_val_kb and exact five caller expressions.
    wrapper=b'''\nenum { LRU_ACTIVE_ANON,LRU_ACTIVE_FILE,LRU_INACTIVE_ANON,LRU_INACTIVE_FILE };
void fields(struct seq_file*m,const uint64_t *in) {
 unsigned long pages[]={in[0],in[1],in[2],in[3]};
 unsigned long sreclaimable=in[4],sunreclaim=in[5];
 struct {unsigned long totalram,totalhigh,freeram,freehigh;} i={in[6],in[7],in[8],in[9]};
'''+(FIX/'statements.c').read_bytes()+b'}\n'
    refs={}
    for pr in PROFILES:
        refs[pr]=[]
        p=cb/f'full-{pr}.c';p.write_bytes(base+b'\n'+page+show+wrapper)
        for o,s in [('O0',False),('O2',False),('O1',True)]:
            so=cb/f'full-{pr}-{o}.so';run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+o,f'-DCONFIG_PAGE_SHIFT={pr}',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if s else []),p,'-o',so])
            f=C.CDLL(str(so)).fields;f.argtypes=[C.POINTER(sd.State),C.POINTER(C.c_uint64)];f.restype=None;refs[pr].append(f)
    return refs
def cline(f,sd,row,cap):
    off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);state=sd.State(C.addressof(b)+off,cap,0,0)
    f(C.byref(state),(C.c_uint64*11)(*row));z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:]
    return state.count,z[off:off+cap]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,kb,show,page=check(a);lock=json.loads(SEQ_LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','oracle_test','source_lock'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    for pfx,line in zip(LABELS,(FIX/'statements.c').read_bytes().split(b'\tshow_val_kb')[1:]):assert b'"'+pfx+b'"' in line
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={NAME:(ROOT/'src'/(NAME+'.hepta')).read_bytes(),KEY:kb};symbols={NAME:{'native_linux_meminfo_pages_kib_value_v1':5},KEY:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;symbols[n]=e['relocs']
    ids={};objs={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,symbols[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    assert ids[KEY]['object']==ext['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-meminfo-numeric-fields-v1-20261224/receipt.json').read_text());assert ids[NAME]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    fs=[(export(l,NAME),seq_export(l)) for l in libs];refs=build_original(b,sd,show,page)
    rng=random.Random(0x9332);digest=hashlib.sha256();n=full=overflow=0
    rows=[(v,)*10+(pr,) for pr in PROFILES for v in (0,1,999,1000,MAX)]
    rows += [tuple(rng.randrange(1<<64) for _ in range(10))+(rng.choice(PROFILES),) for _ in range(512)]
    for j,row in enumerate(rows):
        rc,values=model(row);assert rc==0
        caps=(0,1,2,15,16,17,22,24,25,28,29,40,100,200,201,202,216) if j<15 else (j%217,216)
        for cap in caps:
            want=line_model(values,cap)
            for f,g in fs:assert call(f,row,5)==(0,values) and hline(g,values,cap)==want
            assert all(cline(f,sd,row,cap)==want for f in refs[row[-1]])
            n+=1;overflow+=int(want[0]==cap);full+=int(want[0]<cap);digest.update(want[1])
    for f,g in fs:
        for bad in (0,13,15,17,MAX):assert call(f,(0,)*10+(bad,),5)==(ERR,None)
    for missing,symbol in [(KEY,'native_linux_meminfo_pages_kib_value_v1'),('linux_num_to_str_v1','native_linux_num_to_str_at_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    mut=src[KEY].replace(b'ten:u64 = const() {"value":10}',b'ten:u64 = const() {"value":11}',1);assert mut!=src[KEY];mo=compile_hia(co,mut,b,'wrong-kib',symbols[KEY]);ml=linked([mo,*[objs[n][0] for n in src if n!=KEY]],b,'wrong-kib');row=(1,)*10+(12,);rc,w=call(export(ml,NAME),row,5);assert not rc and hline(seq_export(ml),w,216)!=line_model(model(row)[1],216)
    report=dict(status='PASS',scope='copied five numeric memory-field expressions and exact original show_val_kb C versus independent ordinary buffer sequence; no actual memory, proc or seq state',comparison_cases=n,raw_rows=len(rows),count_saturated_cases=overflow,count_below_capacity_cases=full,domain_refusals=5,missing_provider_link_refusals=2,compiled_wrong_kib_provider_detected=True,page_shift_profiles=list(PROFILES),provider_identities=ids,decimal_remote_commit=lock['remote_commit'],decimal_provider_lock_sha256=sha(SEQ_LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
