#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete actual native ordinary copied numeric field-to-decimal line composition."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_meminfo_decimal_chain_v1_native import ROOT,NAME,KEY,check,model,PROFILES,build_original,cline,line_model
from test_linux_sched_meminfo_decimal_lines_v1_native import N as LINE,LITERALS
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_meminfo_raw_lines_v1'
def native(f,row,cap,il=88,sl=129,skew=0):
    off=19+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<11Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*160+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+129:]==w0[off+129:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=cap;return n,z[off:off+cap],x[off:off+129]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,kb,show,page=check(a);lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,NAME,LINE)};src[KEY]=kb
    syms={N:{'native_'+NAME:1,'native_'+LINE:1},LINE:{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1},NAME:{'native_linux_meminfo_pages_kib_value_v1':5},KEY:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;syms[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    assert ids[KEY]['object']==ext['object_sha256']
    for n,folder in [(NAME,'meminfo-numeric-fields-v1'),(LINE,'meminfo-decimal-lines-v1')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def fn(lib):
        f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[fn(l) for l in libs];refs=build_original(b,sd,show,page)
    rng=random.Random(0x719b);digest=hashlib.sha256();cases=sat=bad=0
    rows=[(v,)*10+(pr,) for pr in PROFILES for v in (0,1,999,1000,MAX)]+[tuple(rng.randrange(1<<64) for _ in range(10))+(rng.choice(PROFILES),) for _ in range(256)]
    for i,row in enumerate(rows):
        rc,z=model(row);assert rc==0;scratch=struct.pack('<5Q',*z)+LITERALS;assert len(scratch)==129
        for cap in ((0,1,2,15,16,17,24,28,40,100,201,216) if i<15 else (i%217,216)):
            want=line_model(z,cap);assert all(cline(c,sd,row,cap)==want for c in refs[row[-1]])
            assert all(native(f,row,cap,skew=i%8)==(*want,scratch) for f in fs)
            cases+=1;sat+=int(want[0]==cap);digest.update(scratch+want[1])
    for pr in (0,10,11,13,15,17,MAX):
        assert all(native(f,(0,)*10+(pr,),216)==(ERR,None,None) for f in fs);bad+=1
    for il,sl,cap in ((87,129,216),(89,129,216),(88,128,216),(88,130,216),(88,129,65537)):
        assert all(native(f,(0,)*10+(12,),cap,il,sl)==(ERR,None,None) for f in fs);bad+=1
    for missing,symbol in [(NAME,'native_'+NAME),(LINE,'native_'+LINE)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    # A compiled static-literal corruption is rejected by existing renderer before output;
    # scratch is caller workspace and may hold the completed-but-invalid label in this mutant.
    s=src[N].replace(b'ch65:u8 = const() {"value":65}',b'ch65:u8 = const() {"value":66}',1);assert s!=src[N]
    mo=compile_hia(co,s,b,'mut',syms[N]);mf=fn(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'))
    row=(0,)*10+(12,);i=C.create_string_buffer(struct.pack('<11Q',*row));w=C.create_string_buffer(129);o=C.create_string_buffer(b'\x91'*216);o0=bytes(o)
    assert mf(C.addressof(i),88,C.addressof(w),129,C.addressof(o),216)==ERR and bytes(o)==o0
    report=dict(status='PASS',scope='actual complete native ordinary supplied raw numeric fields→decimal lines, checked disjoint scratch, no actual memory state',comparison_cases=cases,raw_rows=len(rows),capacity_count_rows=sat,invalid_shape_or_domain_refusals=bad,missing_provider_link_refusals=2,compiled_static_literal_corruption_rejected_before_output=True,typed_relocations=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
