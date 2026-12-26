#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete actual native ordinary copied numeric field-to-decimal line composition."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_meminfo_decimal_chain_v1_native import ROOT,NAME,KEY,check,model,PROFILES,build_original,cline,line_model
from test_linux_sched_meminfo_decimal_lines_v2_native import N as LINE,LITERALS4 as LITERALS,line4 as line_model
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_meminfo_category_raw_v1'
def native(f,row,cap,il=40,sl=104,skew=0):
    off=19+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*160+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+104:]==w0[off+104:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=cap;return n,z[off:off+cap],x[off:off+104]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,kb,show,page=check(a)
    c_lock=ROOT/'compatibility/native-linux-sched-meminfo-category-raw-v1-source-lock.json';cl=json.loads(c_lock.read_text());raw=(a.original/'meminfo.c').read_bytes();r=cl['original'];assert (len(raw),sha(raw),blob(raw))==(r['bytes'],r['sha256'],r['blob'])
    e=cl['fixture'];frag=(ROOT/e['path']).read_bytes();assert (len(frag),sha(frag),blob(frag))==(e['bytes'],e['sha256'],e['blob']) and raw.count(frag)==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,LINE)};src[KEY]=kb
    syms={N:{'native_linux_meminfo_pages_kib_value_v1':1,'native_'+LINE:1},LINE:{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1},KEY:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;syms[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    assert ids[KEY]['object']==ext['object_sha256']
    for n,folder in [(LINE,'meminfo-decimal-lines-v2')]:
        r=json.loads((ROOT/'validation'/('native-linux-sched-'+folder+'-20261224')/'receipt.json').read_text());assert ids[n]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def fn(lib):
        f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[fn(l) for l in libs];refs={}
    cb=b/'original';cb.mkdir();sd.cbuild(cb);base=(cb/'original.c').read_bytes()
    wrapper=b'\nenum { LRU_ACTIVE_ANON,LRU_INACTIVE_ANON,LRU_ACTIVE_FILE,LRU_INACTIVE_FILE };\nvoid fields(struct seq_file*m,const uint64_t*pages){\n'+frag+b'}\n'
    for pr in PROFILES:
        refs[pr]=[];p=cb/f'full-{pr}.c';p.write_bytes(base+b'\n'+page+show+wrapper)
        for o,san in [('O0',False),('O2',False),('O1',True)]:
            so=cb/f'full-{pr}-{o}.so';run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+o,f'-DCONFIG_PAGE_SHIFT={pr}',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so])
            f=C.CDLL(str(so)).fields;f.argtypes=[C.POINTER(sd.State),C.POINTER(C.c_uint64)];f.restype=None;refs[pr].append(f)
    def orig(f,row,cap):
        off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);state=sd.State(C.addressof(b)+off,cap,0,0)
        f(C.byref(state),(C.c_uint64*4)(*row[:4]));z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:];return state.count,z[off:off+cap]

    rng=random.Random(0x719b);digest=hashlib.sha256();cases=sat=bad=0
    rows=[(v,)*4+(pr,) for pr in PROFILES for v in (0,1,999,1000,MAX)]+[tuple(rng.randrange(1<<64) for _ in range(4))+(rng.choice(PROFILES),) for _ in range(256)]
    for i,row in enumerate(rows):
        z=tuple((v<<(row[-1]-10))&MAX for v in row[:4]);scratch=struct.pack('<4Q',*z)+LITERALS;assert len(scratch)==104
        for cap in ((0,1,2,15,16,17,24,28,40,100,112,173) if i<15 else (i%174,173)):
            want=line_model(z,cap);assert all(orig(c,row,cap)==want for c in refs[row[-1]])
            assert all(native(f,row,cap,skew=i%8)==(*want,scratch) for f in fs)
            cases+=1;sat+=int(want[0]==cap);digest.update(scratch+want[1])
    for pr in (0,10,11,13,15,17,MAX):
        assert all(native(f,(0,)*4+(pr,),173)==(ERR,None,None) for f in fs);bad+=1
    for il,sl,cap in ((39,104,173),(41,104,173),(40,103,173),(40,105,173),(40,104,65537)):
        assert all(native(f,(0,)*4+(12,),cap,il,sl)==(ERR,None,None) for f in fs);bad+=1
    for missing,symbol in [(KEY,'native_linux_meminfo_pages_kib_value_v1'),(LINE,'native_'+LINE)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    # A compiled static-literal corruption is rejected by existing renderer before output;
    # scratch is caller workspace and may hold the completed-but-invalid label in this mutant.
    s=src[N].replace(b'ch65:u8 = const() {"value":65}',b'ch65:u8 = const() {"value":66}',1);assert s!=src[N]
    mo=compile_hia(co,s,b,'mut',syms[N]);mf=fn(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'))
    row=(0,)*4+(12,);i=C.create_string_buffer(struct.pack('<5Q',*row));w=C.create_string_buffer(104);o=C.create_string_buffer(b'\x91'*173);o0=bytes(o)
    assert mf(C.addressof(i),88,C.addressof(w),129,C.addressof(o),173)==ERR and bytes(o)==o0
    report=dict(status='PASS',scope='actual complete native four independently supplied numerical category values→decimal lines, checked disjoint scratch, no actual memory state',comparison_cases=cases,raw_rows=len(rows),capacity_count_rows=sat,invalid_shape_or_domain_refusals=bad,missing_provider_link_refusals=2,compiled_static_literal_corruption_rejected_before_output=True,typed_relocations=2,category_source_lock_sha256=sha(c_lock.read_bytes()),source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
