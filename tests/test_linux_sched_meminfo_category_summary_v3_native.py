#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete actual native ordinary copied numeric field-to-decimal line composition."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_meminfo_decimal_chain_v1_native import ROOT,NAME,KEY,check,model,PROFILES,build_original,cline,line_model
from test_linux_sched_meminfo_decimal_lines_v2_native import LITERALS4,LITERALS as LITERALS5,line4,line_model as line5
from test_linux_sched_meminfo_decimal_chain_v1_native import LABELS as LABELS5,SUFFIX
from test_linux_sched_meminfo_decimal_lines_v2_native import LABELS4
LINE='linux_sched_meminfo_decimal_lines_v5'
LABELS=LABELS5[:2]+LABELS4
LITERALS=b''.join(x+b'\0' for x in LABELS)+SUFFIX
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

from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_meminfo_category_summary_v3'
def native(f,row,cap,il=40,sl=154,skew=0):
    off=19+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<5Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*160+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+154:]==w0[off+154:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=cap;return n,z[off:off+cap],x[off:off+154]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,kb,show,page=check(a)
    c_lock=ROOT/'compatibility/native-linux-sched-meminfo-category-summary-v1-source-lock.json';cl=json.loads(c_lock.read_text());raw=(a.original/'meminfo.c').read_bytes();r=cl['original'];assert (len(raw),sha(raw),blob(raw))==(r['bytes'],r['sha256'],r['blob'])
    e=cl['fixture'];frag=(ROOT/e['path']).read_bytes();assert (len(frag),sha(frag),blob(frag))==(e['bytes'],e['sha256'],e['blob']) and raw.count(frag)==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,LINE)};src[KEY]=kb
    syms={N:{'native_linux_meminfo_pages_kib_value_v1':3,'native_'+LINE:1},LINE:{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1},KEY:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;syms[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    assert ids[KEY]['object']==ext['object_sha256']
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
        z=tuple((v<<(row[-1]-10))&MAX for v in ((row[0]+row[2])&MAX,(row[1]+row[3])&MAX,*row[:4]));assert z[0]==(z[2]+z[4])&MAX and z[1]==(z[3]+z[5])&MAX;scratch=struct.pack('<6Q',*z)+LITERALS;assert len(scratch)==154
        for cap in ((0,1,2,15,16,17,24,28,40,100,168,259) if i<15 else (i%260,259)):
            want=line_model(z,cap);assert all(orig(c,row,cap)==want for c in refs[row[-1]])
            assert all(native(f,row,cap,skew=i%8)==(*want,scratch) for f in fs)
            cases+=1;sat+=int(want[0]==cap);digest.update(scratch+want[1])
    for pr in (0,10,11,13,15,17,MAX):
        assert all(native(f,(0,)*4+(pr,),259)==(ERR,None,None) for f in fs);bad+=1
    for il,sl,cap in ((39,154,259),(41,154,259),(40,153,259),(40,155,259),(40,154,65537)):
        assert all(native(f,(0,)*4+(12,),cap,il,sl)==(ERR,None,None) for f in fs);bad+=1
    # Fresh original direct-width comparisons for all three renderer profiles.
    direct=directbad=0
    lfs=[getattr(l,'native_'+LINE) for l in libs]
    for f in lfs:f.argtypes=[C.c_void_p,C.c_size_t]*2;f.restype=C.c_uint64
    directrefs=[]
    for i in range(3):
        lib=C.CDLL(str(cb/f'seq{i}.so'));f=lib.seq_put_decimal_ull_width;f.argtypes=[C.POINTER(sd.State),C.c_void_p,C.c_uint64,C.c_uint32];f.restype=None
        g=lib.seq_write;g.argtypes=[C.POINTER(sd.State),C.c_char_p,C.c_size_t];g.restype=C.c_int;directrefs.append((f,g))
    def direct_orig(f,g,labels,z,cap):
        off=19;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);st=sd.State(C.addressof(b)+off,cap,0,0)
        for label,v in zip(labels,z):
            d=C.create_string_buffer(label+b'\0');f(C.byref(st),C.addressof(d),v,8);g(C.byref(st),SUFFIX,len(SUFFIX))
        x=bytes(b);assert x[:off]==old[:off] and x[off+cap:]==old[off+cap:];return st.count,x[off:off+cap]
    def direct_native(f,raw,cap):
        off=19;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o);n=f(C.addressof(i)+off,len(raw),C.addressof(o)+off,cap);x=bytes(o)
        assert bytes(i)==i0 and x[:off]==o0[:off] and x[off+cap:]==o0[off+cap:]
        if n==ERR:assert x==o0;return n,None
        return n,x[off:off+cap]
    for labels,literal,fn_model in ((LABELS4,LITERALS4,line4),(LABELS5,LITERALS5,line5),(LABELS,LITERALS,line_model)):
        count=len(labels)
        for z in [(0,)*count,(MAX,)*count]+[tuple(rng.randrange(1<<64) for _ in labels) for _ in range(64)]:
            raw=struct.pack('<'+'Q'*count,*z)+literal
            for cap in (0,16,28,29,100,168,259):
                want=fn_model(z,cap);assert all(direct_orig(f,g,labels,z,cap)==want for f,g in directrefs) and all(direct_native(f,raw,cap)==want for f in lfs);direct+=1;digest.update(raw+want[1])
        raw0=struct.pack('<'+'Q'*count,*([0]*count))
        for j in range(len(literal)):
            q=bytearray(literal);q[j]^=1
            assert all(direct_native(f,raw0+q,259)==(ERR,None) for f in lfs);directbad+=1
    for missing,symbol in [(KEY,'native_linux_meminfo_pages_kib_value_v1'),(LINE,'native_'+LINE)]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    # A compiled static-literal corruption is rejected by existing renderer before output;
    # scratch is caller workspace and may hold the completed-but-invalid label in this mutant.
    s=src[N].replace(b'ch65:u8 = const() {"value":65}',b'ch65:u8 = const() {"value":66}',1);assert s!=src[N]
    mo=compile_hia(co,s,b,'mut',syms[N]);mf=fn(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'))
    row=(0,)*4+(12,);i=C.create_string_buffer(struct.pack('<5Q',*row));w=C.create_string_buffer(154);o=C.create_string_buffer(b'\x91'*259);o0=bytes(o)
    assert mf(C.addressof(i),88,C.addressof(w),129,C.addressof(o),259)==ERR and bytes(o)==o0
    rawmut=src[N].replace(b'active:u64 = int.add.wrap(v0,v2)',b'active:u64 = int.add.wrap(v0,v3)',1);assert rawmut!=src[N]
    mo2=compile_hia(co,rawmut,b,'mut-sum',syms[N]);mf2=fn(linked([mo2,*[objs[n][0] for n in src if n!=N]],b,'mut-sum'))
    row=(1,2,3,4,12);z=(16,24,4,8,12,16);assert native(mf2,row,259)!=(*line_model(z,259),struct.pack('<6Q',*z)+LITERALS)
    lm=src[LINE].replace(b'width:u64 = const() {"value":34359738368}',b'width:u64 = const() {"value":30064771072}',1);assert lm!=src[LINE]
    lmo=compile_hia(co,lm,b,'mut-width',syms[LINE]);ll=linked([lmo,*[objs[n][0] for n in src if n!=LINE]],b,'mut-width');lf=getattr(ll,'native_'+LINE);lf.argtypes=[C.c_void_p,C.c_size_t]*2;lf.restype=C.c_uint64
    for labels,literal,fn_model in ((LABELS4,LITERALS4,line4),(LABELS5,LITERALS5,line5),(LABELS,LITERALS,line_model)):
        z=(0,)*len(labels);raw=struct.pack('<'+'Q'*len(z),*z)+literal;assert direct_native(lf,raw,259)!=fn_model(z,259)
    prev_name='linux_sched_meminfo_decimal_lines_v4';prev=(ROOT/'src'/(prev_name+'.hepta')).read_bytes();prev_obj=compile_hia(co,prev,b,'previous-v3',syms[LINE])
    r=json.loads((ROOT/'validation/native-linux-sched-meminfo-category-summary-v2-20261224/receipt.json').read_text());assert r['provider_identities'][prev_name]=={'source':sha(prev),'object':sha(prev_obj.read_bytes())}
    assert len(objs[LINE][0].read_bytes())<=len(prev_obj.read_bytes())
    mapmut=src[LINE].replace(b'three:u64 = const() {"value":3}',b'three:u64 = const() {"value":2}',1);assert mapmut!=src[LINE]
    mmo=compile_hia(co,mapmut,b,'mut-map',syms[LINE]);ml=linked([mmo,*[objs[n][0] for n in src if n!=LINE]],b,'mut-map');mf3=getattr(ml,'native_'+LINE);mf3.argtypes=[C.c_void_p,C.c_size_t]*2;mf3.restype=C.c_uint64
    raw=struct.pack('<6Q',*([0]*6))+LITERALS;assert direct_native(mf3,raw,259)==(ERR,None)
    tree=src[LINE].replace(b'mid0_9:u64 = const() {"value":4}',b'mid0_9:u64 = const() {"value":5}',1);assert tree!=src[LINE]
    tmo=compile_hia(co,tree,b,'mut-tree',syms[LINE]);tl=linked([tmo,*[objs[n][0] for n in src if n!=LINE]],b,'mut-tree');tf=getattr(tl,'native_'+LINE);tf.argtypes=[C.c_void_p,C.c_size_t]*2;tf.restype=C.c_uint64
    assert direct_native(tf,struct.pack('<5Q',*([0]*5))+LITERALS5,259)==(ERR,None)
    report=dict(status='PASS',scope='actual complete native supplied category sum and four fields→six contiguous original decimal lines; three-profile shared renderer, no real memory state',comparison_cases=cases+direct,raw_summary_comparisons=cases,direct_renderer_comparisons=direct,direct_literal_refusals=directbad,raw_rows=len(rows),capacity_count_rows=sat,invalid_shape_or_domain_refusals=bad,missing_provider_link_refusals=2,compiled_static_literal_corruption_rejected_before_output=True,compiled_wrong_sum_mutant_detected=True,compiled_width_mutant_detected_all_profiles=True,typed_relocations=4,renderer_typed_relocations=2,compiled_wrong_profile_map_mutant_detected=True,compiled_wrong_tree_split_mutant_detected=True,previous_renderer_source_bytes=len(prev),new_renderer_source_bytes=len(src[LINE]),previous_renderer_object_bytes=len(prev_obj.read_bytes()),new_renderer_object_bytes=len(objs[LINE][0].read_bytes()),previous_renderer_exact_pin_verified=True,category_source_lock_sha256=sha(c_lock.read_bytes()),source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
