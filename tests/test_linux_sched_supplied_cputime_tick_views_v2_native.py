#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied numerical ratio adjustment and four original decimal fields, no actual task state."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_cputime_adjust_values_lp64_v1_native import ROOT,SRC,check,oracle,cref,model
from test_linux_sched_proc_stat_ticks_chain_v1_native import source_check,PROVIDER as TICKS,FIX as TICK_FIX,AVG_FIX,TICK
from test_linux_sched_stat_tick_line_v1_native import LOCK as DEC_LOCK
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_supplied_cputime_tick_pair_v1_native import native as pair_native,independent_line as pair_line
N='linux_sched_supplied_cputime_tick_views_v2' ;ADJ=SRC.stem;LOCK=ROOT/'compatibility/native-linux-sched-supplied-cputime-tick-quad-v1-source-lock.json'
def independent_line(ticks,cap):
    b=bytearray(b'\x91'*cap);count=0
    for j,x in enumerate(ticks):
        if count+(3 if j>=2 else 2)>=cap:count=cap;continue
        b[count]=32;count+=1
        if count+(2 if j>=2 else 1)>=cap:count=cap;continue
        d=str(x).encode()
        if count+len(d)>cap:count=cap;continue
        b[count:count+len(d)]=d;count+=len(d)
    return count,bytes(b)
def native(f,row,cap,il=56,sl=66,skew=0):
    off=19+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*row)+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*98+b'\x61'*20);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,w0,o0=bytes(i),bytes(w),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,cap);x,z=bytes(w),bytes(o)
    assert bytes(i)==i0 and x[:off]==w0[:off] and x[off+66:]==w0[off+66:] and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert x==w0 and z==o0;return n,None,None
    assert n<=cap;return n,z[off:off+cap],x[off:off+66]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);p.add_argument('--times-provider-root',type=Path,required=True);p.add_argument('--array-original',type=Path,required=True)
    for n in ('cputime','pelt','fair','proc','time','math'):p.add_argument('--'+n+'-original',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN;check(a.cputime_original,a.pelt_original,a.fair_original)
    ext,ts=source_check(a)
    l=json.loads(LOCK.read_text());raw=(a.array_original/'array.c').read_bytes();r=l['original']['fs/proc/array.c'];assert (len(raw),sha(raw),blob(raw))==(r['bytes'],r['sha256'],r['blob'])
    e=l['fixture'];frag=(ROOT/e['path']).read_bytes();assert (len(frag),sha(frag),blob(frag))==(e['bytes'],e['sha256'],e['blob']) and raw.count(frag)==1
    lock=json.loads(DEC_LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={N:(ROOT/'src'/(N+'.hepta')).read_bytes(),ADJ:SRC.read_bytes(),'linux_times_values_v1':ts}
    sym={N:{'native_'+ADJ:2,'native_'+TICKS:6,'native_linux_seq_put_decimal_ull_v1':2,'native_linux_seq_put_decimal_ll_v1':2},ADJ:{},'linux_times_values_v1':{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-cputime-values-v1-20261224/receipt.json').read_text());assert ids[ADJ]=={'source':r['source_sha256'],'object':r['native_object_sha256']} and ids['linux_times_values_v1']['object']==ext['object_sha256']
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes()
    def get(l,name):
        f=getattr(l,'native_linux_sched_supplied_cputime_tick_'+name+'_v2');f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l,'quad') for l in libs];pfs=[get(l,'pair') for l in libs]
    hs=[l.native_linux_sched_supplied_tick_decimal_fields_v1 for l in libs]
    for h in hs:h.argtypes=[C.c_void_p,C.c_size_t]*2;h.restype=C.c_uint64
    cb=b/'ratio-c';cb.mkdir();cs=[oracle(cb,o,s) for o,s in [('O0',False),('O2',False),('O1',True)]]
    fb=b/'emit-c';fb.mkdir();sd.cbuild(fb);base=(fb/'original.c').read_bytes()
    # The exact four original seq_put_decimal calls are compiled with original tick and seq helpers.
    display=fb/'display.c';display.write_bytes(base+b'\ntypedef uint32_t u32;\n'+(TICK_FIX/'user-hz.h').read_bytes()+(AVG_FIX/'div-u64.c').read_bytes()+(TICK_FIX/'nsec-to-clock.c').read_bytes()+b'\nvoid emit(struct seq_file*m,u64 utime,u64 stime,u64 cutime,u64 cstime){\n'+frag+b'}\nvoid emit_pair(struct seq_file*m,u64 utime,u64 stime){\n'+b''.join(frag.splitlines(keepends=True)[:2])+b'}\n')
    refs=[];pairs=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        so=fb/f'emit-{o}.so';run(['gcc','-shared','-fPIC','-fwrapv','-fno-builtin','-fno-strict-aliasing','-'+o,*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),display,'-o',so])
        f=C.CDLL(str(so)).emit;f.argtypes=[C.POINTER(sd.State),C.c_uint64,C.c_uint64,C.c_uint64,C.c_uint64];f.restype=None;refs.append(f);g=C.CDLL(str(so)).emit_pair;g.argtypes=[C.POINTER(sd.State),C.c_uint64,C.c_uint64];g.restype=None;pairs.append(g)
    def original(f,vals,cap):
        off=17;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);s=sd.State(C.addressof(b)+off,cap,0,0);f(C.byref(s),*vals);z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:];return s.count,z[off:off+cap]
    def direct(h,raw,cap,il=None):
        off=19;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
        n=h(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,cap);z=bytes(o);assert bytes(i)==i0 and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
        if n==ERR:assert z==o0;return n,None
        return n,z[off:off+cap]
    rng=random.Random(0x7349);digest=hashlib.sha256();cases=bad=stale=paircases=helpercases=helperbad=0
    rows=[(0,0,0,0,0),(2,1,1,0,0),(MAX-1,1,MAX,0,0),(MAX,MAX,7,3,4),(1,0,1000000000,0,0),(0,1,1000000000,0,0)]
    for j in range(256):
        st=rng.randrange(1<<64);ut=rng.randrange(MAX-st+1);rt=rng.randrange(1<<64);ps=rng.randrange(rt+1);pu=rng.randrange(rt-ps+1);rows.append((st,ut,rt,ps,pu))
    assert MAX//TICK < 1<<63 # signed decimal original tick arguments are always nonnegative
    for j,row0 in enumerate(rows):
        child=(MAX,0) if j%3==0 else (rng.randrange(1<<64),rng.randrange(1<<64));row=row0+child
        rc,v0=model(*row0);assert rc==0 and all(cref(c,row0)==v0 for c in cs);v=v0+child;ticks=tuple(x//TICK for x in v);assert all(t<1<<63 for t in ticks);scratch=struct.pack('<8Q',*v,*ticks)+b' \0'
        for cap in ((0,1,2,3,4,5,8,16,32,40,44,88) if j<6 else (j%89,88)):
            want=independent_line(ticks,cap);assert all(original(f,v,cap)==want for f in refs) and all(native(f,row,cap,skew=j%8)==(*want,scratch) for f in fs)
            pw=pair_line(ticks[:2],cap);pscratch=struct.pack('<4Q',*v0,*ticks[:2])+b' \0';assert all(original(g,v0,cap)==pw for g in pairs) and all(pair_native(g,row0,cap,skew=j%8)==(*pw,pscratch) for g in pfs);paircases+=1
            for h in hs:
                for vals,expected in ((ticks[:2],pw),(ticks,want)):
                    assert direct(h,struct.pack('<'+'Q'*len(vals),*vals)+b' \0',cap)==expected
            helpercases+=2
            cases+=1;stale+=int(row[3]+row[4]>=row[2]);digest.update(scratch+want[1]+pscratch+pw[1])
    for row in ((MAX,MAX,8,3,4),(0,0,0,MAX,1)):
        assert model(*row)==(ERR,None) and all(native(f,row+(0,0),88)==(ERR,None,None) for f in fs) and all(pair_native(f,row,88)==(ERR,None,None) for f in pfs);bad+=2
    for il,sl,cap in ((55,66,88),(57,66,88),(56,65,88),(56,67,88),(56,66,65537)):
        assert all(native(f,(0,)*7,cap,il,sl)==(ERR,None,None) for f in fs);bad+=1
    for il,sl,cap in ((39,34,88),(41,34,88),(40,33,88),(40,35,88),(40,34,65537)):
        assert all(pair_native(f,(0,)*5,cap,il,sl)==(ERR,None,None) for f in pfs);bad+=1
    for n in (2,4):
        for j in range(n):
            vals=[0]*n;vals[j]=MAX//TICK+1
            assert all(direct(h,struct.pack('<'+'Q'*n,*vals)+b' \0',88)==(ERR,None) for h in hs);helperbad+=1
        raw=struct.pack('<'+'Q'*n,*([0]*n))+b' \0'
        for r,cap,il in ((raw[:-1]+b'x',88,None),(raw[:-2]+b'x\0',88,None),(raw,65537,None),(raw,88,len(raw)-1)):
            assert all(direct(h,r,cap,il)==(ERR,None) for h in hs);helperbad+=1
    for missing,symbol in [(ADJ,'native_'+ADJ),('linux_times_values_v1','native_'+TICKS),('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ull_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    s=src[N];m=s.replace(b't1:u64 = call(fi,e)',b't1:u64 = call(fi,z)',1);assert m!=s;mo=compile_hia(co,m,b,'mut-swap',sym[N]);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut-swap'),'quad');row=(1,0,1000000000,0,0,MAX,0);rc,v0=model(*row[:5]);v=v0+row[5:];ticks=tuple(x//TICK for x in v);want=independent_line(ticks,88);scratch=struct.pack('<8Q',*v,*ticks)+b' \0';assert native(mf,row,88)!=(*want,scratch)
    report=dict(status='PASS',scope='shared actual ordinary supplied numeric ratio adjustment→tick→two/four exact original decimal fields, no actual process data or scheduling',comparison_cases=cases+paircases,pair_cases=paircases,quad_cases=cases,standalone_helper_comparisons=helpercases,standalone_helper_refusals=helperbad,raw_rows=len(rows),stale_precedence_rows=stale,domain_shape_refusals=bad,missing_provider_link_refusals=3,compiled_wrong_numeric_lane_mutant_detected=True,typed_relocations=12,max_possible_tick=MAX//TICK,signed_display_tick_nonnegative=True,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,new_original_source_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
