#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native supplied numeric lines with linked width-decimal and strict byte append."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_meminfo_decimal_chain_v1_native import ROOT,NAME,KEY,check,model,PROFILES,LABELS,SUFFIX,build_original,cline,line_model
from test_linux_sched_stat_tick_line_v1_native import LOCK
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
N='linux_sched_meminfo_decimal_lines_v2'
LABELS4=tuple(x.encode() for x in ('Active(anon):   ','Inactive(anon): ','Active(file):   ','Inactive(file): '))
LITERALS=b''.join(v+b'\0' for v in LABELS)+SUFFIX;LITERALS4=b''.join(v+b'\0' for v in LABELS4)+SUFFIX
def line4(values,cap):
    b=bytearray(b'\x91'*cap);count=0
    for delim,num in zip(LABELS4,values):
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

def native(f,values,cap,labels=None,il=None,skew=0):
    if labels is None:labels=LITERALS if len(values)==5 else LITERALS4
    if il is None:il=8*len(values)+len(labels)
    off=21+skew;i=C.create_string_buffer(b'\x81'*off+struct.pack('<'+'Q'*len(values),*values)+labels+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\x91'*cap+b'\x61'*20);i0,o0=bytes(i),bytes(o)
    n=f(C.addressof(i)+off,il,C.addressof(o)+off,cap);z=bytes(o);assert bytes(i)==i0 and z[:off]==o0[:off] and z[off+cap:]==o0[off+cap:]
    if n==ERR:assert z==o0;return n,None
    assert n<=cap;return n,z[off:off+cap]
def direct_original(f,g,sd,values,cap):
    off=19;b=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(b);st=sd.State(C.addressof(b)+off,cap,0,0)
    for delim,v in zip(LABELS if len(values)==5 else LABELS4,values):
        d=C.create_string_buffer(delim+b'\0');f(C.byref(st),C.addressof(d),v,8)
        g(C.byref(st),SUFFIX,len(SUFFIX))
    z=bytes(b);assert z[:off]==old[:off] and z[off+cap:]==old[off+cap:];return st.count,z[off:off+cap]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--provider-root',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True)
    a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    ext,kb,show,page=check(a)
    raw=(a.original/'meminfo.c').read_bytes()
    for l in LABELS4:assert raw.count(b'show_val_kb(m, "'+l+b'"')==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
    src={N:(ROOT/'src'/(N+'.hepta')).read_bytes(),NAME:(ROOT/'src'/(NAME+'.hepta')).read_bytes(),KEY:kb}
    syms={N:{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1},NAME:{'native_linux_meminfo_pages_kib_value_v1':5},KEY:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;syms[n]=e['relocs']
    ids={};objs={}
    for n,s in src.items():
        pair=[compile_hia(co,s,b,n+'-'+v,syms[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(s),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    assert ids[KEY]['object']==ext['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-meminfo-numeric-fields-v1-20261224/receipt.json').read_text());assert ids[NAME]=={'source':r['source_sha256'],'object':r['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fs=[(export(l,NAME),export(l,N)) for l in libs];refs=build_original(b,sd,show,page)
    directrefs=[]
    for i in range(3):
        lib=C.CDLL(str(b/'original'/f'seq{i}.so'));f=lib.seq_put_decimal_ull_width;f.argtypes=[C.POINTER(sd.State),C.c_void_p,C.c_uint64,C.c_uint32];f.restype=None
        g=lib.seq_write;g.argtypes=[C.POINTER(sd.State),C.c_char_p,C.c_size_t];g.restype=C.c_int;directrefs.append((f,g))
    rng=random.Random(0x4495);digest=hashlib.sha256();direct=chain=saturated=bad=direct4=0
    vals=[(MAX,)*5,(0,)*5,(1,9,10,99999999,100000000)]
    vals += [tuple(rng.randrange(1<<64) for _ in range(5)) for _ in range(64)]
    for i,z in enumerate(vals):
        for cap in (0,1,2,15,16,17,22,24,25,28,29,40,100,200,201,216):
            want=line_model(z,cap);assert all(native(f[1],z,cap,skew=i%8)==want for f in fs)
            assert all(direct_original(f,g,sd,z,cap)==want for f,g in directrefs)
            direct+=1;saturated+=int(want[0]==cap);digest.update(want[1])
    rows=[(v,)*10+(pr,) for pr in PROFILES for v in (0,1,999,MAX)]+[tuple(rng.randrange(1<<64) for _ in range(10))+(rng.choice(PROFILES),) for _ in range(256)]
    for i,row in enumerate(rows):
        rc,z=model(row);assert rc==0
        for cap in (i%217,216):
            want=line_model(z,cap)
            for f,g in fs:assert call(f,row,5)==(0,z) and native(g,z,cap,skew=i%8)==want
            assert all(cline(f,sd,row,cap)==want for f in refs[row[-1]])
            chain+=1;saturated+=int(want[0]==cap);digest.update(want[1])
    vals4=[(MAX,)*4,(0,)*4,(1,9,99999999,100000000)]+[tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(64)]
    for i,z in enumerate(vals4):
        for cap in (0,1,2,15,16,17,22,24,25,28,29,40,100,111,112,113,172,173):
            want=line4(z,cap);assert all(native(f[1],z,cap,skew=i%8)==want for f in fs)
            assert all(direct_original(f,g,sd,z,cap)==want for f,g in directrefs)
            direct4+=1;saturated+=int(want[0]==cap);digest.update(want[1])
    for i in range(len(LITERALS4)):
        z=bytearray(LITERALS4);z[i]^=1;assert all(native(f[1],(0,)*4,173,bytes(z))==(ERR,None) for f in fs);bad+=1
    for il,cap in ((0,173),(103,173),(105,173),(104,65537),(129,173)):
        assert all(native(f[1],(0,)*4,cap,il=il)==(ERR,None) for f in fs);bad+=1
    for i in range(len(LITERALS)):
        z=bytearray(LITERALS);z[i]^=1;assert all(native(f[1],(0,)*5,216,bytes(z))==(ERR,None) for f in fs);bad+=1
    for il,cap in ((0,216),(128,216),(130,216),(129,65537)):
        assert all(native(f[1],(0,)*5,cap,il=il)==(ERR,None) for f in fs);bad+=1
    for missing,symbol in [('linux_seq_decimal_append_link_v2','native_linux_seq_put_decimal_ull_width_v1'),('linux_seq_append_values_v1','native_linux_seq_write_values_v1')]:
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[n][0]) for n in src if n!=missing]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    s=src[N];m=s.replace(b'width:u64 = const() {"value":34359738368}',b'width:u64 = const() {"value":30064771072}',1);assert m!=s
    mo=compile_hia(co,m,b,'mut',syms[N]);mf=export(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'),N);assert native(mf,(0,)*5,216)!=line_model((0,)*5,216) and native(mf,(0,)*4,173)!=line4((0,)*4,173)
    report=dict(status='PASS',scope='shared actual typed ordinary supplied four and five numeric display labels, checked immutable literal subviews, no actual memory/state',comparison_cases=direct+chain+direct4,direct_four_value_cases=direct4,direct_value_cases=direct,raw_projection_chain_cases=chain,capacity_count_rows=saturated,invalid_shape_or_label_refusals=bad,missing_provider_link_refusals=2,compiled_width_mutant_detected=True,typed_relocations=2,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,decimal_provider_remote_commit=lock['remote_commit'],decimal_provider_lock_sha256=sha(LOCK.read_bytes()),compiler_sha256=PIN,full_upstream_verified=True,native_cold_objects_identical=True,linked_shared_cold_identical=True,transcript_sha256=digest.hexdigest(),live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
