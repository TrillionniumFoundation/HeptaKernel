#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary unsigned/signed numeric arguments only; original prefix format without process identity."""
import argparse,ctypes as C,hashlib,json,random,struct,subprocess,sys
from pathlib import Path
from test_linux_sched_nice_values_v1_native import PIN,MAX,ERR,sha,blob,run
from test_linux_sched_loadavg_decimal_values_v1_native import ROOT,compile_hia,F,expected,check,oracle,cref,model
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked,export,call
from test_linux_sched_stat_tick_line_v1_native import LOCK
N='linux_sched_supplied_loadavg_count_ilp32_v1';IL='linux_loadavg_fields_ilp32_values_v1';COUNT='linux_sched_supplied_loadavg_count_prefix_v1';P='linux_sched_loadavg_decimal_values_v2';PAIR='linux_sched_decimal_pair_at_v1'
FMT=b'%lu.%02lu %lu.%02lu %lu.%02lu %u/%d'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);p.add_argument('--original',type=Path,required=True);p.add_argument('--decimal-root',type=Path,required=True);p.add_argument('--ilp32-root',type=Path,required=True);p.add_argument('--linux-root',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    check(a.original);raw=(a.original/'proc-loadavg.c').read_bytes();assert raw.count(b'"'+FMT+b' %d\\n"')==1
    lock=json.loads(LOCK.read_text());assert lock['status']=='EXACT_REMOTE_VERIFIED'
    for k in ('receipt','source_lock','oracle_test','append_receipt'):
        q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
    il_lock=ROOT/'compatibility/native-linux-sched-supplied-loadavg-count-ilp32-v1-provider-lock.json';ilp=json.loads(il_lock.read_text());assert ilp['status']=='EXACT_REMOTE_VERIFIED'
    for path,expected_blob in ilp['remote_paths'].items():assert blob((a.ilp32_root/path).read_bytes())==expected_blob
    rr=(a.ilp32_root/'compatibility/linux-loadavg-fields-ilp32-values-v1-local-receipt.json').read_bytes();assert sha(rr)==ilp['receipt_sha256'] and json.loads(rr)['object']['sha256']==ilp['object_sha256']
    il=(a.ilp32_root/'src'/(IL+'.hepta')).read_bytes();assert sha(il)==ilp['source_sha256']
    sys.path.insert(0,str(a.ilp32_root/'tests'));import test_linux_loadavg_fields_ilp32_values_v1_native as peer
    source_lock=json.loads((a.ilp32_root/'compatibility/linux-loadavg-fields-ilp32-values-v1-source-lock.json').read_text());assert all(peer.ident((a.linux_root/path).read_bytes())==v for path,v in source_lock['source'].items())
    assert sha(a.qemu_i386.read_bytes())==ilp['qemu_sha256']
    src={n:(ROOT/'src'/(n+'.hepta')).read_bytes() for n in (N,COUNT,P,PAIR,F)};src[IL]=il;sym={N:{'native_'+IL:1,'native_'+COUNT:1},IL:{},COUNT:{'native_'+P:1,'native_linux_seq_put_decimal_ull_v1':1,'native_linux_seq_put_decimal_ll_v1':1},P:{'native_'+PAIR:3},PAIR:{'native_linux_num_to_str_at_v1':2},F:{}}
    for n,e in lock['modules'].items():
        z=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(z),blob(z))==(e['source_sha256'],e['source_blob']);src[n]=z;sym[n]=e['relocs']
    ids={};objs={}
    for n,z in src.items():
        pair=[compile_hia(co,z,b,n+'-'+v,sym[n]) for v in ('a','b')];assert pair[0].read_bytes()==pair[1].read_bytes();objs[n]=pair;ids[n]={'source':sha(z),'object':sha(pair[0].read_bytes())}
        if n in lock['modules']:assert ids[n]['object']==lock['modules'][n]['object_sha256']
    r=json.loads((ROOT/'validation/native-linux-sched-decimal-pair-chain-v1-20261224/receipt.json').read_text())
    for n in (P,PAIR,F):assert ids[n]==r['provider_identities'][n]
    assert ids[IL]['object']==ilp['object_sha256']
    r2=json.loads((ROOT/'validation/native-linux-sched-supplied-loadavg-count-prefix-v1-20261224/receipt.json').read_text());assert ids[COUNT]=={'source':r2['source_sha256'],'object':r2['native_object_sha256']}
    libs=[linked([objs[n][i] for n in src],b,'link-'+str(i)) for i in range(2)];assert (b/'link-0.so').read_bytes()==(b/'link-1.so').read_bytes();fields=[export(l,F) for l in libs]
    def get(l):
        f=getattr(l,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint64;return f
    fs=[get(l) for l in libs]
    def native(f,x,u,s,il=20,sl=84,ol=95,skew=0):
        off=19+skew;raw=struct.pack('<3IIi',*x,u,s);i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);w=C.create_string_buffer(b'\x71'*off+b'\xa5'*100+b'\x61'*20);o=C.create_string_buffer(b'\xa5'*(off+120));i0,w0,o0=bytes(i),bytes(w),bytes(o);n=f(C.addressof(i)+off,il,C.addressof(w)+off,sl,C.addressof(o)+off,ol);z,xo=bytes(w),bytes(o)
        assert bytes(i)==i0 and z[:off]==w0[:off] and z[off+84:]==w0[off+84:] and xo[:off]==o0[:off]
        if n==ERR:assert z==w0 and xo==o0;return n,None,None
        assert n<=94 and xo[off+n:]==o0[off+n:];return n,xo[off:off+n],z[off:off+84]
    fmt=[]
    for o,san in [('O0',False),('O2',False),('O1',True)]:
        p=b/('fmt-'+o+'.c');so=b/('fmt-'+o+'.so');p.write_bytes(b'#include <stdio.h>\n#include <stdint.h>\n_Static_assert(sizeof(long)==8,"LP64");\nint render(const unsigned long*v,unsigned int u,int s,char*out){return snprintf(out,96,"'+FMT+b'",v[0],v[1],v[2],v[3],v[4],v[5],u,s);}\n')
        run(['gcc','-Wall','-Wextra','-Werror','-'+o,'-shared','-fPIC',*(['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if san else []),p,'-o',so]);f=C.CDLL(str(so)).render;f.argtypes=[C.POINTER(C.c_ulong),C.c_uint,C.c_int,C.c_void_p];f.restype=C.c_int;fmt.append(f)
    def original(f,w,u,s):
        out=C.create_string_buffer(96);n=f((C.c_ulong*6)(*w),u,s,out);assert n<=94;return out.raw[:n]
    def want(w,u,s):return expected(w)+f' {u}/{s}'.encode()
    rng=random.Random(0x3297);digest=hashlib.sha256();cases=bad=negative=wrap=diff=0;U32=2**32-1
    rows=[(v,v,v) for v in (0,1,9,10,2047,2048,U32-10,U32-9,U32-1,U32)]+[(j,2048+j,U32-2047+j) for j in range(2048)]+[tuple(rng.randrange(1<<32) for _ in range(3)) for j in range(256)]
    c=peer.original(a.linux_root);orig_refs={}
    for label,opt,neg in [('O0','O0',False),('O2','O2',False),('negative','O2',True)]:
        cp=b/('i386-'+label+'.c');out=b/('i386-'+label+'.elf');cp.write_text(peer.cprog(c,rows,neg));run(['gcc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start',cp,'-o',out]);hdr=run(['readelf','-Wh',out]);assert b'ELF32' in hdr and b'Intel 80386' in hdr and b'little endian' in hdr
        rc=subprocess.run([str(a.qemu_i386),str(out)]).returncode;assert rc==(2 if neg else 0);orig_refs[label]=dict(source_sha256=sha(cp.read_bytes()),elf_sha256=sha(out.read_bytes()),rc=rc)
    for j,x in enumerate(rows):
        w=tuple(z for k in x for z in (((k+10)&U32)>>11,((((k+10)&U32)&2047)*100)>>11));assert w==peer.model(x)
        wp=model(x);diff+=int(w!=wp);assert all(call(f,x,6)==(0,wp) for f in fields)
        u=(2**32-1) if j%3==0 else rng.randrange(2**32);s=-(2**31) if j%5==0 else rng.randrange(-(2**31),2**31);v=want(w,u,s);scratch=struct.pack('<6I',*w)+struct.pack('<6QIi',*w,u,s)+b' \0/\0'
        assert all(original(f,w,u,s)==v for f in fmt) and all(native(g,x,u,s,skew=j%8)==(len(v),v,scratch) for g in fs);cases+=1;negative+=int(s<0);wrap+=sum(k>U32-10 for k in x);digest.update(scratch+v+b'\n')
    for il,sl,ol in ((19,84,95),(21,84,95),(20,83,95),(20,85,95),(20,84,94),(20,84,96)):
        assert all(native(f,(0,)*3,0,0,il,sl,ol)==(ERR,None,None) for f in fs);bad+=1
    for n,symbol in ((IL,'native_'+IL),(COUNT,'native_'+COUNT)):
        z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),*[str(objs[k][0]) for k in src if k!=n]],capture_output=True);assert z.returncode and symbol in z.stderr.decode()
    # Wrong but in-bounds lane selection: use first column for every supplied field.
    mut=src[N].replace(b'src:u64 = int.mul.wrap(idx,four)',b'src:u64 = int.sub.wrap(idx,idx)',1);assert mut!=src[N];mo=compile_hia(co,mut,b,'mut-lane',sym[N]);mf=get(linked([mo,*[objs[n][0] for n in src if n!=N]],b,'mut'));x=(0,2048,4096);w=peer.model(x);v=want(w,1,-1);assert native(mf,x,1,-1)!=(len(v),v,struct.pack('<6I',*w)+struct.pack('<6QIi',*w,1,-1)+b' \0/\0')
    report=dict(status='PASS',scope='ordinary supplied ILP32 fixed-point wire profile composed in x86-64 native HIA, actual original i386 C numeric reference plus host libc exact-format',comparison_cases=cases,negative_signed_format_cases=negative,wrapped_input_lanes=wrap,lp64_divergence_cases=diff,domain_shape_refusals=bad,compiled_wrong_numeric_lane_mutant_detected=True,missing_provider_refusals=2,typed_relocations=2,compiler_sha256=PIN,source_sha256=sha(src[N]),native_object_sha256=ids[N]['object'],provider_identities=ids,ilp32_provider_lock_sha256=sha(il_lock.read_bytes()),original_i386_c_elf=orig_refs,source_format_sha256=sha(FMT),native_cold_objects_identical=True,linked_shared_cold_identical=True,full_upstream_verified=True,transcript_sha256=digest.hexdigest(),physical_i386_hia='HOLD; actual i386 original C under QEMU, HIA native x86-64',live_scheduler_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
