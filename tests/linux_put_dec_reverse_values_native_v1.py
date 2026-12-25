#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual original reverse decimal pair scratch on 32- and 64-bit C."""
from linux_string_native_v1 import C,P,U,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,link,abi_records
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,re,struct,tempfile,random,shutil,os,subprocess
from pathlib import Path
SRC=ROOT/'src/linux_put_dec_reverse_values_v1.hepta'
REF=ROOT/'tests/linux_reference/parser_locked/lib/vsprintf.c'
FIX=ROOT/'tests/fixtures/linux_put_dec_reverse_v1/target.c'
S='bd3f5def371433abfbbb628a90dbe9d3fcdeeaba226ebec78b575abbc1f450ef'
O='819ddf682570a1a776185ee036223ad1f8c825cf2d5633e5202a65b0f00d4e82'
def body(b,m):
    a=b.index(m);s=b.index(b'{',a);depth=1;i=s+1
    while depth:
        depth+=(b[i]==123)-(b[i]==125);i+=1
    return b[a:i]
def original():
    b=REF.read_bytes()
    assert sha(b)=='39d2056dda73b272f199b00b691c370e7204ebebb180a26e83c6db3c44c5ca6c' and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='1d95ab9314bf7d16623129d51930a0e17cd60bd6'
    tab=b[b.index(b'static const u16 decpair[100]'):];tab=tab[:tab.index(b'};')+2]
    trunc=body(b,b'static noinline_for_stack\nchar *put_dec_trunc8(')
    full8=body(b,b'static noinline_for_stack\nchar *put_dec_full8(')
    full4=body(b,b'static void\nput_dec_full4(')
    return tab+b'\n'+trunc+b'\n#if TARGET_WIDTH == 64\n'+full8+b'\n#else\n'+full4+b'\n#endif\n'
def expect(n,mode):
    if mode==0:
        q=str(n).encode()[::-1];return len(q),q+b'0'*(len(q)%2)
    k=8 if mode==1 else 4
    return k,str(n).zfill(k).encode()[::-1]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--qemu-i386',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args()
    comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+5*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    rng=random.Random(20261224);values=sorted(set(list(range(100))+[10**i+j for i in range(1,9) for j in range(-4,5) if 0<=10**i+j<=99999999]+[rng.randrange(100000000) for _ in range(2048)]))
    small=sorted(set([v for v in values if v<10000]+[rng.randrange(10000) for _ in range(512)]))
    rows=[(v,m) for m,vals in ((0,values),(1,values),(2,small)) for v in vals]
    raw=SRC.read_bytes();assert sha(raw)==S
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);exact=original();(d/'parts.inc').write_bytes(exact);(d/'host.c').write_bytes(FIX.read_bytes())
        objs=native(comp,raw);assert sha(objs)==O;(d/'n.o').write_bytes(objs)
        so=link(d,[d/'n.o'],'n.so');assert not run('nm','-u',str(so)).strip()
        lib=C.CDLL(str(so));fn=lib.native_linux_put_dec_reverse_values_v1;fn.argtypes=[P,U,U,U];fn.restype=U
        stream=hashlib.sha256();valid=invalid=0
        for v,m in rows:
            n,word=expect(v,m)
            for cap in [len(word),len(word)+3]:
                z=WriteGuard(b'\xa5'*cap,bool(v&1))
                try:assert fn(z.pointer,cap,v,m)==n;want=word+b'\xa5'*(cap-len(word));z.check(want);valid+=1;stream.update(struct.pack('<QQQQ',v,m,cap,n)+want)
                finally:z.close()
            z=WriteGuard(b'\xa5'*(len(word)-1),bool(v&1))
            try:assert fn(z.pointer,len(word)-1,v,m)==INVALID;z.check(z.data);invalid+=1
            finally:z.close()
        for v,m,cap in [(100000000,0,8),(100000000,1,8),(10000,2,8),(0,3,8),(0,0,33),(2**64-1,0,8),(0,0,0)]:
            z=WriteGuard(b'\xa5'*cap,True)
            try:assert fn(z.pointer if cap else z.base,cap,v,m)==INVALID;z.check(z.data);invalid+=1
            finally:z.close()
        profiles=[]
        for w in (64,32):
            sub=[(v,m) for v,m in rows if m in (0,1 if w==64 else 2)]
            record=bytearray()
            for v,m in sub:
                n,word=expect(v,m);record+=struct.pack('<IBB18s',v,m,n,b'\xa5'*2+word+b'\xa5'*(16-len(word)))
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                data=bytearray(record)
                if neg:data[8]^=1
                (d/'rows.bin').write_bytes(data)
                args=['cc',f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(sub)}',*flags]
                run(*args,'host.c','-o','target',cwd=d)
                elf=(d/'target').read_bytes();assert elf.count(bytes(data))==1 and ('ELF64' if w==64 else 'ELF32') in run('readelf','-Wh',str(d/'target')).decode()
                proc=subprocess.run([str(d/'target')] if w==64 else [str(qemu),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,actual_rows=len(sub),exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(data)))
                (d/'target').unlink()
        bad_src=raw.replace(b'd_ascii:u64 = const() {"value":48}',b'd_ascii:u64 = const() {"value":49}')
        assert bad_src!=raw
        wrong=native(comp,bad_src);(d/'w.o').write_bytes(wrong);wso=link(d,[d/'w.o'],'w.so');wl=C.CDLL(str(wso));wf=wl.native_linux_put_dec_reverse_values_v1;wf.argtypes=[P,U,U,U];wf.restype=U
        x=WriteGuard(b'X'*8,True)
        try:assert wf(x.pointer,8,0,0)==1;x.check(b'11'+b'X'*6)
        finally:x.close()
        assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000
        stack.NAMES={'native_linux_put_dec_reverse_values_v1'}
        static=stack.analyze(so,1)
        assert static['engineering_pass']==1
        guard=FIX.with_name('guard.c');exe=d/'guard'
        run('cc','-O2','-pthread',str(guard),'-ldl','-o',str(exe))
        proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(so)],capture_output=True,timeout=10)
        assert proc.returncode==0,proc.stderr
        guarded=json.loads(proc.stdout);assert guarded=={'status':'PASS','actual_calls':9,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2}
        report=dict(status='PASS_VALUE_SCOPE',linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',original_source_git_blob='1d95ab9314bf7d16623129d51930a0e17cd60bd6',original_source_sha256=sha(REF.read_bytes()),original_excerpts_sha256=sha(exact),source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,fixture_sha256=sha(FIX.read_bytes()),qemu_i386_sha256=sha(qemu.read_bytes()),profiles=profiles,native_rows=len(rows),native_actual_calls=valid,invalid_no_write=invalid,actual_original_C_calls=sum(r['actual_rows'] for r in profiles if r['exit']==0),compiled_wrong_ascii_sha256=sha(wrong),static_stack=static,actual_guard=guarded,guard_source_sha256=sha(guard.read_bytes()),arithmetic_identity='3435973837=(2^35+2)/10; for n<=99999999 reciprocal shift differs from exact n/10 by <0.001, less than remaining 0.1 spacing; product <2^59; quotient exact',stream_sha256=stream.hexdigest(),scope='Ordinary anonymous numeric literal reverse ASCII scratch original put_dec_trunc8 and ABI-specific put_dec_full8/full4; original physical pair rounded extra zero on odd logical count, no NUL, explicit result offset; caller-owned output <=32. Original exact 32-bit and 64-bit C, not actual target HIA. No format pointer, logs, real data or kernel.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print({k:report[k] for k in ('native_actual_calls','invalid_no_write','actual_original_C_calls')})
if __name__=='__main__':main()
