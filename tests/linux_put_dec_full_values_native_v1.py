#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original ABI-specific reverse decimal full unsigned word and helper4 scratch."""
from linux_string_native_v1 import C,P,U,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,link
from linux_ordinary_graph_builder_v3 import build_graph
from linux_put_dec_reverse_values_native_v1 import REF,body,original
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,re,struct,tempfile,random,shutil,os,subprocess
from pathlib import Path
SRC=ROOT/'src/linux_put_dec_full_values_v1.hepta';FIX=ROOT/'tests/fixtures/linux_put_dec_full_v1/target.c'
S='6502612411ff9f6c577ccd467b1d1ce37f9e0b8f050bfbce63b48a659b009ebd'
O='15ca7e745d6ccdb2e3982e03c6a64f2d2a505c75187cf2880a1b2f4bd7b6ed2e'
PINS=[('linux_div_u64_scalar_v1','726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3','a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'),('linux_put_dec_reverse_values_v1','bd3f5def371433abfbbb628a90dbe9d3fcdeeaba226ebec78b575abbc1f450ef','819ddf682570a1a776185ee036223ad1f8c825cf2d5633e5202a65b0f00d4e82')]
def original_full():
    h=REF.read_bytes()
    return original()+b'\n#if TARGET_WIDTH == 64\n'+body(h,b'static noinline_for_stack\nchar *put_dec(')+b'\n#else\n'+body(h,b'static noinline_for_stack\nunsigned put_dec_helper4(')+b'\n'+body(h,b'static\nchar *put_dec(')+b'\n#endif\n'
def expect(v,w,mode):
    if mode:
        q,r=divmod(v,10000);return q,str(r).zfill(4).encode()[::-1]
    b=str(v).encode()[::-1];n=len(b);physical=n+(n&1)
    if w==32 and 9<=n<12:physical=12
    return n,b+b'0'*(physical-n)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+6*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    rng=random.Random(20261224)
    values=sorted(set(list(range(100))+[10**i+j for i in range(1,20) for j in range(-4,5) if 0<=10**i+j<2**64]+[2**64-1-i for i in range(128)]+[rng.getrandbits(64) for _ in range(2048)]+[rng.randrange(10**12-10**8)+10**8 for _ in range(512)]))
    helpers=sorted(set(list(range(100))+[10000*i+j for i in (1,2,99,100,101,65535,112552) for j in range(-3,4) if 0<=10000*i+j<=1125520955]+[1125520955-i for i in range(64)]+[rng.randrange(1125520956) for _ in range(1024)]))
    raw=SRC.read_bytes();assert sha(raw)==S
    provider_rows=[dict(module=m,source=(ROOT/'src'/(m+'.hepta')).read_bytes(),source_sha256=s,object_sha256=o) for m,s,o in PINS]
    own=dict(module=SRC.stem,source=raw,source_sha256=S,object_sha256=O);roster=provider_rows+[own]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);exact=original_full();(d/'parts.inc').write_bytes(exact);(d/'host.c').write_bytes(FIX.read_bytes())
        orders=[]
        for order,rr in [('forward',roster),('reverse',roster[::-1])]:
            (d/order).mkdir()
            fs,g=build_graph(comp,rr,d/order,5,3);f=fs['native_linux_put_dec_full_values_v1'];h=fs['native_linux_put_dec_helper4_values_v1']
            dig=hashlib.sha256();good=bad=tail_diff=0
            for w,vs,m in [(32,values,0),(64,values,0),(32,helpers,1)]:
                for v in vs:
                    n,word=expect(v,w,m);tail_diff+=int(not m and w==32 and len(word)!=len(expect(v,64,0)[1]))
                    for cap in (len(word),len(word)+3):
                        x=WriteGuard(b'\xa5'*cap,bool(v&1))
                        try:
                            got=h(x.pointer,cap,v) if m else f(x.pointer,cap,v,w);assert got==n,(w,m,v,got,n)
                            want=word+b'\xa5'*(cap-len(word));x.check(want);good+=1;dig.update(struct.pack('<QQQQQ',w,m,v,cap,n)+want)
                        finally:x.close()
                    x=WriteGuard(b'\xa5'*(len(word)-1),bool(v&1))
                    try:assert (h(x.pointer,len(word)-1,v) if m else f(x.pointer,len(word)-1,v,w))==INVALID;x.check(x.data);bad+=1
                    finally:x.close()
            for w,m,v,cap in [(0,0,1,20),(128,0,1,20),(32,0,1,33),(32,1,1125520956,8),(32,1,2**64-1,8),(32,1,0,33)]:
                x=WriteGuard(b'X'*cap,True)
                try:assert (h(x.pointer,cap,v) if m else f(x.pointer,cap,v,w))==INVALID;x.check(x.data);bad+=1
                finally:x.close()
            orders.append(dict(order=order,graph=g,native_actual_calls=good,invalid_no_write=bad,physical_tail_diff_rows=tail_diff,stream=dig.hexdigest()))
        assert orders[0]['stream']==orders[1]['stream']
        profiles=[]
        for w in (64,32):
            sub=[(v,0) for v in values]+([(v,1) for v in helpers] if w==32 else [])
            rec=bytearray()
            for v,m in sub:
                n,word=expect(v,w,m);rec+=struct.pack('<QBI34s',v,m,n,b'\xa5'*2+word+b'\xa5'*(32-len(word)))
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                data=bytearray(rec)
                if neg:data[15]^=1
                (d/'rows.bin').write_bytes(data)
                args=['cc',f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(sub)}',*flags]
                run(*args,'host.c','-o','target',cwd=d)
                elf=(d/'target').read_bytes();assert elf.count(bytes(data))==1 and ('ELF64' if w==64 else 'ELF32') in run('readelf','-Wh',str(d/'target')).decode()
                proc=subprocess.run([str(d/'target')] if w==64 else [str(qemu),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,actual_rows=len(sub),exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(data)))
                (d/'target').unlink()
        guard=FIX.with_name('guard.c');exe=d/'guard';run('cc','-O2','-pthread',str(guard),'-ldl','-o',str(exe))
        stack.NAMES={'native_linux_put_dec_full_values_v1','native_linux_put_dec_helper4_values_v1','native_linux_div_u64_scalar_v1','native_linux_div_u64_remainder_scalar_v1','native_linux_put_dec_reverse_values_v1'}
        for order in orders:
            so=d/order['order']/'ordinary-lib.so'
            order['static_stack']=stack.analyze(so,5)
            proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(so)],capture_output=True,timeout=10)
            assert proc.returncode==0,proc.stderr
            guarded=json.loads(proc.stdout);assert guarded=={'status':'PASS','actual_calls':10,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2}
            order['actual_guard']=guarded
        # A real alternate candidate with physical 32-bit trailing-zero logic removed.
        mutation=raw.replace(b'r_physical:u64 = select(r_twelve_needed,r_twelve,r_even)',b'r_physical:u64 = select(r_twelve_needed,r_even,r_even)');assert mutation!=raw
        (d/'wrong').mkdir()
        fs,g=build_graph(comp,roster,d/'wrong',5,3,{SRC.stem:mutation})
        x=WriteGuard(b'X'*16,True)
        try:assert fs['native_linux_put_dec_full_values_v1'](x.pointer,16,100000000,32)==9;x.check(b'0000000010'+b'X'*6)
        finally:x.close()
        report=dict(status='PASS_VALUE_SCOPE',linux_commit='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',original_whole_git_blob='1d95ab9314bf7d16623129d51930a0e17cd60bd6',original_source_sha256=sha(REF.read_bytes()),original_excerpts_sha256=sha(exact),source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,fixture_sha256=sha(FIX.read_bytes()),qemu_i386_sha256=sha(qemu.read_bytes()),providers=PINS,profiles=profiles,orders=orders,actual_original_C_calls=sum(r['actual_rows'] for r in profiles if r['exit']==0),native_actual_calls=sum(r['native_actual_calls'] for r in orders),invalid_no_write=sum(r['invalid_no_write'] for r in orders),wrong_tail=g,guard_source_sha256=sha(guard.read_bytes()),initial_harness_history='Initial orchestrator lacked temporary per-order graph directory; fixed only harness and replayed all original and HIA rows.',scope='Anonymous unsigned 64-bit numeric word to reverse ASCII scratch original put_dec 32/64 profiles and original put_dec_helper4 input <=1125520955. Original 32-bit 9..11-digit values write 12 physical bytes even if logical pointer recedes, original LP64 writes pair rounded; exact complete scratch including poison, no NUL. Original LP64 do_div local arithmetic shim only; no actual format/log/system/kernel',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print({k:report[k] for k in ('native_actual_calls','invalid_no_write','actual_original_C_calls')})
if __name__=='__main__':main()
