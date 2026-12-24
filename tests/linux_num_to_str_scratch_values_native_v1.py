#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original numeric caller, explicit anonymous scratch and two fixed typed profile entries."""
from linux_string_native_v1 import C,P,U,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_put_dec_reverse_values_native_v1 import REF,body
import linux_put_dec_full_values_native_v1 as full
import linux_num_to_str_native_v1 as old
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,struct,tempfile,random,shutil,os,subprocess,re
from pathlib import Path
SRC=ROOT/'src/linux_num_to_str_scratch_values_v1.hepta';FIX=ROOT/'tests/fixtures/linux_num_to_str_scratch_v1/target.c'
S='543b3e93ecaec6408104964623c770518454976547b27c1ce6196a1a5b6a2a5d';O='92287ee2e330a2c83c9331d3c5942ae6318c0dd064a727e5f87c15a5e27eb3da'
PINS=full.PINS+[(full.SRC.stem,full.S,full.O),('linux_num_to_str_v1','ef059a36565e1cef45beb5c5a92c53ea8fcaa0bce0234a0fd8ffad93f085e0c6','750a3d128f664fab4d6a7986f0f212cdff6f8d79612c5be3a815e4dd843c09ab')]
def original():
    b=old.DIV.read_bytes();assert sha(b)==old.DIV_SHA and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==old.DIV_BLOB
    j=b.index(b'# define do_div(n,base)');macro=b[j:b.index(b'\n\n#elif',j)]
    return b'#if TARGET_WIDTH == 64\n'+macro+b'\n#endif\n'+full.original_full()+b'\n'+body(REF.read_bytes(),b'int num_to_str(')+b'\n'
def output_and_scratch(v,sz,wd,profile):
    rc,out=old.model(v,sz,wd)
    scratch=bytes([48+v]) if v<10 else full.expect(v,profile,0)[1]
    return rc,out,scratch
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+8*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    rng=random.Random(20261224);rows=[]
    vals=sorted(set([0,1,9,10,11,123,100000000,99999999999,2**64-1]+[10**k+j for k in range(1,20) for j in (-1,0,1) if 0<=10**k+j<2**64]))
    for v in vals:
        n=len(str(v))
        for size in (-1,0,n-1,n,n+1,32,64,0x7fffffff,0x80000000):
            for width in (0,1,n,n+1,32,64,0xffffffff):
                rows.append((v,size,width))
    for _ in range(1024):rows.append((rng.getrandbits(64),rng.randrange(65),rng.randrange(65)))
    raw=SRC.read_bytes();assert sha(raw)==S
    roster=[dict(module=m,source=(ROOT/'src'/(m+'.hepta')).read_bytes(),source_sha256=s,object_sha256=o) for m,s,o in PINS]+[dict(module=SRC.stem,source=raw,source_sha256=S,object_sha256=O)]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);exact=original();(d/'parts.inc').write_bytes(exact);(d/'host.c').write_bytes(FIX.read_bytes())
        orders=[]
        for order,rr in [('forward',roster),('reverse',roster[::-1])]:
            (d/order).mkdir();fs,g=build_graph(comp,rr,d/order,9,9)
            dig=hashlib.sha256();calls=olds=invalid=overflow=small=0
            for w in (32,64):
                f=fs['native_linux_num_to_str_scratch'+str(w)+'_values_v1'];prev=fs['native_linux_num_to_str_v1']
                for v,sz,wd in rows:
                    n,out,scr=output_and_scratch(v,sz,wd,w);cap=n+2
                    x=WriteGuard(b'\xa5'*cap,bool(v&1));t=WriteGuard(b'\xa5'*24,not bool(v&1));prior=WriteGuard(b'\xa5'*cap,bool(v&1))
                    try:
                        got=f(x.pointer,cap,t.pointer,24,v,old.limits(sz,wd));assert got==n,(w,v,sz,wd,got,n)
                        want=out+b'\xa5'*(cap-len(out));sw=scr+b'\xa5'*(24-len(scr));x.check(want);t.check(sw);calls+=1
                        assert prev(prior.pointer,cap,v,sz&((1<<64)-1),wd&((1<<64)-1))==n;prior.check(want);olds+=1;overflow+=n==0;small+=v<=9
                        dig.update(struct.pack('<QQQQ',w,v,sz&0xffffffff,wd&0xffffffff)+want+sw)
                    finally:x.close();t.close();prior.close()
                f=fs['native_linux_num_to_str_scratch'+str(w)+'_values_v1']
                for cap,sl,v,size,width in [(2,24,123,8,0),(8,23,123,8,0),(8,25,123,8,0),(65537,24,123,8,0),(0,24,123,8,0)]:
                    x=WriteGuard(b'X'*min(cap,65537),True);t=WriteGuard(b'X'*sl,False)
                    try:assert f(x.pointer if cap else x.base,cap,t.pointer,sl,v,old.limits(size,width))==INVALID;x.check(x.data);t.check(t.data);invalid+=1
                    finally:x.close();t.close()
                # Public maximum admitted width, checked actual output and original overflow precedence.
                x=WriteGuard(b'X'*65536,True);t=WriteGuard(b'X'*24,True)
                try:assert f(x.pointer,65536,t.pointer,24,1,old.limits(65536,65536))==65536;x.check(b' '*65535+b'1');t.check(b'1'+b'X'*23)
                finally:x.close();t.close()
                x=WriteGuard(b'',True);t=WriteGuard(b'X'*24,True)
                try:assert f(x.base,0,t.pointer,24,123,old.limits(-1,65536))==0;t.check(b'3210'+b'X'*20)
                finally:x.close();t.close()
            orders.append(dict(order=order,graph=g,actual_calls=calls,old_direct_calls=olds,invalid_no_write=invalid,numeric_overflow_no_output=overflow,single_digit_rows=small,stream_sha256=dig.hexdigest()))
        assert orders[0]['stream_sha256']==orders[1]['stream_sha256']
        profiles=[]
        for w in (64,32):
            rec=bytearray()
            for v,sz,wd in rows:
                n,out,scr=output_and_scratch(v,sz,wd,w);assert n<=64
                rec+=struct.pack('<QIII68s28s',v,sz&0xffffffff,wd&0xffffffff,n,b'\xa5'*2+out+b'\xa5'*(66-len(out)),b'\xa5'*2+scr+b'\xa5'*(26-len(scr)))
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                data=bytearray(rec)
                if neg:data[22]^=1
                (d/'rows.bin').write_bytes(data);args=['cc',f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}',*flags]
                run(*args,'host.c','-o','target',cwd=d)
                elf=(d/'target').read_bytes();assert elf.count(bytes(data))==1 and ('ELF64' if w==64 else 'ELF32') in run('readelf','-Wh',str(d/'target')).decode()
                proc=subprocess.run([str(d/'target')] if w==64 else [str(qemu),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,rows=len(rows),exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(data)));(d/'target').unlink()
        stack.NAMES={name for r in roster for name in re.search(rb'^exports\((.*?)\)',r['source'],re.M)[1].decode().split(',')}
        for order in orders:order['static_stack']=stack.analyze(d/order['order']/'ordinary-lib.so',sum(len(re.findall(rb'^fn ',r['source'],re.M)) for r in roster))
        guard=FIX.with_name('guard.c');exe=d/'guard';run('cc','-O2','-pthread',str(guard),'-ldl','-o',str(exe))
        for order in orders:
            proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(d/order['order']/'ordinary-lib.so')],capture_output=True,timeout=10)
            assert proc.returncode==0,proc.stderr
            observed=json.loads(proc.stdout);assert observed=={'status':'PASS','actual_calls':10,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':4}
            order['actual_guard']=observed
        assert raw.count(b'r_space:u8 = const() {"value":32}')==2
        mutation=raw.replace(b'r_space:u8 = const() {"value":32}',b'r_space:u8 = const() {"value":33}')
        (d/'wrong').mkdir();wf,wg=build_graph(comp,roster,d/'wrong',9,9,{SRC.stem:mutation})
        x=WriteGuard(b'X'*8,True);t=WriteGuard(b'X'*24,False)
        try:
            assert wf['native_linux_num_to_str_scratch64_values_v1'](x.pointer,8,t.pointer,24,123,old.limits(8,5))==5
            x.check(b'!!123XXX');t.check(b'3210'+b'X'*20)
        finally:x.close();t.close()
        report=dict(status='PASS_VALUE_SCOPE',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_whole_git_blob='1d95ab9314bf7d16623129d51930a0e17cd60bd6',original_source_sha256=sha(REF.read_bytes()),original_div64_git_blob=old.DIV_BLOB,original_div64_sha256=old.DIV_SHA,original_exact_excerpts_sha256=sha(exact),fixture_sha256=sha(FIX.read_bytes()),provider_pins=PINS,guard_source_sha256=sha(guard.read_bytes()),compiled_wrong_padding_graph=wg,profiles=profiles,orders=orders,actual_original_C_calls=sum(r['rows'] for r in profiles if r['exit']==0),native_actual_calls=sum(o['actual_calls'] for o in orders),prior_native_output_differential_calls=sum(o['old_direct_calls'] for o in orders),numeric_profile_boundary_native_calls=8,initial_ABI_history='First one-export 7 physical ABI args refused by pinned compiler exit 2/no object, split into two independent fixed-profile exports with 6 physical arguments; no bounds/provider change.',scope='Only copied anonymous numeric caller output+separate explicit 24-byte scratch; original num_to_str C result and whole output compared, separate original put_dec helper observation matches scratch, no claim hidden native original C local scratch. Invalid adapter views refuse before any writes. Original semantic width/size failure still observes caller scratch but no output. Exact LP64 macro and ILP32 C. Two independent fixed-profile exports, one original function already separately covered, no new original coverage and no actual format/log/system/kernel.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print({k:report[k] for k in ('native_actual_calls','actual_original_C_calls')})
if __name__=='__main__':main()
