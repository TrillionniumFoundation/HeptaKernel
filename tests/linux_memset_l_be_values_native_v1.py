#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit ordinary BE word sequence projection, actual original BE C value reference."""
from linux_string_native_v1 import C,P,U,INVALID,ROOT,COMPILER_SHA,sha,run,MASK
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import linux_string_inline_values_native_v1 as original
import linux_string_inline_be_reference_v1 as prior
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,struct,tempfile,os,shutil,subprocess,re
from pathlib import Path
SRC=ROOT/'src/linux_memset_l_be_values_v1.hepta';FIX=ROOT/'tests/fixtures/linux_memset_l_be_values_v1/guard.c'
S='cd6a107be23e949486fbb72f82628f9320a0cd7118c54190e3bdf4653ca84da6';O='6f449d911c5f0e95ac38dad5c5fbc67d21387dc48a2fb969ecbfd8a793180c82'
PIN=('linux_unaligned_fixed_v1','5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d','541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b')
BASE=ROOT/'validation/native-linux-string-inline-be-v1-20261224/report.json'
def model(raw,n,v,w):
    word=w//8;return (v%(1<<w)).to_bytes(word,'big')*n+raw[n*word:]
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','sparc-root','qemu-sparc','qemu-sparc64','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();comp=a.compiler.resolve();root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14'
    assert sha(comp.read_bytes())==COMPILER_SHA and sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
    targets={32:a.qemu_sparc.resolve(),64:a.qemu_sparc64.resolve()}
    for w,key in [(32,'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387'),(64,'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a')]:assert sha(targets[w].read_bytes())==key
    assert sha(BASE.read_bytes())=='51d28c72ffe2b2c9c9c23e93239b14837766f1e6db7d15d58793b3fd32166672'
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+8*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    raw=SRC.read_bytes();assert sha(raw)==S;m,h,o=PIN
    roster=[dict(module=m,source=(ROOT/'src'/(m+'.hepta')).read_bytes(),source_sha256=h,object_sha256=o),dict(module=SRC.stem,source=raw,source_sha256=S,object_sha256=O)]
    r=[(k,n,off,v,data) for k,n,off,v,data in prior.rows() if k==1]
    old=json.loads(BASE.read_text());full_rows=prior.rows();width_pins={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);exact=original.exact_original();fixture=original.FIX.read_bytes();assert sha(exact)==old['original_C_exact_parts_sha256'] and sha(fixture)==old['original_fixture_sha256']
        (d/'parts.inc').write_bytes(exact);(d/'host.c').write_bytes(fixture)
        profiles=[]
        env=dict(os.environ,PATH=str(root/'usr/bin')+':/usr/bin:/bin',LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
        for w in (32,64):
            rec=bytearray()
            for k,n,off,v,data in full_rows:
                want,out=original.model(k,n,data,v,w)
                if k==1:out=model(data,n,v,w)
                rec+=struct.pack('<IIQ64sQ64s',k,n|(off<<8),v,data,want,out)
            assert sha(rec)==old['per_width_word_byte_order'][str(w)]['BE_records_sha256']
            narrow=bytearray()
            for k,n,off,v,data in r:narrow+=struct.pack('<IIQ64sQ64s',k,n|(off<<8),v,data,0,model(data,n,v,w))
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                b=bytearray(narrow)
                if neg:b[80]^=1
                (d/'rows.bin').write_bytes(b)
                args=[gcc,f'-m{w}','-mcpu='+('v8' if w==32 else 'v9'),'-ffreestanding','-fno-builtin','-fno-strict-aliasing','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(r)}',*flags]
                run(*args,'host.c','-o','target',cwd=d,env=env)
                elf=(d/'target').read_bytes();hdr=run('readelf','-Wh',str(d/'target')).decode()
                assert elf.count(bytes(b))==1 and ('ELF64' if w==64 else 'ELF32') in hdr and 'big endian' in hdr
                proc=subprocess.run([str(targets[w]),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,rows=len(r),exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(b)));(d/'target').unlink()
        orders=[]
        for order,rr in [('forward',roster),('reverse',roster[::-1])]:
            (d/order).mkdir();fs,g=build_graph(comp,rr,d/order,21,2);f=fs['native_linux_memset_l_be_values_v1'];di=hashlib.sha256();calls=invalid=0
            for w in (32,64):
                for k,n,off,v,data in r:
                    need=n*w//8
                    for cap in (need,min(64,need+3)):
                        z=WriteGuard(data[:cap],bool(v&1))
                        try:assert f(z.pointer if cap else z.base,cap,v,n,w)==0;want=model(data[:cap],n,v,w);z.check(want);di.update(struct.pack('<QQQQ',w,n,v,cap)+want);calls+=1
                        finally:z.close()
                    if need:
                        z=WriteGuard(data[:need-1],True)
                        try:assert f(z.pointer,need-1,v,n,w)==INVALID;z.check(z.data);invalid+=1
                        finally:z.close()
                count=65536//(w//8);z=WriteGuard(b'X'*65536,True)
                try:assert f(z.pointer,65536,MASK-1,count,w)==0;z.check(model(z.data,count,MASK-1,w));calls+=1
                finally:z.close()
                for cap,n,width in [(0,1,w),(65537,0,w),(16,count+1,w),(16,1,0),(16,MASK,w)]:
                    z=WriteGuard(b'X'*cap,True)
                    try:assert f(z.pointer if cap else z.base,cap,1,n,width)==INVALID;z.check(z.data);invalid+=1
                    finally:z.close()
            stack.NAMES={n for r0 in roster for n in re.search(rb'^exports\((.*?)\)',r0['source'],re.M)[1].decode().split(',')}
            try:st=stack.analyze(d/order/'ordinary-lib.so',sum(len(re.findall(rb'^fn ',r0['source'],re.M)) for r0 in roster))
            except AssertionError as e:st={'status':'HOLD_STRICT_DECODER_REFUSAL','reason':str(e)}
            orders.append(dict(order=order,graph=g,actual_native_calls=calls,invalid_no_write=invalid,stream_sha256=di.hexdigest(),static_stack=st))
        assert orders[0]['stream_sha256']==orders[1]['stream_sha256']
        guard=d/'guard';run('cc','-O2','-pthread',str(FIX),'-ldl','-o',str(guard))
        for o0 in orders:
            proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(guard),str(d/o0['order']/'ordinary-lib.so')],capture_output=True,timeout=10)
            o0['actual_guard']=json.loads(proc.stdout) if proc.returncode==0 else dict(status='HOLD_ACTUAL_GUARD_FAILURE',exit=proc.returncode,stderr=proc.stderr.decode(errors='replace')[-500:])
            if proc.returncode==0:assert o0['actual_guard']=={'status':'PASS','actual_calls':8,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':3}
        src=roster[0]['source'];bad=src
        for n,width in [(b'32',b'4'),(b'64',b'8')]:
            needle=b'fn native_linux_put_unaligned_be'+n+b'_v1(buffer:mutbuf,offset:u64,value:u64) -> (u64) effects(write,trap) entry(start)\nblock start(buffer:mutbuf,offset:u64,value:u64)\n  width:u64 = const() {"value":'+width+b'}\n  big:bool = const() {"value":true}'
            assert bad.count(needle)==1;bad=bad.replace(needle,needle.replace(b'"value":true',b'"value":false'))
        (d/'wrong').mkdir();fs,wg=build_graph(comp,roster,d/'wrong',21,2,{m:bad});f=fs['native_linux_memset_l_be_values_v1']
        z=WriteGuard(b'X'*8,True)
        try:assert f(z.pointer,8,0x1122334455667788,1,64)==0;z.check(bytes.fromhex('8877665544332211'))
        finally:z.close()
        report=dict(status='PASS_VALUE_SCOPE',overall_acceptance='HOLD_CONSERVATIVE_ENGINEERING_STACK',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,prior_BE_original_reference_sha256=sha(BASE.read_bytes()),original_header_git_blob=old['original_header_git_blob'],original_C_exact_parts_sha256=sha(exact),original_fixture_sha256=sha(fixture),guard_source_sha256=sha(FIX.read_bytes()),provider_pin=PIN,profiles=profiles,orders=orders,actual_original_C_calls=sum(p['rows'] for p in profiles if p['exit']==0),native_actual_calls=sum(o['actual_native_calls'] for o in orders),compiled_wrong_endian_provider=wg,scope='Explicit BE projection of anonymous caller-owned u32/u64 word values into bounded byte view, original BE memset_l only as numerical fixture, true SPARC32/64 reference and existing exact byte-order provider. No BE target HIA, no actual memory region/security erase/device/system, no new original function coverage. Existing LE wrapper and original BE difference receipt unchanged.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(report['actual_original_C_calls'],report['native_actual_calls'])
if __name__=='__main__':main()
