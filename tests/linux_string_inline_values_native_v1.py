#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original three inline wrappers on copied ordinary caller values, not kernel memory."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_put_dec_reverse_values_native_v1 import body
import linux_string_helpers_native_v1 as helper
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,struct,tempfile,random,shutil,os,subprocess,re
from pathlib import Path
SRC=ROOT/'src/linux_string_inline_values_v1.hepta'
FIX=ROOT/'tests/fixtures/linux_string_inline_values_v1/target.c'
REF=ROOT/'tests/linux_reference/string_inline_values_locked/string_inline_helpers.h'
S='ed83f1444c79770beec9e46b57d4353eb0c78f09fba73c5e2492b5cc230fe301';O='80947fa83ac2bc2c5b7a5b382da0e0b73a9a2ae483ddb58b805148c1554014e0'
PIN_IDS=['linux_string_v1','linux_string_write_v1','linux_string_helpers_v1','linux_string_cstr_v1','linux_ctype_v1']
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v28.json'
def exact_original():
    b=ORIGINAL.read_bytes();assert sha(b)==ORIGINAL_SHA
    h=helper.ORIGINAL.read_bytes();assert sha(h)==helper.ORIGINAL_SHA
    c=helper.CTYPE.read_bytes();t=helper.TABLE.read_bytes();assert sha(c)==helper.CTYPE_SHA and sha(t)==helper.TABLE_SHA
    r=REF.read_bytes();assert sha(r)=='82783f80681b24e97e8b8b3a95a8afd408bcd6a61d1c189e7d13c3be20cb2b7c'
    macros=b'\n'.join(next(l for l in c.splitlines() if l.startswith(k)) for k in (b'#define _U\t',b'#define _L\t',b'#define _D\t',b'#define _C\t',b'#define _P\t',b'#define _S\t',b'#define _X\t',b'#define _SP\t',b'#define __ismask(',b'#define isspace('))
    tab=t[t.index(b'const unsigned char _ctype[]'):];tab=tab[:tab.index(b'};')+2]
    original=b'\n'.join(body(b,k) for k in (b'static void *check_bytes8(',b'void *memchr_inv(',b'void *memset32(',b'void *memset64(',b'size_t strlen('))
    original+=b'\n'+body(h,b'char *skip_spaces(')+b'\n'+body(h,b'char *strim(')
    return macros+b'\n'+tab+b'\n'+original+b'\n'+r
def model(kind,n,raw,val,width):
    if kind==0:return int(not any(raw[:n])),raw
    if kind==1:
        word=width//8;out=(val%(1<<width)).to_bytes(word,'little')*n
        return 0,out+raw[len(out):]
    return helper.model('strim',raw,b'',0,0)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+8*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    assert sha(INV.read_bytes())=='fb5fee9c558b75fcd83ef8e830b4aaa50dc2a68b11ec9a97749f080eccb05d49'
    pins={r['module']:r for r in json.loads(INV.read_text())['selected_modules']}
    roster=[dict(module=m,source=(ROOT/'src'/(m+'.hepta')).read_bytes(),source_sha256=pins[m]['source_sha256'],object_sha256=pins[m]['object_sha256']) for m in PIN_IDS]
    raw=SRC.read_bytes();assert sha(raw)==S;roster +=[dict(module=SRC.stem,source=raw,source_sha256=S,object_sha256=O)]
    rng=random.Random(20261224);rows=[]
    for n in range(65):
        for off in range(8):
            rows.append((0,n,off,0,bytes(64)))
            data=bytearray(64);data[(n-1) if n else 0]=rng.randrange(1,256);rows.append((0,n,off,0,bytes(data)))
    for n in range(9):
        for v in [0,1,0x11223344,0x1122334455667788,2**64-1]+[rng.getrandbits(64) for _ in range(16)]:rows.append((1,n,0,v,rng.randbytes(64)))
    pads=[0,9,10,11,12,13,32,160,65,0xff]
    for a0 in pads:
        for b in pads:
            rows.append((2,0,0,0,bytes([a0,b,0])+rng.randbytes(61)))
    for i in range(256):
        n=rng.randrange(64);text=bytes(rng.choice([9,10,32,160,65,66,0xff]) for _ in range(n));rows.append((2,0,i%8,0,text+b'\0'+rng.randbytes(63-n)))
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);exact=exact_original();(d/'parts.inc').write_bytes(exact);(d/'host.c').write_bytes(FIX.read_bytes())
        orders=[]
        for order,rr in [('forward',roster),('reverse',roster[::-1])]:
            (d/order).mkdir();fs,g=build_graph(comp,rr,d/order,38,12);dig=hashlib.sha256();natives=bad=0
            for w in (32,64):
                for k,n,off,v,data in rows:
                    want,output=model(k,n,data,v,w)
                    if k==0:
                        q=Guard(data[:n],bool(off&1))
                        try:actual=fs['native_linux_mem_is_zero_values_v1'](q.pointer if n else q.base,n,n)
                        finally:q.close()
                    else:
                        cap=64 if k==2 else min(64,n*(w//8)+3)
                        q=WriteGuard(data[:cap],bool(off&1))
                        try:
                            actual=fs['native_linux_memset_l_values_v1'](q.pointer,cap,v,n,w) if k==1 else fs['native_linux_strstrip_values_v1'](q.pointer,cap)
                            q.check(output[:cap])
                        finally:q.close()
                    assert actual==want,(w,k,n,actual,want);natives+=1;dig.update(struct.pack('<QQQQQ',w,k,n,off,actual)+output)
                z=WriteGuard(b'X'*7,True)
                try:
                    for cw,ct in [(w,65),(0,0),(w,65537)]:assert fs['native_linux_memset_l_values_v1'](z.pointer,7,1,ct,cw)==INVALID;z.check(z.data);bad+=1
                    assert fs['native_linux_strstrip_values_v1'](z.pointer,7)==INVALID;z.check(z.data);bad+=1
                    assert fs['native_linux_mem_is_zero_values_v1'](z.pointer,7,8)==INVALID;bad+=1
                finally:z.close()
                z=WriteGuard(b'',True)
                try:assert fs['native_linux_memset_l_values_v1'](z.base,0,MASK,0,w)==0;assert fs['native_linux_mem_is_zero_values_v1'](z.base,0,0)==1
                finally:z.close()
            orders.append(dict(order=order,graph=g,native_calls=natives,invalid_no_write=bad,zero_no_access_calls=4,stream_sha256=dig.hexdigest()))
        assert orders[0]['stream_sha256']==orders[1]['stream_sha256']
        profiles=[]
        for w in (64,32):
            rec=bytearray()
            for k,n,off,v,data in rows:
                want,out=model(k,n,data,v,w);rec+=struct.pack('<IIQ64sQ64s',k,n|(off<<8),v,data,want,out)
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                data=bytearray(rec)
                if neg:data[80]^=1
                (d/'rows.bin').write_bytes(data)
                args=['cc',f'-m{w}','-ffreestanding','-fno-builtin','-fno-strict-aliasing','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(rows)}',*flags]
                run(*args,'host.c','-o','target',cwd=d)
                elf=(d/'target').read_bytes();assert elf.count(bytes(data))==1 and ('ELF64' if w==64 else 'ELF32') in run('readelf','-Wh',str(d/'target')).decode()
                proc=subprocess.run([str(d/'target')] if w==64 else [str(qemu),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,rows=len(rows),actual_exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(data)));(d/'target').unlink()
        stack.NAMES={sym for r in roster for sym in re.search(rb'^exports\((.*?)\)',r['source'],re.M)[1].decode().split(',')}
        for o in orders:
            try:o['static_stack']=stack.analyze(d/o['order']/'ordinary-lib.so',sum(len(re.findall(rb'^fn ',r['source'],re.M)) for r in roster))
            except AssertionError as e:o['static_stack']={'status':'HOLD_STRICT_DECODER_REFUSAL','reason':str(e)}
        guard=FIX.with_name('guard.c');exe=d/'guard';run('cc','-O2','-pthread',str(guard),'-ldl','-o',str(exe))
        for o in orders:
            o['actual_guard_groups']=[]
            for mode,count in [(3,12),(0,4),(1,5),(2,3)]:
                proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(d/o['order']/'ordinary-lib.so'),str(mode)],capture_output=True,timeout=10)
                observed=json.loads(proc.stdout) if proc.returncode==0 else {'status':'HOLD_ACTUAL_GUARD_FAILURE','exit':proc.returncode,'stderr':proc.stderr.decode(errors='replace')[-500:]}
                if proc.returncode==0:assert observed=={'status':'PASS','actual_calls':count,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':3}
                o['actual_guard_groups'].append(dict(mode=mode,observed=observed))
        mutation=raw.replace(b'all_zero:bool = compare.eq(got,absent)',b'all_zero:bool = compare.ne(got,absent)')
        assert mutation!=raw
        (d/'wrong').mkdir();wf,wg=build_graph(comp,roster,d/'wrong',38,12,{SRC.stem:mutation})
        q=Guard(bytes(16),True)
        try:assert wf['native_linux_mem_is_zero_values_v1'](q.pointer,16,16)==0
        finally:q.close()
        report=dict(status='PASS_VALUE_SCOPE',overall_acceptance='HOLD_ACTUAL_STRSTRIP_AND_STRICT_DECODER',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_header_git_blob='5702daca4326b7ebbfcecf6a84f710fe75ef8542',original_header_sha256='4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5',retained_excerpt_sha256=sha(REF.read_bytes()),original_C_exact_parts_sha256=sha(exact),fixture_sha256=sha(FIX.read_bytes()),guard_source_sha256=sha(guard.read_bytes()),compiled_wrong_bool_graph=wg,guard_initial_history='Initial combined protected-stack run exited nonzero; exact grouped isolation retains actual failures without weakening 16K+4K.',profiles=profiles,orders=orders,native_actual_calls=sum(o['native_calls'] for o in orders),actual_original_C_calls=sum(r['rows'] for r in profiles if r['actual_exit']==0),scope='Three original ordinary inline wrappers: anonymous copied byte values all-zero, caller-owned aligned original 32/64 word fill (HIA actual little-endian host), fixed literal mutable strip alias. Existing providers exact typed reuse, original functions compiled not reimplemented C. No new basic algorithms; no actual region, security erase, system, permission, pointer state or kernel.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(report['native_actual_calls'],report['actual_original_C_calls'])
if __name__=='__main__':main()
