#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual local+canonical external ordinary objects, bounded dual-order links."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_ordinary_post_v8_link_smoke_v7 import smoke as smoke_prev29
from linux_ordinary_post_v8_link_smoke_v6 import smoke as smoke_prev160
import linux_packing_u64_values_native_v1 as pack
import linux_packed_fields_values_native_v1 as fields
import linux_taus113_supplied_values_native_v1 as taus
import linux_uuid_literal_ascii_values_native_v1 as uuid_fmt
import linux_calendar_literal_ascii_values_native_v1 as cal
import linux_printf_format_decode_values_native_v1 as dec
import argparse,json,tempfile,shutil,os,re,struct,hashlib
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json'
CAP=12*(1<<20)
def measure(d,stages,stage):
    n=sum(x.stat().st_blocks*512 for x in d.rglob('*'))+d.stat().st_blocks*512;stages[stage]=n
    assert n<=CAP and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000,(stage,n)
    return n
def smoke(f,new,rows):
    seen=set();digest=hashlib.sha256();calls=0
    def call(sym,want,*args):
        nonlocal calls
        sym='native_linux_'+sym+'_v1';got=f[sym](*args);assert got==want,(sym,got,want);seen.add(sym);calls+=1;digest.update(sym.encode()+b'\0'+struct.pack('<Q',got&MASK))
    call('swab16_value',0x7856,0x12345678);call('swab32_value',0x78563412,0x12345678);call('swab64_value',0x0807060504030201,0x0102030405060708);call('swahw32_value',0x56781234,0x12345678);call('swahb32_value',0x34127856,0x12345678)
    initial=b'\x91'*4;expected=pack.model_pack(initial,0xa5,7,0,0);z=WriteGuard(initial,True);o=WriteGuard(b'X'*12,True)
    try:
        call('pack_u64_values',0,z.pointer,4,0xa5,7,0,0);z.check(expected)
        call('unpack_u64_values',0,z.pointer,4,o.pointer,12,7<<32,0);o.check(struct.pack('<Q',0xa5)+b'X'*4)
    finally:z.close();o.close()
    desc=fields.descriptor(0,[(7,0,0,1)]);di=Guard(desc,True);vi=Guard(b'\xa5',True);p=WriteGuard(initial,True);v=WriteGuard(b'X',True)
    try:
        out=fields.pack_model(initial,vi.data,[(7,0,0,1)],0);call('pack_fields_values',0,p.pointer,4,vi.pointer,1,di.pointer,len(desc));p.check(out)
        call('unpack_fields_values',0,p.pointer,4,v.pointer,1,di.pointer,len(desc));v.check(vi.data)
    finally:di.close();vi.close();p.close();v.close()
    value=0x123456789abcdef0;words=taus.model_seed(value);b=WriteGuard(b'X'*16,True)
    try:call('taus113_supplied_seed',0,value,b.pointer,16);b.check(struct.pack('<4I',*words))
    finally:b.close()
    ab=words[0]|words[1]<<32;cd=words[2]|words[3]<<32;step,next_words=taus.model_step(words);b=WriteGuard(b'X'*16,True)
    try:call('taus113_supplied_step',step,ab,cd,b.pointer,16);b.check(struct.pack('<4I',*next_words))
    finally:b.close()
    b=WriteGuard(b'X'*19,True)
    try:call('taus113_supplied_bytes',0,ab,cd,b.pointer,19,1);b.check(struct.pack('<4I',*next_words)+step.to_bytes(4,'little')[:3])
    finally:b.close()
    a=Guard(b'ababa',True);z=WriteGuard(b'\0'*4+b'X'*16,True)
    try:call('kmp_prefix_values',0,z.pointer,20,a.pointer,5,0);z.check(struct.pack('<5I',0,0,1,2,3))
    finally:a.close();z.close()
    a=Guard(bytes(range(16)),True);z=WriteGuard(b'X'*40,True)
    try:call('uuid_literal_ascii_values',36,z.pointer,40,a.pointer,16,2);z.check(uuid_fmt.model(a.data,2)+b'X'*3)
    finally:a.close();z.close()
    a=Guard(b'\xc0',True);z=WriteGuard(b'X'*2,True)
    try:call('hex_literal_ascii_values',8,z.pointer,2,a.pointer,1,3,0);z.check(b'c0')
    finally:a.close();z.close()
    z=WriteGuard(b'X'*2,True)
    try:call('printf_char_value',4,z.pointer,2,65,dec.pack(0,0,-1,4));z.check(b'  ')
    finally:z.close()
    a=Guard(cal.pack((118,10,26,5,35,43)),True);z=WriteGuard(b'X'*24,True)
    try:call('calendar_literal_ascii_values',19,z.pointer,24,a.pointer,24,3);z.check(b'2018-11-26T05:35:43'+b'X'*5)
    finally:a.close();z.close()
    z=WriteGuard(b'X'*34,True)
    try:call('fourcc_literal_ascii_values',31,z.pointer,34,0x3231564e,4);z.check(b'NV12 little-endian (0x3231564e)'+b'X'*3)
    finally:z.close()
    expected={s for r in rows if r['module'] in new for s in r['exports']};assert seen==expected and len(seen)==18,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);p.add_argument('--swab-source',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free-CAP>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());rows=inv['selected_modules']+inv['external_provider_modules'];assert len(rows)==148
    new={r['module'] for r in rows}-{r['module'] for r in old['selected_modules']};assert len(new)==11
    assert not({r['module'] for r in rows}&{r['module'] for r in inv['additional_mutually_exclusive_variants']})
    v10=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());v8=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json').read_text());prev29={r['module'] for r in old['selected_modules']}-{r['module'] for r in v10['selected_modules']};prev160={r['module'] for r in v10['selected_modules']}-{r['module'] for r in v8['selected_modules']}
    previous_receipt=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v7-20261224/report.json').read_text());stages={};exports={};edges=[];obj=[];records=[]

    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);measure(d,stages,'initial')
        for r in rows:
            name=r['module'];source=a.swab_source.read_bytes() if r.get('source_external') else (ROOT/'src'/(name+'.hepta')).read_bytes()
            if r.get('source_external'):
                pin=r['canonical_provider'];assert hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()==pin['git_blob']
            raw=native(comp,source);assert sha(source)==r['source_sha256'] and sha(raw)==r['object_sha256'],name
            o=d/(name+'.o');assert measure(d,stages,'before_'+name)+3*len(raw)+8192<CAP;o.write_bytes(raw);obj.append(o)
            ap=d/'temporary.abi';cp=d/'temporary-copy.o';run('objcopy','--dump-section','.hia.abi='+str(ap),str(o),str(cp));abi=ap.read_bytes();assert o.read_bytes()==raw;measure(d,stages,'abi_'+name);ap.unlink();cp.unlink();rr=abi_records(abi,struct.unpack_from('<Q',abi,16)[0]);ex={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==2};im={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==1};assert set(ex)==set(r['exports']) and set(im)==set(r['imports']) and not(set(ex)&set(exports));exports.update(ex)
            rel=run('readelf','-Wr',str(o)).decode();targets=re.findall(r'R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4',rel);assert len(targets)==len(re.findall(r'\bR_X86_64_\w+',rel)) and targets==r['recorded_relocations'];edges.extend((name,s,im[s]) for s in targets);records.append(dict(module=name,object_sha256=sha(raw),object_bytes=len(raw),exports=sorted(ex),relocations=targets))
        assert len(exports)==570 and len(edges)==297 and all(exports[s]==sig for _,s,sig in edges)
        # Sequential duplicate links, removing each output before the next order.
        # Each output is bounded by object bytes plus 1 MiB of ELF/linker bookkeeping.
        total=measure(d,stages,'objects_complete');reserve=sum(o.stat().st_size for o in obj)+(1<<20);assert total+2*reserve<CAP,(total,reserve)
        results=[]
        for name,objects in (('forward',obj),('reverse',list(reversed(obj)))):
            one=link(d,objects,name+'.so');assert one.stat().st_size<reserve;measure(d,stages,name+'_linked')
            two=link(d,objects,name+'-replay.so');assert two.stat().st_size<reserve and one.read_bytes()==two.read_bytes();measure(d,stages,name+'_duplicate');two.unlink()
            assert {l.split()[-1] for l in run('nm','-D','--defined-only',str(one)).decode().splitlines()}==set(exports)
            lib=C.CDLL(str(one));f={}
            for sym,(params,result,effect) in exports.items():
                args=[]
                for t in params:
                    if t in (6,7):args.extend([P,U])
                    elif t==3:args.append(C.c_uint32)
                    else:assert t==1;args.append(U)
                fn=getattr(lib,sym);fn.argtypes=args;assert result in (1,3);fn.restype=U if result==1 else C.c_uint32;f[sym]=fn
            result=smoke(f,new,rows);p29=smoke_prev29(f,prev29,old);p160=smoke_prev160(f,prev160,v10);p29['retained_123_incremental_smoke']=p160;assert p29==previous_receipt['actual_link_orders'][0]['smoke'];result['retained_137_incremental_smoke']=p29
            results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')

        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',scope='actual 148 selected ordinary ELF objects including 147 local and one canonical externally pinned source, 570 unique exports, full typed relocation reconciliation, both link orders, 18 newly selected symbols and prior 189 incremental smoke; mutually equivalent same-ABI alternatives not simultaneously linked; no original historical full corpus or production',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),external_provider=inv['external_provider_modules'][0]['canonical_provider'],objects=records,unique_exports=570,local_selected_unique_exports=565,external_swap_exports=5,recorded_typed_relocations=297,actual_link_orders=results,linked_undefined_symbols=0,linked_dynamic_dependencies=0,previous_actual_old_137='validation/native-linux-ordinary-post-v8-link-smoke-v7-20261224/report.json',previous_actual_new_projections_exact=True,complete_selected_original_c_corpus='NOT_RUN',original_C_comparisons_this_run=0,temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')

    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
