#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual local+canonical external ordinary objects, bounded dual-order links."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_ordinary_post_v8_link_smoke_v10 import smoke as smoke_prev19
from linux_ordinary_post_v8_link_smoke_v9 import smoke as smoke_prev14
from linux_ordinary_post_v8_link_smoke_v8 import smoke as smoke_prev18
from linux_ordinary_post_v8_link_smoke_v7 import smoke as smoke_prev29
from linux_ordinary_post_v8_link_smoke_v6 import smoke as smoke_prev160
import linux_lz4_supplied_scalar_native_v1 as lz
import linux_lz4_bound_supplied_native_v1 as lzb
import linux_lz4hc_hash_supplied_native_v1 as lzh
import linux_lz4hc_sequence_supplied_native_v1 as lzs
import linux_842_bit_supplied_values_native_v1 as bit
import linux_842_next_bits_supplied_native_v1 as nxt
import linux_842_template_supplied_native_v1 as tpl
import argparse,json,tempfile,shutil,os,re,struct,hashlib
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v25.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v21.json'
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
    call('lz4_hash4_supplied',lz.h4(12345,1),12345,1)
    call('lz4_hash5_supplied',lz.h5(12345,1,0),12345,1,0)
    call('lz4_common_bytes_supplied',lz.common(256,64,0),256,64,0)
    data=bytes(range(8));q=Guard(data,True)
    try:call('lz4_hash_position_supplied',lz.pos(data,1,64,0),q.pointer,8,1,0)
    finally:q.close()
    left=Guard(b'abcX',False);right=Guard(b'abcY',True)
    try:call('lz4_count_supplied_values',3,left.pointer,4,right.pointer,4,4,0)
    finally:left.close();right.close()
    call('lz4_compress_bound_supplied',lzb.value(1,64),1,64)
    data=bytes(range(4));q=Guard(data,True)
    try:call('lz4hc_hash_supplied',lzh.expected(data,0),q.pointer,4,0)
    finally:q.close()
    data=bytes([7])*1032;q=Guard(data,True);z=WriteGuard(b'\xa5'*2048,True)
    try:
        want,output,_=lzs.expected(1,4,7,0,0,data)
        call('lz4hc_sequence_supplied',want,q.pointer,1032,z.pointer,2048,1|(4<<32),7);z.check(output)
    finally:q.close();z.close()
    raw=b'\xa5'*16;meta=5|(2<<8)|(8<<16);want,output,*_=bit.expected(17,5,2,8,raw)
    for sym in ('842_add_bits_supplied','842_add_bits_at_supplied'):
        z=WriteGuard(raw,True)
        try:call(sym,want,z.pointer,16,17,meta);z.check(output)
        finally:z.close()
    q=Guard(output,True);z=WriteGuard(b'X'*8,True)
    try:
        want,word,*_=nxt.expected(output,5,2,8,int.from_bytes(b'X'*8,'little'))
        call('842_next_bits_supplied',want,q.pointer,16,z.pointer,8,meta);z.check(word.to_bytes(8,'little'))
    finally:q.close();z.close()
    data=bytes(range(7));q=Guard(data,True);z=WriteGuard(raw,True)
    try:
        want,out,_=tpl.template(raw,2,0,2,8,data)
        call('842_template_supplied',want,q.pointer,7,z.pointer,16,2|(2<<16)|(8<<24));z.check(out)
    finally:q.close();z.close()
    z=WriteGuard(b'X'*6,True)
    try:call('string_choices_literal',3,z.pointer,6,20,1);z.check(b'yes\0XX')
    finally:z.close()
    q=Guard(b'ab',True);r=Guard(b'ab\0',False)
    try:
        call('str_has_prefix',2,q.pointer,2,r.pointer,3)
        call('strstarts',1,q.pointer,2,r.pointer,3)
    finally:q.close();r.close()
    raw=bytes(range(16));q=Guard(raw,True);r=Guard(raw+b'X',False);zero=Guard(bytes(16),True);z=WriteGuard(b'X'*18,True)
    try:
        call('uuid_opaque16_equal',1,q.pointer,16,r.pointer,17)
        call('uuid_opaque16_copy',0,z.pointer,18,q.pointer,16);z.check(raw+b'XX')
        call('uuid_opaque16_is_null',1,zero.pointer,16)
        call('uuid_init_fields_values',0,z.pointer,18,q.pointer,16,1);z.check(raw[:4][::-1]+raw[4:6][::-1]+raw[6:8][::-1]+raw[8:]+b'XX')
    finally:q.close();r.close();zero.close();z.close()
    expected={s for r in rows if r['module'] in new for s in r['exports']};assert seen==expected and len(seen)==19,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--crc16-source',type=Path,required=True);p.add_argument('--crc32le-source',type=Path,required=True);p.add_argument('--crc32extra-source',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free-CAP>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());rows=inv['selected_modules']+inv['external_provider_modules'];assert len(rows)==179
    new={r['module'] for r in rows}-{r['module'] for r in old['selected_modules']+old['external_provider_modules']};assert len(new)==13
    assert not({r['module'] for r in rows}&{r['module'] for r in inv['additional_mutually_exclusive_variants']})
    v20=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json').read_text());prev19={r['module'] for r in old['selected_modules']+old['external_provider_modules']}-{r['module'] for r in v20['selected_modules']+v20['external_provider_modules']};v18=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json').read_text());prev14={r['module'] for r in v20['selected_modules']+v20['external_provider_modules']}-{r['module'] for r in v18['selected_modules']+v18['external_provider_modules']};v14=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json').read_text());prev18={r['module'] for r in v18['selected_modules']+v18['external_provider_modules']}-{r['module'] for r in v14['selected_modules']};v10=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());v8=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json').read_text());prev29={r['module'] for r in v14['selected_modules']}-{r['module'] for r in v10['selected_modules']};prev160={r['module'] for r in v10['selected_modules']}-{r['module'] for r in v8['selected_modules']}
    previous_receipt=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v10-20261224/report.json').read_text());stages={};exports={};edges=[];obj=[];records=[]

    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);measure(d,stages,'initial')
        for r in rows:
            name=r['module'];external_paths={'linux_scalar_byte_swap_values_v1':a.swab_source,'linux_crc16_byte_values_v1':a.crc16_source,'linux_blk_crc32_le_byte_scalar_v1':a.crc32le_source,'linux_crc32_be_c_byte_values_v1':a.crc32extra_source};source=external_paths[name].read_bytes() if r.get('source_external') else (ROOT/'src'/(name+'.hepta')).read_bytes()
            if r.get('source_external'):
                pin=r['canonical_provider'];assert hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()==pin['git_blob']
            raw=native(comp,source);assert sha(source)==r['source_sha256'] and sha(raw)==r['object_sha256'],name
            o=d/(name+'.o');assert measure(d,stages,'before_'+name)+3*len(raw)+8192<CAP;o.write_bytes(raw);obj.append(o)
            ap=d/'temporary.abi';cp=d/'temporary-copy.o';run('objcopy','--dump-section','.hia.abi='+str(ap),str(o),str(cp));abi=ap.read_bytes();assert o.read_bytes()==raw;measure(d,stages,'abi_'+name);ap.unlink();cp.unlink();rr=abi_records(abi,struct.unpack_from('<Q',abi,16)[0]);ex={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==2};im={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==1};assert set(ex)==set(r['exports']) and set(im)==set(r['imports']) and not(set(ex)&set(exports));exports.update(ex)
            rel=run('readelf','-Wr',str(o)).decode();targets=re.findall(r'R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4',rel);assert len(targets)==len(re.findall(r'\bR_X86_64_\w+',rel)) and targets==r['recorded_relocations'];edges.extend((name,s,im[s]) for s in targets);records.append(dict(module=name,object_sha256=sha(raw),object_bytes=len(raw),exports=sorted(ex),relocations=targets))
        assert len(exports)==622 and len(edges)==333 and all(exports[s]==sig for _,s,sig in edges)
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
                    elif t==4:args.append(C.c_uint8)
                    elif t==11:args.append(C.c_int64)
                    elif t==13:args.append(C.c_int32)
                    else:assert t==1;args.append(U)
                fn=getattr(lib,sym);fn.argtypes=args;assert result in (1,3,4,11,13);fn.restype={1:U,3:C.c_uint32,4:C.c_uint8,11:C.c_int64,13:C.c_int32}[result];f[sym]=fn
            result=smoke(f,new,rows);p19=smoke_prev19(f,prev19,old['selected_modules']+old['external_provider_modules']);p14=smoke_prev14(f,prev14,v20['selected_modules']+v20['external_provider_modules']);p18=smoke_prev18(f,prev18,v18['selected_modules']+v18['external_provider_modules']);p29=smoke_prev29(f,prev29,v14);p160=smoke_prev160(f,prev160,v10);p29['retained_123_incremental_smoke']=p160;p18['retained_137_incremental_smoke']=p29;p14['retained_148_incremental_smoke']=p18;p19['retained_156_incremental_smoke']=p14;assert p19==previous_receipt['actual_link_orders'][0]['smoke'];result['retained_166_incremental_smoke']=p19
            results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')

        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',scope='actual 179 selected ordinary ELF objects including 175 local and four canonical externally pinned sources, 622 unique exports, full typed relocation reconciliation, both link orders, 19 newly selected symbols and prior 240 incremental smoke; mutually equivalent same-ABI alternatives not simultaneously linked; no original historical full corpus or production',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),external_providers=[r['canonical_provider'] for r in inv['external_provider_modules']],objects=records,unique_exports=622,local_selected_unique_exports=612,external_provider_exports=10,recorded_typed_relocations=333,actual_link_orders=results,linked_undefined_symbols=0,linked_dynamic_dependencies=0,previous_actual_old_166='validation/native-linux-ordinary-post-v8-link-smoke-v10-20261224/report.json',previous_actual_new_projections_exact=True,complete_selected_original_c_corpus='NOT_RUN',original_C_comparisons_this_run=0,temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')

    report['initial_smoke_failure']='Initial forward exact-179 link passed object/ABI gates; newly selected add_bits rejected logical length 16 (physical view 16, logical admitted 0..8), with INVALID 9223372036854775808. Corrected logical lengths to 8 without source or bound changes; full bounded graph replay.'
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
