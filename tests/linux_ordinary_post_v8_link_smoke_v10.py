#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual local+canonical external ordinary objects, bounded dual-order links."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_ordinary_post_v8_link_smoke_v9 import smoke as smoke_prev14
from linux_ordinary_post_v8_link_smoke_v8 import smoke as smoke_prev18
from linux_ordinary_post_v8_link_smoke_v7 import smoke as smoke_prev29
from linux_ordinary_post_v8_link_smoke_v6 import smoke as smoke_prev160
import linux_packing_u64_values_native_v1 as pack
import linux_packed_fields_values_native_v1 as fields
import linux_taus113_supplied_values_native_v1 as taus
import linux_uuid_literal_ascii_values_native_v1 as uuid_fmt
import linux_calendar_literal_ascii_values_native_v1 as cal
import linux_printf_format_decode_values_native_v1 as dec
import linux_dhry_fixed_loop_control_native_v1 as dhry
import linux_crc8_supplied_values_native_v1 as c8
import linux_crc47_supplied_values_native_v1 as c47
import linux_crc16_supplied_values_native_v1 as c16
import linux_crc32_supplied_values_native_v1 as c32
import linux_crc_t10dif_supplied_values_native_v1 as t10
import linux_scanf_numeric_narrow_values_native_v1 as narrow
import argparse,json,tempfile,shutil,os,re,struct,hashlib
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v21.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json'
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
    text=Guard(b'0xA7\0',True);out=WriteGuard(b'X'*10,False)
    try:call('scanf_numeric_literal_values',5,text.pointer,5,out.pointer,10,2,4);out.check(struct.pack('<Q',0xa7)+b'XX')
    finally:text.close();out.close()
    text=Guard(b'255\0',True);out=WriteGuard(b'X'*4,True);config=narrow.config(0,0,1);scratch=WriteGuard(config,False)
    try:call('scanf_numeric_narrow_values',4,text.pointer,4,out.pointer,4,scratch.pointer,len(config));out.check(b'\xffXXX');scratch.check(config[:8]+struct.pack('<Q',255)+config[16:])
    finally:text.close();out.close();scratch.close()
    tab=c8.table(7,False);z=WriteGuard(b'X'*256,True)
    try:call('crc8_populate_msb_supplied',0,z.pointer,256,7);z.check(tab)
    finally:z.close()
    tab2=c8.table(0x8c,True);z=WriteGuard(b'X'*256,True)
    try:call('crc8_populate_lsb_supplied',0,z.pointer,256,0x8c);z.check(tab2)
    finally:z.close()
    data=b'123456789';a=Guard(data,True);t=Guard(tab,False)
    try:
        call('crc8_supplied_values',c8.calc(tab,data,0),t.pointer,256,a.pointer,9,0)
        call('crc4_supplied_values',c47.crc4(3,0xabc,12),3,0xabc,12)
        call('crc7_be_supplied_values',c47.crc7(data,0),a.pointer,9,0)
        for i,s in enumerate(('crc16_supplied_values','crc_ccitt_supplied_values','crc_itu_t_supplied_values')):
            call(s,c16.crc(data,0,i),a.pointer,9,0)
        for i,s in enumerate(('crc32_le_supplied_values','crc32_be_supplied_values','crc32c_supplied_values')):
            call(s,c32.crc(data,0,i),a.pointer,9,0)
        call('crc_t10dif_supplied_values',t10.crc(data,0),a.pointer,9,0)
    finally:a.close();t.close()
    b=b'\x81';seed=0x1234
    call('crc_ccitt_byte_value',c16.crc(b,seed,1),seed,b[0])
    call('crc_itu_t_byte_value',c16.crc(b,seed,2),seed,b[0])
    seed32=0x12345678
    call('blk_crc32_le_byte_scalar',c32.crc(b,seed32,0),seed32,b[0])
    call('crc32_be_byte_value',c32.crc(b,seed32,1),seed32,b[0])
    call('crc32c_byte_value',c32.crc(b,seed32,2),seed32,b[0])
    expected={s for r in rows if r['module'] in new for s in r['exports']};assert seen==expected and len(seen)==19,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--crc16-source',type=Path,required=True);p.add_argument('--crc32le-source',type=Path,required=True);p.add_argument('--crc32extra-source',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free-CAP>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());rows=inv['selected_modules']+inv['external_provider_modules'];assert len(rows)==166
    new={r['module'] for r in rows}-{r['module'] for r in old['selected_modules']+old['external_provider_modules']};assert len(new)==10
    assert not({r['module'] for r in rows}&{r['module'] for r in inv['additional_mutually_exclusive_variants']})
    v18=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json').read_text());prev14={r['module'] for r in old['selected_modules']+old['external_provider_modules']}-{r['module'] for r in v18['selected_modules']+v18['external_provider_modules']};v14=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json').read_text());prev18={r['module'] for r in v18['selected_modules']+v18['external_provider_modules']}-{r['module'] for r in v14['selected_modules']};v10=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());v8=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json').read_text());prev29={r['module'] for r in v14['selected_modules']}-{r['module'] for r in v10['selected_modules']};prev160={r['module'] for r in v10['selected_modules']}-{r['module'] for r in v8['selected_modules']}
    previous_receipt=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v9-20261224/report.json').read_text());stages={};exports={};edges=[];obj=[];records=[]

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
        assert len(exports)==603 and len(edges)==327 and all(exports[s]==sig for _,s,sig in edges)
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
            result=smoke(f,new,rows);p14=smoke_prev14(f,prev14,old['selected_modules']+old['external_provider_modules']);p18=smoke_prev18(f,prev18,v18['selected_modules']+v18['external_provider_modules']);p29=smoke_prev29(f,prev29,v14);p160=smoke_prev160(f,prev160,v10);p29['retained_123_incremental_smoke']=p160;p18['retained_137_incremental_smoke']=p29;p14['retained_148_incremental_smoke']=p18;assert p14==previous_receipt['actual_link_orders'][0]['smoke'];result['retained_156_incremental_smoke']=p14
            results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')

        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',scope='actual 166 selected ordinary ELF objects including 162 local and four canonical externally pinned sources, 603 unique exports, full typed relocation reconciliation, both link orders, 19 newly selected symbols and prior 221 incremental smoke; mutually equivalent same-ABI alternatives not simultaneously linked; no original historical full corpus or production',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),external_providers=[r['canonical_provider'] for r in inv['external_provider_modules']],objects=records,unique_exports=603,local_selected_unique_exports=593,external_provider_exports=10,recorded_typed_relocations=327,actual_link_orders=results,linked_undefined_symbols=0,linked_dynamic_dependencies=0,previous_actual_old_156='validation/native-linux-ordinary-post-v8-link-smoke-v9-20261224/report.json',previous_actual_new_projections_exact=True,complete_selected_original_c_corpus='NOT_RUN',original_C_comparisons_this_run=0,temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')

    report["initial_smoke_failure"]="Forward initial newly selected CRC8 table smoke incorrectly supplied 259-byte destination; actual exact table-size requirement returned INVALID as intended. Corrected fixture to exact 256; no provider/bounds changes. Full bounded graph re-run."
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
