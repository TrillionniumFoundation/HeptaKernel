#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual local+canonical external ordinary objects, bounded dual-order links."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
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
import argparse,json,tempfile,shutil,os,re,struct,hashlib
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json'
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
    call('dhry_func3_supplied',1,2)
    call('dhry_proc6_supplied',3,1,100)
    call('dhry_proc7_supplied',5,-2,5)
    call('dhry_func1_supplied',65<<32|1,65,65,66)
    call('dhry_proc2_supplied',4,1,6,65)
    call('dhry_proc4_supplied',66<<32|1,65,0)
    call('dhry_proc5_supplied',65<<32)
    a=Guard(b"DHRYSTONE PROGRAM, 1'ST STRING".ljust(31,b'\0'),True)
    b=Guard(b"DHRYSTONE PROGRAM, 2'ND STRING".ljust(31,b'\0'),True)
    try:call('dhry_func2_supplied',65<<40,a.pointer,31,b.pointer,31,0,65)
    finally:a.close();b.close()
    aa=bytearray(10200);struct.pack_into('<I',aa,1828,10);aa=bytes(aa)
    rr=struct.pack('<4I',1,0,2,40)+b'DHRYSTONE PROGRAM, SOME STRING'.ljust(31,b'\0')+bytes(47)
    mm=struct.pack('<I',1)+bytes(32)
    expected=dhry.model(aa,rr,1)
    z=WriteGuard(aa,True)
    try:call('dhry_proc8_supplied',5,z.pointer,10200,3,7);z.check(expected[0])
    finally:z.close()
    call('dhry_proc3_supplied_peer',17<<32|1,1,5)
    z=WriteGuard(rr,True)
    try:call('dhry_proc1_supplied_two_records',0,z.pointer,94,5);z.check(expected[1])
    finally:z.close()
    x,y,z=WriteGuard(aa,True),WriteGuard(rr,True),WriteGuard(mm,True)
    try:
        call('dhry_fixed_loop_control',0,x.pointer,10200,y.pointer,94,z.pointer,36)
        x.check(expected[0]);y.check(expected[1]);z.check(expected[2])
    finally:x.close();y.close();z.close()
    entry=struct.pack('<iIiIiI',7,11,-3,22,7,33);want=struct.pack('<iIiIiI',-3,22,7,11,7,33)
    x,y=WriteGuard(entry,True),WriteGuard(b'X'*24,True)
    try:call('stable_index_sort_values',0,x.pointer,24,y.pointer,24,3);x.check(want);y.check(want)
    finally:x.close();y.close()
    a=Guard(b'',True)
    try:call('xxh32_supplied_values',0x02cc5d05,a.base,0,0)
    finally:a.close()
    expected={s for r in rows if r['module'] in new for s in r['exports']};assert seen==expected and len(seen)==14,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);p.add_argument('--swab-source',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free-CAP>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());rows=inv['selected_modules']+inv['external_provider_modules'];assert len(rows)==156
    new={r['module'] for r in rows}-{r['module'] for r in old['selected_modules']+old['external_provider_modules']};assert len(new)==8
    assert not({r['module'] for r in rows}&{r['module'] for r in inv['additional_mutually_exclusive_variants']})
    v14=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json').read_text());prev18={r['module'] for r in old['selected_modules']+old['external_provider_modules']}-{r['module'] for r in v14['selected_modules']};v10=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());v8=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json').read_text());prev29={r['module'] for r in v14['selected_modules']}-{r['module'] for r in v10['selected_modules']};prev160={r['module'] for r in v10['selected_modules']}-{r['module'] for r in v8['selected_modules']}
    previous_receipt=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v8-20261224/report.json').read_text());stages={};exports={};edges=[];obj=[];records=[]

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
        assert len(exports)==584 and len(edges)==312 and all(exports[s]==sig for _,s,sig in edges)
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
                    elif t==11:args.append(C.c_int64)
                    elif t==13:args.append(C.c_int32)
                    else:assert t==1;args.append(U)
                fn=getattr(lib,sym);fn.argtypes=args;assert result in (1,3,11,13);fn.restype={1:U,3:C.c_uint32,11:C.c_int64,13:C.c_int32}[result];f[sym]=fn
            result=smoke(f,new,rows);p18=smoke_prev18(f,prev18,old['selected_modules']+old['external_provider_modules']);p29=smoke_prev29(f,prev29,v14);p160=smoke_prev160(f,prev160,v10);p29['retained_123_incremental_smoke']=p160;p18['retained_137_incremental_smoke']=p29;assert p18==previous_receipt['actual_link_orders'][0]['smoke'];result['retained_148_incremental_smoke']=p18
            results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')

        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',scope='actual 156 selected ordinary ELF objects including 155 local and one canonical externally pinned source, 584 unique exports, full typed relocation reconciliation, both link orders, 14 newly selected symbols and prior 207 incremental smoke; mutually equivalent same-ABI alternatives not simultaneously linked; no original historical full corpus or production',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),external_provider=inv['external_provider_modules'][0]['canonical_provider'],objects=records,unique_exports=584,local_selected_unique_exports=579,external_swap_exports=5,recorded_typed_relocations=312,actual_link_orders=results,linked_undefined_symbols=0,linked_dynamic_dependencies=0,previous_actual_old_148='validation/native-linux-ordinary-post-v8-link-smoke-v8-20261224/report.json',previous_actual_new_projections_exact=True,complete_selected_original_c_corpus='NOT_RUN',original_C_comparisons_this_run=0,temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')

    report['initial_run_failure']='All dual-link/typed/smoke assertions reached report serialization; missing destination parent caused FileNotFoundError before any receipt. Parent mkdir added; full bounded replay required.'
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
