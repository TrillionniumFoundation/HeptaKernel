#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""137 chosen ordinary objects and incremental guarded smoke, bounded stage."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_ordinary_post_v8_link_smoke_v6 import measure as prior_measure,smoke as previous_smoke
CAP=10*(1<<20)
import linux_string_array_values_native_v1 as arr
import linux_printf_format_decode_values_native_v1 as dec
import argparse,json,tempfile,shutil,os,re,struct,hashlib,uuid
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json'
def measure(d,stages,stage):
    n=prior_measure(d,stages,stage);assert n<=CAP,(stage,n);return n
def smoke(f,new,inv):
    seen=set();digest=hashlib.sha256();calls=0
    def call(sym,want,*args):
        nonlocal calls
        sym='native_linux_'+sym+'_v1';got=f[sym](*args);assert got==want,(sym,got,want);seen.add(sym);calls+=1;digest.update(sym.encode()+b'\0'+struct.pack('<Q',got&MASK))
    a=Guard(b'abc\0',True);b=Guard(b'ABC\0',True);s=Guard(b'c\0',True)
    try:
        call('strnlen_early_nul',3,a.pointer,4,8);call('strncmp_early_stop',1,a.pointer,4,b.pointer,4,8);call('strncasecmp_early_stop',0,a.pointer,4,b.pointer,4,8)
        call('strnchr_early_stop',2,a.pointer,4,8,99);call('strnchrnul_early_stop',3,a.pointer,4,8,122);call('strends_values',1,a.pointer,4,s.pointer,2)
        for name,expected in [('sized_strscpy_scalar_early_nul',b'abc\0'+b'X'*4),('sized_strscpy_pad_scalar_early_nul',b'abc\0'+b'\0'*4)]:
            z=WriteGuard(b'X'*8,True)
            try:call(name,3,z.pointer,8,a.pointer,4,8);z.check(expected)
            finally:z.close()
        for name in arr.OPS:
            z=WriteGuard(b'X'*8,True)
            try:
                want,exp=arr.model(name,z.data,a.data,63);call(name+'_values',want,z.pointer,8,a.pointer,4,*([63] if name=='strtomem_pad' else []));z.check(exp)
            finally:z.close()
    finally:a.close();b.close();s.close()
    a=Guard(b'  one two\0',True)
    try:call('count_argc_values',2,a.pointer,len(a.data))
    finally:a.close()
    a=Guard(b'00112233-4455-6677-8899-aabbccddeeff',True)
    try:
        call('uuid_is_valid_early_stop',1,a.pointer,len(a.data))
        for name,want in [('uuid_parse_early_stop',uuid.UUID(a.data.decode()).bytes),('guid_parse_early_stop',uuid.UUID(a.data.decode()).bytes_le)]:
            z=WriteGuard(b'X'*16,True)
            try:call(name,0,a.pointer,len(a.data),z.pointer,16);z.check(want)
            finally:z.close()
    finally:a.close()
    a=Guard(b'123!',True)
    try:call('printf_skip_atoi_values',(3<<32)|123,a.pointer,4)
    finally:a.close()
    call('printf_spec_flag',64,35);call('printf_set_field_width',8388607<<32,0,8388608);call('printf_set_precision',32767<<16,0,32768);call('printf_convert_num_spec',(-128)&MASK,128,1,1)
    z=WriteGuard(b'X'*16,True)
    try:call('printf_narrow_number_values',4,z.pointer,16,128,1,dec.pack(1,10,-1,-1));z.check(b'-128'+b'X'*12)
    finally:z.close()
    a=Guard(b'%#08x\0',True);z=WriteGuard(b'X'*24,True)
    try:call('printf_format_decode_values',0,z.pointer,24,a.pointer,len(a.data),0,0);z.check(struct.pack('<QQ',*dec.model(a.data,0,0,0))+b'X'*8)
    finally:a.close();z.close()
    z=WriteGuard(struct.pack('<iii',3,-1,0),True)
    try:call('sort_s32_values',0,z.pointer,12,3);z.check(struct.pack('<iii',-1,0,3))
    finally:z.close()
    z=WriteGuard(struct.pack('<iii',3,1,2),True)
    try:
        call('min_heap_s32_heapify_values',3,z.pointer,12,3,3,0);z.check(struct.pack('<iii',1,3,2))
        call('min_heap_s32_pop_values',2,z.pointer,12,3,3,0);z.check(struct.pack('<iii',2,3,2))
        call('min_heap_s32_push_values',3,z.pointer,12,2,3,0,0);z.check(struct.pack('<iii',0,3,2))
        call('min_heap_s32_pop_push_values',3,z.pointer,12,3,3,0,4);z.check(struct.pack('<iii',2,3,4))
        call('min_heap_s32_del_values',2,z.pointer,12,3,3,0,1);z.check(struct.pack('<iii',2,4,3))
    finally:z.close()
    expected={s for r in inv['selected_modules'] if r['module'] in new for s in r['exports']};assert seen==expected and len(seen)==29,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.34*(1<<30)) and shutil.disk_usage(ROOT).free-CAP>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());new={r['module'] for r in inv['selected_modules']}-{r['module'] for r in old['selected_modules']};assert len(new)==14;previous_old=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json').read_text());older_new={r['module'] for r in old['selected_modules']}-{r['module'] for r in previous_old['selected_modules']};stages={};exports={};edges=[];obj=[];records=[]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);measure(d,stages,'initial')
        for r in inv['selected_modules']:
            name=r['module'];source=(ROOT/'src'/(name+'.hepta')).read_bytes();raw=native(comp,source);assert sha(source)==r['source_sha256'] and sha(raw)==r['object_sha256'],name
            o=d/(name+'.o');assert measure(d,stages,'before_'+name)+3*len(raw)+8192<CAP;o.write_bytes(raw);obj.append(o)
            ap=d/'temporary.abi';cp=d/'temporary-copy.o';run('objcopy','--dump-section','.hia.abi='+str(ap),str(o),str(cp));abi=ap.read_bytes();assert o.read_bytes()==raw;measure(d,stages,'abi_'+name);ap.unlink();cp.unlink();rr=abi_records(abi,struct.unpack_from('<Q',abi,16)[0]);ex={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==2};im={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==1};assert set(ex)==set(r['exports']) and set(im)==set(r['imports']) and not(set(ex)&set(exports));exports.update(ex)
            rel=run('readelf','-Wr',str(o)).decode();targets=re.findall(r'R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4',rel);assert len(targets)==len(re.findall(r'\bR_X86_64_\w+',rel)) and targets==r['recorded_relocations'];edges.extend((name,s,im[s]) for s in targets);records.append(dict(module=name,object_sha256=sha(raw),object_bytes=len(raw),exports=sorted(ex),relocations=targets))
        assert len(exports)==552 and len(edges)==277 and all(exports[s]==sig for _,s,sig in edges)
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
            result=smoke(f,new,inv);previous_result=previous_smoke(f,older_new,old);result['retained_123_incremental_smoke']=previous_result;results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')
        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',prior_smoke_failure={'status':'FAIL_INITIAL_EXPECTED_DELETE_UNUSED_TAIL','detail':'initial smoke incorrectly expected a copied last element [2,4,4]; exact original min_heap.h:420 do_swap preserves removed 3 in inactive tail [2,4,3]; corrected only expected assertion and reran entire small aggregate; no implementation changes'},scope='actual 137 selected ordinary ELF objects, 552 exports, full typed relocation reconciliation, both link orders, 29 newly selected and previously 160 incremental export smoke; old 123 receipt retained, exclusive stack variants not simultaneously linked; no old large corpus or production',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),objects=records,unique_exports=552,recorded_typed_relocations=277,actual_link_orders=results,previous_actual_old_123='validation/native-linux-ordinary-post-v8-link-smoke-v6-20261224/report.json',original_C_comparisons_this_run=0,complete_selected_original_c_corpus='NOT_RUN',temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
