#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual local+canonical external ordinary objects, bounded dual-order links."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
from linux_ordinary_post_v8_link_smoke_v12 import smoke as smoke_prev11
from linux_ordinary_post_v8_link_smoke_v11 import smoke as smoke_prev19_new
from linux_ordinary_post_v8_link_smoke_v10 import smoke as smoke_prev19
from linux_ordinary_post_v8_link_smoke_v9 import smoke as smoke_prev14
from linux_ordinary_post_v8_link_smoke_v8 import smoke as smoke_prev18
from linux_ordinary_post_v8_link_smoke_v7 import smoke as smoke_prev29
from linux_ordinary_post_v8_link_smoke_v6 import smoke as smoke_prev160
import linux_num_to_str_scratch_values_native_v1 as scratch_values
import linux_842_literal_data_supplied_native_v1 as literal
import argparse,json,tempfile,shutil,os,re,struct,hashlib
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v28.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v27.json'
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
    for w in (32,64):
        value=100000000;n,out,scr=scratch_values.output_and_scratch(value,16,12,w)
        z=WriteGuard(b'X'*16,True);t=WriteGuard(b'X'*24,True)
        try:
            call('num_to_str_scratch'+str(w)+'_values',n,z.pointer,16,t.pointer,24,value,16|(12<<32));z.check(out+b'X'*(16-len(out)));t.check(scr+b'X'*(24-len(scr)))
        finally:z.close();t.close()
    data=bytes(range(16));raw=b'X'*8;size=2;bit=1;ilen=8;olen=8;meta=size|(bit<<8)|(ilen<<16)|(olen<<24)
    q=Guard(data,True);z=WriteGuard(raw,True);t=WriteGuard(meta.to_bytes(8,'little'),True)
    try:
        want,output,decoded,_,_=literal.expected(data,size,bit,ilen,olen,raw)
        call('842_literal_data_supplied',want,q.pointer,16,z.pointer,8,t.pointer,8);z.check(output);t.check(decoded)
    finally:q.close();z.close();t.close()
    expected={s for r in rows if r['module'] in new for s in r['exports']};assert seen==expected and len(seen)==3,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--crc16-source',type=Path,required=True);p.add_argument('--crc32le-source',type=Path,required=True);p.add_argument('--crc32extra-source',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free-CAP>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());rows=inv['selected_modules']+inv['external_provider_modules'];assert len(rows)==186
    new={r['module'] for r in rows}-{r['module'] for r in old['selected_modules']+old['external_provider_modules']};assert len(new)==2
    assert not({r['module'] for r in rows}&{r['module'] for r in inv['additional_mutually_exclusive_variants']})
    v25=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v25.json').read_text());prev11={r['module'] for r in old['selected_modules']+old['external_provider_modules']}-{r['module'] for r in v25['selected_modules']+v25['external_provider_modules']};v21=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v21.json').read_text());prev19_new={r['module'] for r in v25['selected_modules']+v25['external_provider_modules']}-{r['module'] for r in v21['selected_modules']+v21['external_provider_modules']};v20=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json').read_text());prev19={r['module'] for r in v21['selected_modules']+v21['external_provider_modules']}-{r['module'] for r in v20['selected_modules']+v20['external_provider_modules']};v18=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json').read_text());prev14={r['module'] for r in v20['selected_modules']+v20['external_provider_modules']}-{r['module'] for r in v18['selected_modules']+v18['external_provider_modules']};v14=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v14.json').read_text());prev18={r['module'] for r in v18['selected_modules']+v18['external_provider_modules']}-{r['module'] for r in v14['selected_modules']};v10=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());v8=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json').read_text());prev29={r['module'] for r in v14['selected_modules']}-{r['module'] for r in v10['selected_modules']};prev160={r['module'] for r in v10['selected_modules']}-{r['module'] for r in v8['selected_modules']}
    previous_receipt=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v12-20261224/report.json').read_text());stages={};exports={};edges=[];obj=[];records=[]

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
        assert len(exports)==636 and len(edges)==341 and all(exports[s]==sig for _,s,sig in edges)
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
            result=smoke(f,new,rows);p11=smoke_prev11(f,prev11,old['selected_modules']+old['external_provider_modules']);p19_new=smoke_prev19_new(f,prev19_new,v25['selected_modules']+v25['external_provider_modules']);p19=smoke_prev19(f,prev19,v21['selected_modules']+v21['external_provider_modules']);p14=smoke_prev14(f,prev14,v20['selected_modules']+v20['external_provider_modules']);p18=smoke_prev18(f,prev18,v18['selected_modules']+v18['external_provider_modules']);p29=smoke_prev29(f,prev29,v14);p160=smoke_prev160(f,prev160,v10);p29['retained_123_incremental_smoke']=p160;p18['retained_137_incremental_smoke']=p29;p14['retained_148_incremental_smoke']=p18;p19['retained_156_incremental_smoke']=p14;p19_new['retained_166_incremental_smoke']=p19;p11['retained_179_incremental_smoke']=p19_new;assert p11==previous_receipt['actual_link_orders'][0]['smoke'];result['retained_184_incremental_smoke']=p11
            results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')

        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',scope='actual 186 selected ordinary ELF objects including 182 local and four canonical externally pinned sources, 636 unique exports, full typed relocation reconciliation, both link orders, 3 newly selected symbols and prior 270 incremental smoke; mutually equivalent same-ABI alternatives not simultaneously linked; no original historical full corpus or production',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),external_providers=[r['canonical_provider'] for r in inv['external_provider_modules']],objects=records,unique_exports=636,local_selected_unique_exports=626,external_provider_exports=10,recorded_typed_relocations=341,actual_link_orders=results,linked_undefined_symbols=0,linked_dynamic_dependencies=0,previous_actual_old_184='validation/native-linux-ordinary-post-v8-link-smoke-v12-20261224/report.json',previous_actual_new_projections_exact=True,complete_selected_original_c_corpus='NOT_RUN',original_C_comparisons_this_run=0,temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')

    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
