#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""123 real selected objects, both order links, newly added 160 export smoke, bounded stage."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard,elf_sections
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native,abi_records,link
import linux_nls_singlebyte_native_v1 as single
import linux_nls_ucs2_write_values_native_v1 as uw
import argparse,json,tempfile,shutil,os,re,struct,hashlib
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json'
OLD=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v8.json'
ROSTER=ROOT/'tests/linux_reference/nls_source_roster_locked/singlebyte-roster-v9.json'
CAP=20*(1<<20)
def measure(d,stages,stage):
    n=sum(x.stat().st_blocks*512 for x in d.rglob('*'))+d.stat().st_blocks*512
    stages[stage]=n;assert n<=CAP and shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000,(stage,n)
    return n
def smoke(f,new,inv):
    seen=set();digest=hashlib.sha256();calls=0
    def call(sym,want,*args):
        nonlocal calls
        got=f[sym](*args);assert got==want,(sym,got,want);seen.add(sym);calls+=1;digest.update(sym.encode()+b'\0'+struct.pack('<Q',got&MASK))
    profiles=json.loads(ROSTER.read_text())['profiles']
    for r in inv['selected_modules']:
        mod=r['module']
        if mod not in new or mod.startswith('linux_nls_ucs2_'):continue
        prefix=r['exports'][0].removesuffix('char2uni_v1');tag=prefix.removeprefix('native_linux_nls_').removesuffix('_')
        x=65;lower=97;upper=65;decode=65
        if tag in profiles:
            p=profiles[tag];single.PAGES=p['reverse_pages'];raw=single.locked(single.BASE/p['filename'],p['source_sha256'],p['git_blob']);t,_=single.read_tables(raw);assert t['charset2uni'][x]==x and t['page00'][x]==x;lower=t['charset2lower'][x] or x;upper=t['charset2upper'][x] or x
        elif tag=='utf8':lower=x
        elif tag=='koi8_ru':decode=0x045e # exact original predicate maps 254/256, not ASCII identity
        a=Guard(b'A',True);b=WriteGuard(b'\x91'*4,True)
        try:
            call(prefix+'uni2char_v1',1,b.pointer,4,x,1);b.check(b'A\x91\x91\x91')
            b.close();b=WriteGuard(b'\x91'*4,True)
            call(prefix+'char2uni_v1',1,a.pointer,1,b.pointer,4,1);observed=C.string_at(b.pointer,4);assert observed==struct.pack('<H',decode)+b'\x91'*2,(tag,observed.hex());b.check(observed)
            if tag!='euc_jp_finite':
                call(prefix+'tolower_v1',lower,x);call(prefix+'toupper_v1',upper,x);call(prefix+'strnicmp_v1',0,a.pointer,1,a.pointer,1,1);call(prefix+'nullsize_v1',1)
        finally:a.close();b.close()
    a=Guard(uw.pack([65,0]),True);b=Guard(uw.pack([65,0]),True)
    def us(op,want,*args):call('native_linux_ucs2_'+op+'_values_v1',want,*args)
    try:
        us('unistrlen',1,a.pointer,4);us('unistrnlen',1,a.pointer,4,4);us('unistrchr',0,a.pointer,4,65)
        us('unistrcmp',0,a.pointer,4,b.pointer,4);us('unistrncmp',0,a.pointer,4,b.pointer,4,2);us('unistrncmp_le',0,a.pointer,4,b.pointer,4,2);us('unistrstr',0,a.pointer,4,b.pointer,4);us('unitoupper',65,97)
        z=WriteGuard(uw.pack([97,0]),True)
        try:us('unistrupr',0,z.pointer,4);z.check(uw.pack([65,0]))
        finally:z.close()
        for op in uw.OPS:
            old=[66,0,0x9191,0x9191];n=None if op in ('unistrcpy','unistrcat') else 2;want=uw.model(op,old,[65,0],n);z=WriteGuard(uw.pack(old),True)
            try:us(op,0,z.pointer,8,a.pointer,4,*([n] if n is not None else []));z.check(uw.pack(want))
            finally:z.close()
    finally:a.close();b.close()
    expected={s for r in inv['selected_modules'] if r['module'] in new for s in r['exports']}
    assert seen==expected and len(seen)==160,(len(seen),expected-seen,seen-expected)
    return dict(new_unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30)+CAP and os.statvfs(ROOT).f_favail>=70000+300
    inv=json.loads(INV.read_text());old=json.loads(OLD.read_text());new={r['module'] for r in inv['selected_modules']}-{r['module'] for r in old['selected_modules']};assert len(new)==28;stages={};exports={};edges=[];obj=[];records=[]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);measure(d,stages,'initial')
        for r in inv['selected_modules']:
            name=r['module'];source=(ROOT/'src'/(name+'.hepta')).read_bytes();raw=native(comp,source);assert sha(source)==r['source_sha256'] and sha(raw)==r['object_sha256'],name
            o=d/(name+'.o');assert measure(d,stages,'before_'+name)+3*len(raw)+8192<CAP;o.write_bytes(raw);obj.append(o)
            ap=d/'temporary.abi';cp=d/'temporary-copy.o';run('objcopy','--dump-section','.hia.abi='+str(ap),str(o),str(cp));abi=ap.read_bytes();assert o.read_bytes()==raw;measure(d,stages,'abi_'+name);ap.unlink();cp.unlink();rr=abi_records(abi,struct.unpack_from('<Q',abi,16)[0]);ex={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==2};im={x['name']:(x['parameters'],x['result'],x['effects']) for x in rr if x['kind']==1};assert set(ex)==set(r['exports']) and set(im)==set(r['imports']) and not(set(ex)&set(exports));exports.update(ex)
            rel=run('readelf','-Wr',str(o)).decode();targets=re.findall(r'R_X86_64_PLT32\s+\w+\s+(native_linux_\w+) - 4',rel);assert len(targets)==len(re.findall(r'\bR_X86_64_\w+',rel)) and targets==r['recorded_relocations'];edges.extend((name,s,im[s]) for s in targets);records.append(dict(module=name,object_sha256=sha(raw),object_bytes=len(raw),exports=sorted(ex),relocations=targets))
        assert len(exports)==523 and len(edges)==252 and all(exports[s]==sig for _,s,sig in edges)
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
            result=smoke(f,new,inv);results.append(dict(order=name,linked_sha256=sha(one.read_bytes()),linked_bytes=one.stat().st_size,linked_relocations=0,duplicate_byte_identical=True,smoke=result));one.unlink();measure(d,stages,name+'_complete')
        assert results[0]['smoke']==results[1]['smoke']
    report=dict(status='PASS',scope='actual 123 selected ordinary ELF objects, 523 exports, full typed relocation reconciliation, both link orders, 160 newly selected export smoke only; no old large corpus and no complete multibyte mapping',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),objects=records,unique_exports=523,recorded_typed_relocations=252,actual_link_orders=results,previous_actual_old_95='validation/native-linux-ordinary-post-v8-link-smoke-v5-20261224/report.json',original_C_comparisons_this_run=0,complete_selected_original_c_corpus='NOT_RUN',temporary_allocated_max_bytes=max(stages.values()),temporary_budget_bytes=CAP,object_allocated_bytes=total,link_output_reserve_per_image=reserve,production_symbols_replaced=0,full_linux='HOLD')
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(results,max(stages.values()))
if __name__=='__main__':main()
