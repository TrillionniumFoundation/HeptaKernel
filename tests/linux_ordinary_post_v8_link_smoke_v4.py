#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lightweight 77 selected ordinary actual two-order link and every export smoke."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import link
from linux_ordinary_graph_builder_v3 import build_graph
import linux_ordinary_post_v8_link_smoke_v3 as old
import linux_nls_singlebyte_native_v1 as single
from linux_nls_singlebyte_native_v2 import EXTRA as second
from linux_nls_singlebyte_native_v3 import EXTRA as third
import linux_seq_append_values_native_v1 as append
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v6.json'
def new_code_refs(d):
    result={};values={'cp1250':0x80,'iso8859_15':0xa4,'cp850':0x80,'cp866':0x80,'iso8859_7':0xc1}
    for tag,(name,s,b,k) in sorted({**second,**third}.items()):
        single.PAGES=k;raw=single.locked(single.BASE/name,s,b);table,reverse=single.read_tables(raw);p=d/tag;p.mkdir();refs,_,_=single.cbuild(p,raw);result[tag]=(table,reverse,refs,values[tag])
    return result
def append_smoke(f,refs):
    names=set();calls=checks=0;digest=hashlib.sha256();b=WriteGuard(b'\x91'*8,True);inp=Guard(b'bc',True);st=Guard(b'de\0',True);z=[WriteGuard(b'\x91'*8,True) for r in refs];states=[append.State(q.pointer,8,0,0,7) for q in z];count=0;want=b'\x91'*8
    try:
        for op,data,num,pad in (('putc',b'',ord('a'),0),('write',b'bc',2,0),('puts',b'de\0',0,0),('pad',b'',ord('!'),7)):
            name='native_linux_seq_'+op+'_values_v1';names.add(name);oldcount=count;count,want,status=append.model(want,count,op,data,num,pad)
            if op=='putc':v=f[name](b.pointer,8,oldcount,num)
            elif op=='write':v=f[name](b.pointer,8,inp.pointer,2,oldcount,num)
            elif op=='puts':v=f[name](b.pointer,8,st.pointer,3,oldcount)
            else:v=f[name](b.pointer,8,oldcount,pad,num)
            assert v==((count<<32)|(status&0xffffffff) if op=='write' else count);b.check(want);digest.update(name.encode()+b'\0'+struct.pack('<Q',v)+want);calls+=1
            for r,q,state in zip(refs,z,states):
                args=[C.c_byte(num).value] if op in ('putc','pad') else [inp.pointer,num] if op=='write' else [st.pointer];rc=r[op](C.byref(state),*args);assert state.count==count and (op!='write' or rc==status);q.check(want);checks+=1
        assert count==8 and want==b'abcde  !'
    finally:b.close();inp.close();st.close();[q.close() for q in z]
    return names,dict(unique_exports_exercised=len(names),native_calls=calls,original_C_comparisons=checks,result_stream_sha256=digest.hexdigest())
def smoke(f,refs,cprefs,newrefs,appendrefs):
    p=json.loads(old.INV.read_text());names={sym for r in p['selected_modules'] for sym in r['exports']};assert len(names)==221;past=old.smoke({n:f[n] for n in names},refs,cprefs);cpnames,cpsmoke=old.old.cp_smoke(f,newrefs);anames,asmoke=append_smoke(f,appendrefs);assert len(cpnames)==30 and len(anames)==4 and names|cpnames|anames==set(f);return dict(all_unique_exports_exercised=len(f),total_native_calls=past['total_native_calls']+cpsmoke['native_calls']+asmoke['native_calls'],old_71_smoke=past,new_codepage_smoke=cpsmoke,new_append_smoke=asmoke,selected_original_C_comparisons=past['selected_original_C_comparisons']+cpsmoke['selected_original_c_comparisons']+asmoke['original_C_comparisons'])
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    inv=json.loads(INV.read_text());rows=[dict(module=r['module'],source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes(),source_sha256=r['source_sha256'],object_sha256=r['object_sha256']) for r in inv['selected_modules']]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);f,g=build_graph(comp,rows,d,255,166);refs={}
        for name,module in (('ucs2',old.old.ucs2),('scalar',old.old.scalar),('stream',old.old.stream),('default',old.old.default)):
            pp=d/name;pp.mkdir();refs[name]=module.cbuild(pp)[0]
        cpd=d/'codepages';cpd.mkdir();cprefs=old.old.codepage_refs(cpd);nd=d/'new_codepages';nd.mkdir();newrefs=new_code_refs(nd);ad=d/'append';ad.mkdir();appendrefs=append.cbuild(ad)[0]
        r=smoke(f,refs,cprefs,newrefs,appendrefs);previous=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v3-20261224/report.json').read_text());assert r['old_71_smoke']==previous['forward_smoke']
        paths=[d/(x['module']+'.o') for x in rows];rso=link(d,list(reversed(paths)),'reverse-order.so');rso2=link(d,list(reversed(paths)),'reverse-order-replay.so');assert rso.read_bytes()==rso2.read_bytes();assert {l.split()[-1] for l in run('nm','-D','--defined-only',str(rso)).decode().splitlines()}==set(f)
        lib=C.CDLL(str(rso));rf={}
        for n,fn in f.items():func=getattr(lib,n);func.argtypes=fn.argtypes;func.restype=fn.restype;rf[n]=func
        rr=smoke(rf,refs,cprefs,newrefs,appendrefs);assert r==rr
        report=dict(status='PASS',scope='selected 77 ordinary actual two-order link all exports smoke; not full original-C corpus',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),graph=g,forward_smoke=r,reverse_linked_sha256=sha(rso.read_bytes()),reverse_linked_bytes=rso.stat().st_size,reverse_duplicate_byte_identical=True,reverse_linked_relocations=0,reverse_smoke=rr,actual_both_link_orders_same_observations=True,old_71_smoke_identical=True,complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(r)
if __name__=='__main__':main()
