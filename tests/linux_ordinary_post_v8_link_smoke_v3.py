#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""All selected 71 ordinary native objects actual dual-order link and all exports smoke."""
from linux_string_native_v1 import C,P,U,MASK,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import link
from linux_ordinary_graph_builder_v3 import build_graph
import linux_ordinary_post_v8_link_smoke_v2 as old
import linux_seq_decimal_values_native_v1 as dec
import linux_printf_number_values_native_v1 as num
import linux_printf_string_values_native_v1 as string
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v5.json'
def new_smoke(f):
    seen=set();calls=0;digest=hashlib.sha256()
    def call(name,*args):
        nonlocal calls
        n='native_linux_'+name+'_v1';v=f[n](*args);seen.add(n);calls+=1;digest.update(n.encode()+b'\0'+struct.pack('<Q',v&MASK));return v
    assert call('div_u64_scalar',MASK,10)==MASK//10
    assert call('div_u64_remainder_scalar',MASK,10)==MASK%10
    b=WriteGuard(b'\x91'*32,True);g=Guard(b':\0',True)
    try:
        assert call('num_to_str',b.pointer,32,42,32,4)==4;b.check(b'  42'+b'\x91'*28)
        assert call('num_to_str_at',b.pointer,32,4,123,28)==3;b.check(b'  42123'+b'\x91'*25)
        # Actual count flows across four differently formatted caller values.
        r=call('seq_put_decimal_ull_width',b.pointer,32,g.pointer,2,42,dec.config(7,4,False));assert r==12;b.check(b'  42123:  42'+b'\x91'*20)
        r=call('seq_put_hex_ll',b.pointer,32,g.pointer,2,0xaf,dec.config(r,2,False));assert r==15;b.check(b'  42123:  42:af'+b'\x91'*17)
        r=call('seq_put_decimal_ll',b.pointer,32,g.pointer,2,1<<63,dec.config(r,0,False));assert r==18;b.check(b'  42123:  42:af:-0'+b'\x91'*14)
        r=call('seq_put_decimal_ull',b.pointer,32,g.pointer,2,0,dec.config(r,0,True));assert r==19;b.check(b'  42123:  42:af:-00'+b'\x91'*13)
    finally:b.close();g.close()
    b=WriteGuard(b'\x91'*32,True)
    try:assert call('fdt_strerror',MASK,b.pointer,32)==16;b.check(b'FDT_ERR_NOTFOUND\0'+b'\x91'*15)
    finally:b.close()
    b=WriteGuard(b'\x91'*8,True);g=Guard(b'abcde\0',True)
    try:
        assert call('printf_number_values',b.pointer,8,0xaf,num.spec(112,16,-1,6))==6;b.check(b'0x00af'+b'\x91'*2)
        assert call('printf_special_hex_values',b.pointer,8,0xaf,2)==6;b.check(b'0x00af'+b'\x91'*2)
        assert call('printf_string_nocheck_values',b.pointer,8,g.pointer,6,string.spec(0,-1,7))==7;b.check(b'  abcde'+b'\x91')
        assert call('printf_widen_string_values',b.pointer,8,0,7,string.spec(2,-1,8))==8;b.check(b'  abcde ')
    finally:b.close();g.close()
    assert set(f)==seen and len(seen)==13
    return dict(unique_exports_exercised=len(seen),native_calls=calls,result_stream_sha256=digest.hexdigest())
def smoke(f,refs,cprefs):
    prior=json.loads(old.INV.read_text());names={sym for r in prior['selected_modules'] for sym in r['exports']};assert len(names)==208;asserted=old.smoke({n:f[n] for n in names},refs,cprefs);r=new_smoke({n:f[n] for n in set(f)-names});return dict(all_unique_exports_exercised=len(f),total_native_calls=asserted['total_native_calls_including_overlap']+r['native_calls'],old_62_smoke=asserted,new_13_smoke=r,selected_original_C_comparisons=asserted['selected_original_c_comparisons'])
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    check=shutil.disk_usage(ROOT);inodes=os.statvfs(ROOT).f_favail;assert check.free>=5*(1<<30) and inodes>=70000,(check.free,inodes)
    inv=json.loads(INV.read_text());rows=[dict(module=r['module'],source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes(),source_sha256=r['source_sha256'],object_sha256=r['object_sha256']) for r in inv['selected_modules']]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);f,g=build_graph(comp,rows,d,221,156);refs={}
        for name,module in (('ucs2',old.ucs2),('scalar',old.scalar),('stream',old.stream),('default',old.default)):
            pp=d/name;pp.mkdir();refs[name]=module.cbuild(pp)[0]
        cpd=d/'codepages';cpd.mkdir();cprefs=old.codepage_refs(cpd);r=smoke(f,refs,cprefs)
        previous=json.loads((ROOT/'validation/native-linux-ordinary-post-v8-link-smoke-v2-20261224/report.json').read_text());assert r['old_62_smoke']==previous['forward_smoke']
        paths=[d/(x['module']+'.o') for x in rows];rso=link(d,list(reversed(paths)),'reverse-order.so');rso2=link(d,list(reversed(paths)),'reverse-order-replay.so');assert rso.read_bytes()==rso2.read_bytes();assert {l.split()[-1] for l in run('nm','-D','--defined-only',str(rso)).decode().splitlines()}==set(f)
        lib=C.CDLL(str(rso));rf={}
        for n,fn in f.items():
            func=getattr(lib,n);func.argtypes=fn.argtypes;func.restype=fn.restype;rf[n]=func
        rr=smoke(rf,refs,cprefs);assert r==rr
        report=dict(status='PASS',scope='all selected 71 ordinary objects actual both order link and every export smoke; not complete original C corpus',compiler_sha256=COMPILER_SHA,inventory_sha256=sha(INV.read_bytes()),graph=g,forward_smoke=r,reverse_linked_sha256=sha(rso.read_bytes()),reverse_linked_bytes=rso.stat().st_size,reverse_duplicate_byte_identical=True,reverse_linked_relocations=0,reverse_smoke=rr,actual_both_link_orders_same_observations=True,old_62_smoke_identical=True,complete_selected_original_c_corpus='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(r)
if __name__=='__main__':main()
