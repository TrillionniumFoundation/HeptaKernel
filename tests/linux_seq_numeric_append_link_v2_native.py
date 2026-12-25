#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same ABI decimal+hex ordinary supplied caller graphs reuse original append profiles."""
from linux_string_native_v1 import C,P,U,INVALID,Guard,ROOT,COMPILER_SHA,sha
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_seq_decimal_values_native_v1 as dec
import linux_seq_hex_values_native_v1 as hx
import linux_seq_numeric_graph_v1 as combined
import linux_seq_append_values_native_v1 as append
import argparse,json,hashlib,struct,tempfile
from pathlib import Path
assert __debug__
DSRC=ROOT/'src/linux_seq_decimal_append_link_v2.hepta';HSRC=ROOT/'src/linux_seq_hex_append_link_v2.hepta'
HISTD=ROOT/'validation/native-linux-seq-decimal-values-v1-20261224/report.json';HISTH=ROOT/'validation/native-linux-seq-hex-values-v1-20261224/report.json'
HISTG=ROOT/'validation/native-linux-seq-numeric-graph-v1-20261224/report.json'
def hbuild(comp,d,wrong=None):
    pins={}
    for name in ('native-linux-seq-numeric-graph-v1.json','native-linux-seq-append-values-v1-linux-source-lock.json'):
        data=json.loads((ROOT/'compatibility'/name).read_text());rr=data.get('selected_modules',data.get('native_modules'))
        for r in rr:
            n=r['module'];assert n not in pins or pins[n]==r;pins[n]=r
    pins.pop(dec.SRC.stem);pins.pop(hx.SRC.stem);rows=[dict(r,source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n,r in sorted(pins.items())]
    for p in (DSRC,HSRC):source=p.read_bytes();rows.append(dict(module=p.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))))
    mut=None;raw=append.SRC.read_bytes()
    if wrong=='strict':
        needle=b'c_room:bool = compare.lt(c_end,c_size)';assert raw.count(needle)==1;mut={append.SRC.stem:raw.replace(needle,b'c_room:bool = compare.le(c_end,c_size)')}
    if wrong=='char':
        needle=b'w_byte:u8 = int.cast(w_raw) {"mode":"wrap"}';assert raw.count(needle)==1;mut={append.SRC.stem:raw.replace(needle,b'w_byte:u8 = const() {"value":64}')}
    return build_graph(comp,rows,d,20,12,mut)
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;hd=json.loads(HISTD.read_text());hh=json.loads(HISTH.read_text());hg=json.loads(HISTG.read_text())
    ds=hashlib.sha256();hs=hashlib.sha256();dc=hc=invalid=0;controls={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();o=d/'o';o.mkdir();refs=combined.refs(c);of,og=combined.graph(comp,o);nf,ng=hbuild(comp,h)
        def row(op,old,count,delimiter,num,width,null,end,pad,hexmode,record=True):
            nonlocal dc,hc
            rc,want=hx.model(old,count,delimiter,num,width,null) if hexmode else dec.model(op,old,count,delimiter,num,width,null);noaccess=null or (not hexmode and count+(3 if op=='ll' else 2)>=len(old));inp=Guard(delimiter,end,pad);ptr=inp.base if noaccess else inp.pointer;mode='hex_ll' if hexmode else op
            try:
                for f in (of,nf):
                    b=WriteGuard(old,not end,pad)
                    try:got=f[combined.native_name(mode)](b.pointer,len(old),ptr,len(delimiter),num,dec.config(count,width,null));assert got==rc,(mode,len(old),count,num,width,got,rc);b.check(want)
                    finally:b.close()
                for r in refs:
                    z=WriteGuard(old,not end,pad)
                    try:
                        s=dec.State(z.pointer,len(old),0,count);r[mode](C.byref(s),None if null else ptr,C.c_int64(num).value if mode=='ll' else num,*([width&0xffffffff] if mode in ('hex_ll','ull_width') else []));assert s.count==rc;z.check(want)
                    finally:z.close()
                if hexmode:hc+=1;hs.update(struct.pack('<Q',got)+want)
                else:
                    dc+=1
                    if record:ds.update(struct.pack('<Q',got)+want)
            finally:inp.close()
        for op,old,count,delim,num,width,null,end,pad in dec.corpus():row(op,old,count,delim,num,width,null,end,pad,False)
        row('ll',b'\x91'*8,0,b'\0',1<<63,0,False,True,0,False,False)
        for old,count,delim,num,width,null,end,pad in hx.corpus():row('hex_ll',old,count,delim,num,width,null,end,pad,True)
        assert dc==sum(hd['valid_rows_by_export'].values()) and hc==hh['valid_rows'] and ds.hexdigest()==hd['result_stream_sha256'] and hs.hexdigest()==hh['result_stream_sha256']
        # Preserve each historical invalid/no-write path for both same-ABI providers.
        for f in (of,nf):
            dead=Guard(b'',True);g=Guard(b'abc',True);b=WriteGuard(b'\x91'*8,True)
            try:
                for op in ('ull_width','ull','ll','hex_ll'):
                    v=f[combined.native_name(op)];assert v(b.pointer,8,g.pointer,3,1,dec.config(0,0,False))==INVALID;b.check(b.data);invalid+=1
                    assert v(b.pointer,8,dead.base,0,1,dec.config(9,0,False))==INVALID;b.check(b.data);invalid+=1
                for op in ('ull','hex_ll'):
                    assert f[combined.native_name(op)](dead.base,65537,dead.base,0,1,dec.config(0,0,True))==INVALID;invalid+=1
            finally:dead.close();g.close();b.close()
        new_combined=combined.run(nf,refs);assert new_combined==hg['observations_per_order']
        good={r['module']:r['object_sha256'] for r in ng['modules']}
        for typ in ('strict','char'):
            m=d/typ;m.mkdir();mf,mr=hbuild(comp,m,typ)
            for op in ('ull','hex_ll'):
                data=b'abcd\0' if typ=='strict' else b':\0';b=WriteGuard(b'\x91'*4,True);g=Guard(data,True)
                try:
                    rc=mf[combined.native_name(op)](b.pointer,4,g.pointer,len(data),1,dec.config(0,0,False))
                    if typ=='strict':assert rc==4;b.check(b'abcd')
                    else:assert rc==2;b.check(b'@1'+b'\x91'*2)
                finally:b.close();g.close()
            bad={r['module']:r['object_sha256'] for r in mr['modules']};assert [k for k,v in good.items() if v!=bad[k]]==[append.SRC.stem];controls[typ]=dict(linked_sha256=mr['linked_sha256'],other_objects_unchanged=6,affected_callers=2)
    report=dict(status='PASS',scope='ordinary synthetic supplied decimal/hex caller-local append chain, no actual seq/proc/file or kernel state',linux_revision=hd['linux_revision'],compiler_sha256=COMPILER_SHA,old_receipt_sha256={'decimal':sha(HISTD.read_bytes()),'hex':sha(HISTH.read_bytes()),'combined':sha(HISTG.read_bytes())},old_graph=og,new_graph=ng,decimal_valid_rows=dc,hex_valid_rows=hc,original_C_comparisons=3*(dc+hc),old_new_native_calls=2*(dc+hc),decimal_stream_sha256=ds.hexdigest(),hex_stream_sha256=hs.hexdigest(),old_both_streams_match=True,combined_original_c_sequence_match=new_combined,adapter_no_write_refusals=invalid,compiled_shared_append_controls=controls,production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(dc,hc,3*(dc+hc),invalid,new_combined)
if __name__=='__main__':main()
