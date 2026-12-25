#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same ABI supplied string profile using actual pinned widening and memmove."""
from linux_string_native_v1 import C,P,U,INVALID,Guard,ROOT,COMPILER_SHA,sha
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_printf_string_values_native_v1 as old
import linux_printf_widen_values_native_v1 as widen
import argparse,json,hashlib,struct,tempfile
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_string_widen_link_v2.hepta';HIST=ROOT/'validation/native-linux-printf-string-values-v1-20261224/report.json'
def hbuild(comp,d,wrong=None):
    source=SRC.read_bytes();pins={}
    for name in ('native-linux-printf-string-values-v1','native-linux-printf-widen-values-v1'):
        for r in json.loads((ROOT/'compatibility'/(name+'-linux-source-lock.json')).read_text())['native_modules']:
            n=r['module'];assert n not in pins or r==pins[n];pins[n]=r
    pins.pop(old.SRC.stem);rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n,r in sorted(pins.items())];mut=None
    if wrong=='move':
        n='linux_string_move_v1';raw=(ROOT/'src'/(n+'.hepta')).read_bytes();needle=b'd_forward:bool = compare.le(d_destination,d_source)';assert raw.count(needle)==1;mut={n:raw.replace(needle,b'd_forward:bool = compare.ge(d_destination,d_source)')}
    if wrong=='widen':
        n=widen.SRC.stem;raw=widen.SRC.read_bytes();needle=b'branch c_left left(c_out,c_current,c_ext,c_spaces,c_total) right(c_out,c_start,c_n,c_ext,c_spaces,c_total)';assert raw.count(needle)==1;mut={n:raw.replace(needle,b'branch c_left right(c_out,c_start,c_n,c_ext,c_spaces,c_total) left(c_out,c_current,c_ext,c_spaces,c_total)')}
    f,g=build_graph(comp,rows,d,8,3,mut);return f['native_linux_printf_string_nocheck_values_v1'],g

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;hist=json.loads(HIST.read_text())
    n=clip=zero=neg=exact=invalid=0;stream=hashlib.sha256();controls={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();o=d/'o';o.mkdir();refs,creport,csha=old.cbuild(c);nf,g=hbuild(comp,h);of,og=old.hbuild(comp,o);of=of['native_linux_printf_string_nocheck_values_v1'];assert og['modules']==hist['graph']['modules']
        for data,flags,prec,width,cap,end,pad in old.corpus():
            want=old.model(data,flags,prec,width);packed=old.spec(flags,prec,width,flags);inp=Guard(data,end,pad);expected=want[:cap]+b'\x91'*max(0,cap-len(want));backing=max(cap,len(want));ptr=inp.base if prec==0 else inp.pointer
            try:
                for f in (of,nf):
                    out=WriteGuard(b'\x91'*cap,not end,pad)
                    try:got=f(out.base if cap==0 else out.pointer,cap,ptr,len(data),packed);assert got==len(want);out.check(expected)
                    finally:out.close()
                for r in refs:
                    z=WriteGuard(b'\x91'*backing,end,pad)
                    try:assert r(z.pointer,cap,ptr,packed)==len(want);z.check(expected+b'\x91'*(backing-cap))
                    finally:z.close()
                n+=1;clip+=len(want)>cap;zero+=prec==0;neg+=prec<0;exact+=prec>=0 and prec==len(data) and b'\0' not in data;stream.update(struct.pack('<Q',got)+expected)
            finally:inp.close()
        for data,prec,width,extent in ((b'abc',-1,0,8),(b'abc',4,0,8),(b'',1,0,8),(b'\0',1,65537,8),(b'\0',1,-65537,8),(b'\0',1,0,65537)):
            inp=Guard(data,True);out=WriteGuard(b'\x91'*8,True)
            try:
                for f in (of,nf):assert f(out.base,extent,inp.pointer,len(data),old.spec(0,prec,width))==INVALID;out.check(out.data);invalid+=1
            finally:inp.close();out.close()
        good={r['module']:r['object_sha256'] for r in g['modules']}
        for typ,name,want in (('move','linux_string_move_v1',b'  ababa'),('widen',widen.SRC.stem,b'abcde  ')):
            m=d/typ;m.mkdir();mf,mr=hbuild(comp,m,typ);b=WriteGuard(b'\x91'*8,True);inp=Guard(b'abcde\0',True)
            try:assert mf(b.pointer,8,inp.pointer,6,old.spec(0,-1,7))==7;b.check(want+b'\x91')
            finally:b.close();inp.close()
            bad={r['module']:r['object_sha256'] for r in mr['modules']};assert [k for k in good if good[k]!=bad[k]]==[name];controls[typ]=dict(linked_sha256=mr['linked_sha256'],other_objects_unchanged=3)
    assert n==hist['valid_rows'] and stream.hexdigest()==hist['result_stream_sha256'];report=dict(status='PASS',scope='same ABI ordinary supplied disjoint string profile with actual original widening graph; no log, pointer checks or real state',linux_revision=hist['linux_revision'],compiler_sha256=COMPILER_SHA,old_receipt_sha256=sha(HIST.read_bytes()),old_graph=og,new_graph=g,valid_rows=n,old_new_native_calls=2*n,original_C_comparisons=3*n,clipped_rows=clip,precision_zero_input_noaccess_rows=zero,negative_precision_rows=neg,exact_extent_nonnull_rows=exact,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),old_full_stream_byte_match=True,original_builds=creport,original_tu_sha256=csha,compiled_shared_negative_controls=controls,production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,clip,zero,neg,exact,invalid,stream.hexdigest())
if __name__=='__main__':main()
