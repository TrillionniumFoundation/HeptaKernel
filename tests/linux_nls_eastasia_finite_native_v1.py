#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit table-not-reached finite ordinary CP936/949/950 supplied profiles."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_eastasia_finite_generate_v1 as gen
import linux_nls_cp932_finite_native_v1 as cp932
import linux_nls_singlebyte_native_v1 as single
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
def hbuild(comp,d,source,tag,wrong=False):
    src,_=gen.paths(tag);pins=json.loads((ROOT/'compatibility/native-linux-nls-default-values-v1-linux-source-lock.json').read_text())['native_modules'];rows=[dict(module=src.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];needle=b'f_euro:u64 = const() {"value":8364}' if tag=='cp936' else b'pl_nonzero:bool = compare.ne(pl_low,pl_zero)';repl=b'f_euro:u64 = const() {"value":8365}' if tag=='cp936' else b'pl_nonzero:bool = compare.eq(pl_low,pl_zero)';assert source.count(needle)==1;f,g=build_graph(comp,rows,d,32,7,{src.stem:source.replace(needle,repl)} if wrong else None);return {op:f['native_linux_nls_'+tag+'_finite_'+op+'_v1'] for op in single.OPS},g

def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--profile',choices=sorted(gen.PINS),required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();tag=a.profile;comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000;raw=gen.original(a.linux,tag);source,excerpt=gen.generate(raw,tag);sp,ex=gen.paths(tag);assert sp.read_bytes()==source and ex.read_text()==excerpt;ep,dp,pair,_=gen.read(raw,tag);counts={n:0 for n in single.OPS};stream=hashlib.sha256();unsupported=invalid=noaccess=single_bound1=double_fallback=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cp932.cbuild(c,raw,tag);f,g=hbuild(comp,h,source,tag)
        def note(op,rc,data=b''):counts[op]+=1;stream.update(op.encode()+b'\0'+struct.pack('<Q',rc&MASK)+data)
        def encode_model(x,n):
            if n<=0:return single.ENAMETOOLONG,b''
            if tag=='cp936' and x==0x20ac:return 1,b'\x80'
            if x>>8==0:
                if tag=='cp936':
                    v=pair[x]
                    if v:return (2,struct.pack('<H',v)) if n>=2 else (single.ENAMETOOLONG,b'')
                    return (1,bytes([x])) if x<128 else (single.EINVAL,b'')
                return (1,bytes([x])) if x else (single.EINVAL,b'')
            if not ep[x>>8]:return single.EINVAL,b''
            if n==1:return single.ENAMETOOLONG,b''
            return INVALID,b''
        def encode(x,n):
            nonlocal unsupported,noaccess
            expected,text=encode_model(x&65535,C.c_int(n&0xffffffff).value);b=WriteGuard(b'\x91'*4,True);ptr=b.pointer if text else b.base;want=text+b'\x91'*(4-len(text))
            try:
                got=f['uni2char'](ptr,4,x&MASK,n&MASK);assert got==expected,(tag,x,n,got,expected);b.check(want)
                if expected==INVALID:unsupported+=1;return
                for r in refs:
                    z=WriteGuard(b'\x91'*4,True)
                    try:assert r['uni2char'](x&65535,z.pointer if text else z.base,C.c_int(n&0xffffffff).value)&MASK==expected;z.check(want)
                    finally:z.close()
                noaccess+=not text;note('uni2char',got,want)
            finally:b.close()
        for x in list(range(256))+[0x20ac]:
            for n in (-1,0,1,2,4):encode(x,n)
        for high in range(1,256):
            for low in (0,0x21,0xff):
                for n in (0,1,2):encode((high<<8)|low,n)
        def decode_model(x,y,n):
            if n<=0:return single.ENAMETOOLONG,None
            if n>=2 and dp[x] and y:return INVALID,None
            return 1,0x20ac if tag=='cp936' and x==128 else x
        for x in range(256):
            for y in (0,1,0x40,0xff):
                for n in (-1,0,1,2,4):
                    rc,value=decode_model(x,y,n);size=0 if n<=0 else 1 if n==1 else 2;inp=Guard(bytes([x,y])[:size],True);ptr=inp.base if n<=0 else inp.pointer;b=WriteGuard(b'\x91'*4,True);want=struct.pack('<H',value)+b'\x91'*2 if value is not None else b.data
                    try:
                        got=f['char2uni'](ptr,size,b.pointer,4,n&MASK);assert got==rc,(tag,x,y,n,got,rc);b.check(want)
                        if rc==INVALID:unsupported+=1;continue
                        for r in refs:
                            z=WriteGuard(b'\x91'*4,True)
                            try:assert r['char2uni'](ptr,n,z.pointer)&MASK==rc;z.check(want)
                            finally:z.close()
                        noaccess+=n<=0;single_bound1+=n==1;double_fallback+=n>=2;note('char2uni',got,want)
                    finally:inp.close();b.close()
        for x in range(256):
            low=x+32 if 65<=x<=90 else x;up=x-32 if 97<=x<=122 else x
            for op,want in (('tolower',low),('toupper',up)):
                got=f[op](x|0xff00);assert got==want and all(r[op](x)==want for r in refs);note(op,got)
            for y in (0,65,97,255,x):
                inp=Guard(bytes([x]),True);b=Guard(bytes([y]),True);want=int(low!=(y+32 if 65<=y<=90 else y))
                try:got=f['strnicmp'](inp.pointer,1,b.pointer,1,1);assert got==want and all(r['strnicmp'](inp.pointer,b.pointer,1)==want for r in refs);note('strnicmp',got)
                finally:inp.close();b.close()
        got=f['nullsize']();assert got==1 and all(r['nullsize']()==1 for r in refs);note('nullsize',got)
        dead=Guard(b'',True);inp=Guard(b'A',True);b=WriteGuard(b'\x91'*4,True)
        try:
            assert f['uni2char'](dead.base,0,65,1)==INVALID;invalid+=1
            assert f['char2uni'](dead.base,0,b.pointer,4,1)==INVALID;b.check(b.data);invalid+=1
            assert f['char2uni'](inp.pointer,1,b.pointer,4,2)==INVALID;b.check(b.data);invalid+=1
            assert f['char2uni'](inp.pointer,1,b.pointer,1,1)==INVALID;b.check(b.data);invalid+=1
        finally:dead.close();inp.close();b.close()
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,source,tag,True);b=WriteGuard(b'\x91'*4,True);inp=Guard(b'\x80',True)
        try:
            if tag=='cp936':assert mf['char2uni'](inp.pointer,1,b.pointer,4,1)==1;b.check(struct.pack('<H',0x20ad)+b'\x91'*2)
            else:assert mf['uni2char'](b.pointer,4,65,1)==single.EINVAL;b.check(b.data)
        finally:b.close();inp.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<10*(1<<20);assert shutil.disk_usage(ROOT).free>=5*(1<<30)
    report=dict(status='PASS',scope='finite ordinary supplied '+tag+' U00/single-byte/decode fallback and table-not-reached errors only; actual multibyte table entries deliberately unsupported/INVALID; no real registry/filesystem',profile=tag,linux_revision=gen.REV,original_source_sha256=gen.PINS[tag][0],original_git_blob=gen.PINS[tag][1],original_selected_excerpt_sha256=sha(excerpt.encode()),compiler_sha256=COMPILER_SHA,source_sha256=sha(source),original_builds=creport,original_tu_sha256=csha,valid_rows_by_profile=counts,original_C_comparisons=3*sum(counts.values()),unsupported_table_reached_refusals=unsupported,adapter_missing_view_refusals=invalid,original_bound1_decode_rows=single_bound1,original_bound_ge2_single_fallback_rows=double_fallback,original_noaccess_rows=noaccess,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_single_unit_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,production_symbols_replaced=0,full_linux='HOLD');a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(tag,sum(counts.values()),3*sum(counts.values()),unsupported,invalid,single_bound1,double_fallback,noaccess,allocated)
if __name__=='__main__':main()
