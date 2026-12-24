#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CP932 explicitly finite ordinary single-unit/Latin-high and table-not-reached profile."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_cp932_finite_generate_v1 as gen
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_singlebyte_native_v1 as single
import argparse,json,hashlib,struct,tempfile,re,random,shutil,os
from pathlib import Path
assert __debug__
def cbuild(d,raw,tag="cp932"):
    head=locked(scalar.BASE/'include/linux/nls.h',*scalar.LOCK['include/linux/nls.h']);st=re.search(r'^struct nls_table \{.*?\};',head,re.M|re.S).group();inline=head[head.index('static inline unsigned char nls_tolower('):head.index('#define MODULE_ALIAS_NLS(')];body=raw[re.search(r'^static const wchar_t c2u_[0-9a-fA-F]+\[256\]',raw,re.M).start():raw.index('static int __init init_nls_'+tag+'(')];p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define NLS_MAX_CHARSET_SIZE 6
'''+st+'\n'+body+'\n'+inline+'''
int wrapped_uni2char(wchar_t u,unsigned char *o,int n){return table.uni2char(u,o,n);}
int wrapped_char2uni(const unsigned char *p,int n,wchar_t *o){return table.char2uni(p,n,o);}
unsigned char wrapped_tolower(unsigned char x){return nls_tolower(&table,x);}
unsigned char wrapped_toupper(unsigned char x){return nls_toupper(&table,x);}
int wrapped_strnicmp(const unsigned char *a,const unsigned char *b,int n){return nls_strnicmp(&table,a,b,n);}
int wrapped_nullsize(void){return nls_nullsize(&table);}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'cp{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));fns={}
        for op in single.OPS:
            f=getattr(lib,'wrapped_'+op);f.argtypes=[C.c_uint16,P,C.c_int] if op=='uni2char' else [P,C.c_int,P] if op=='char2uni' else [C.c_ubyte] if op in ('tolower','toupper') else [P,P,C.c_int] if op=='strnicmp' else [];f.restype=C.c_ubyte if op in ('tolower','toupper') else C.c_int;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,source,wrong=False):
    pins=json.loads((ROOT/'compatibility/native-linux-nls-default-values-v1-linux-source-lock.json').read_text())['native_modules'];rows=[dict(module=gen.SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];needle=b'c_kanabase:u64 = const() {"value":64}';assert source.count(needle)==1;f,g=build_graph(comp,rows,d,32,7,{gen.SRC.stem:source.replace(needle,b'c_kanabase:u64 = const() {"value":65}')} if wrong else None);return {op:f['native_linux_nls_cp932_finite_'+op+'_v1'] for op in single.OPS},g

def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000;raw=gen.original(a.linux);source,excerpt=gen.generate(raw);assert gen.SRC.read_bytes()==source and gen.EXCERPT.read_text()==excerpt;ep,dp,latin,_=gen.read(raw);counts={n:0 for n in single.OPS};stream=hashlib.sha256();unsupported=invalid=partial=partial_bound_one=noaccess=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c,raw);f,g=hbuild(comp,h,source)
        def note(op,rc,data=b''):counts[op]+=1;stream.update(op.encode()+b'\0'+struct.pack('<Q',rc&MASK)+data)
        def encode_model(x,n):
            if n<=0:return single.ENAMETOOLONG,b''
            if x<=127:return 1,bytes([x])
            if 0xff61<=x<=0xff9f:return 1,bytes([(x&255)+64])
            if x>>8==0:
                if x<160:return single.EINVAL,b''
                v=latin[x];lo=v&255;hi=v>>8;return (2 if lo and hi else single.EINVAL),bytes([lo,hi])
            if not ep[x>>8]:return single.EINVAL,b''
            if n==1:return single.ENAMETOOLONG,b''
            return INVALID,b''
        def encode(x,n):
            nonlocal unsupported,partial,partial_bound_one,noaccess
            expected,text=encode_model(x&65535,C.c_int(n&0xffffffff).value);b=WriteGuard(b'\x91'*4,True);ptr=b.pointer if text else b.base;want=text+b'\x91'*(4-len(text))
            try:
                got=f['uni2char'](ptr,4,x&MASK,n&MASK);assert got==expected,(x,n,got,expected);b.check(want)
                if expected==INVALID:unsupported+=1;return
                for r in refs:
                    z=WriteGuard(b'\x91'*4,True)
                    try:assert r['uni2char'](x&65535,z.pointer if text else z.base,C.c_int(n&0xffffffff).value)&MASK==expected;z.check(want)
                    finally:z.close()
                partial+=len(text)==2 and expected==single.EINVAL;partial_bound_one+=len(text)==2 and n==1;noaccess+=not text;note('uni2char',got,want)
            finally:b.close()
        for x in list(range(256))+list(range(0xff61,0xffa0)):
            for n in (-1,0,1,2,4):encode(x,n)
        for high in range(1,256):
            for low in (0,0x21,0xff):
                for n in (0,1,2):encode((high<<8)|low,n)
        def decode_model(x,y,n):
            if n<=0:return single.ENAMETOOLONG,None
            if x<=127:return 1,x
            if 161<=x<=223:return 1,0xff00|(x-64)
            if n==1:return single.ENAMETOOLONG,None
            if not dp[x] or not y:return single.EINVAL,None
            return INVALID,None
        for x in range(256):
            for y in (0,1,0x40,0xff):
                for n in (-1,0,1,2,4):
                    rc,value=decode_model(x,y,n);size=0 if n<=0 else 1 if n==1 or x<=127 or 161<=x<=223 else 2;inp=Guard(bytes([x,y])[:size],True);ptr=inp.base if n<=0 else inp.pointer;b=WriteGuard(b'\x91'*4,True);want=struct.pack('<H',value)+b'\x91'*2 if value is not None else b.data
                    try:
                        got=f['char2uni'](ptr,size,b.pointer,4,n&MASK);assert got==rc,(x,y,n,got,rc);b.check(want)
                        if rc==INVALID:unsupported+=1;continue
                        for r in refs:
                            z=WriteGuard(b'\x91'*4,True)
                            try:assert r['char2uni'](ptr,n,z.pointer)&MASK==rc;z.check(want)
                            finally:z.close()
                        noaccess+=n<=0;note('char2uni',got,want)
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
        dead=Guard(b'',True);inp=Guard(b'\x81',True);b=WriteGuard(b'\x91'*4,True)
        try:
            for x,n in ((65,1),(0xa0,1),(0xff61,1)):assert f['uni2char'](dead.base,0,x,n)==INVALID;invalid+=1
            assert f['char2uni'](dead.base,0,b.pointer,4,1)==INVALID;b.check(b.data);invalid+=1
            assert f['char2uni'](inp.pointer,1,b.pointer,4,2)==INVALID;b.check(b.data);invalid+=1
        finally:dead.close();inp.close();b.close()
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,source,True);b=WriteGuard(b'\x91'*4,True)
        try:assert mf['uni2char'](b.pointer,4,0xff61,1)==1;b.check(b'\xa2'+b'\x91'*3)
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<10*(1<<20);assert shutil.disk_usage(ROOT).free>=5*(1<<30)
    report=dict(status='PASS',scope='finite ordinary CP932 ASCII/kana/U00 Latin-high and other exact table-not-reached errors; actual multibyte table mappings unsupported deliberately refused; no registry or filesystem',linux_revision=gen.REV,original_source_sha256=gen.SHA,original_git_blob=gen.BLOB,original_selected_excerpt_sha256=sha(excerpt.encode()),compiler_sha256=COMPILER_SHA,source_sha256=sha(source),original_builds=creport,original_tu_sha256=csha,valid_rows_by_profile=counts,original_C_comparisons=3*sum(counts.values()),unsupported_table_reached_refusals=unsupported,adapter_missing_view_refusals=invalid,original_latin_two_byte_write_despite_bound1_rows=partial_bound_one,original_latin_partial_zero_error_rows=partial,original_noaccess_rows=noaccess,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_kana_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,production_symbols_replaced=0,full_linux='HOLD');a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(sum(counts.values()),3*sum(counts.values()),unsupported,invalid,partial_bound_one,partial,noaccess,allocated)
if __name__=='__main__':main()
