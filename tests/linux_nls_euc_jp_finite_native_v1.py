#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite synthetic EUC-JP copied values, fixed CP932 reference; never register a table."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_cp932_finite_native_v1 as cp
import linux_nls_cp932_finite_generate_v1 as gen
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_singlebyte_native_v1 as single
import argparse,json,hashlib,struct,tempfile,re,shutil,os
from pathlib import Path
assert __debug__
REV=gen.REV;SHA='d3667dc12304ff7e536908180671b7bdea93ceca70422a6cb981c4367468704f';BLOB='0191cc9d955ec9802bc762a8454c443cfc20f388'
SRC=ROOT/'src/linux_nls_euc_jp_finite_values_v1.hepta'
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':fs/nls/nls_euc-jp.c')
    assert sha(raw)==SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==BLOB
    return raw.decode()
def cbuild(d,raw,cpraw):
    cpdir=d/'cp';cpdir.mkdir();refs,creport,cpsha=cp.cbuild(cpdir,cpraw)
    head=locked(scalar.BASE/'include/linux/nls.h',*scalar.LOCK['include/linux/nls.h']);st=re.search(r'^struct nls_table \{.*?\};',head,re.M|re.S).group()
    body=raw[raw.index('static struct nls_table *p_nls;'):raw.index('static int __init init_nls_euc_jp(')]
    p=d/'euc.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
'''+st+'\n'+body+'''
static struct nls_table fixed_cp;
void bind_fixture(int(*enc)(wchar_t,unsigned char*,int),int(*dec)(const unsigned char*,int,wchar_t*)){fixed_cp.uni2char=enc;fixed_cp.char2uni=dec;p_nls=&fixed_cp;}
int enc(wchar_t u,unsigned char *p,int n){return table.uni2char(u,p,n);}
int dec(const unsigned char *p,int n,wchar_t *u){return table.char2uni(p,n,u);}
''')
    result=[];reports=[]
    for i,(opt,ubsan) in enumerate((('-O0',False),('-O2',False),('-O2',True))):
        so=d/f'euc{i}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else []
        run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so))
        lib=C.CDLL(str(so));lib.bind_fixture.argtypes=[P,P];lib.bind_fixture(C.cast(refs[i]['uni2char'],P),C.cast(refs[i]['char2uni'],P))
        lib.enc.argtypes=[C.c_uint16,P,C.c_int];lib.enc.restype=C.c_int
        lib.dec.argtypes=[P,C.c_int,P];lib.dec.restype=C.c_int
        result.append((lib.enc,lib.dec,refs[i]));reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return result,reports,sha(p.read_bytes()),creport,cpsha
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();pins=json.loads((ROOT/'compatibility/native-linux-nls-cp932-finite-values-v1-linux-source-lock.json').read_text())['native_modules'];rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'ss2:u8 = const() {"value":142}';assert source.count(needle)==1
    f,g=build_graph(comp,rows,d,34,10,{SRC.stem:source.replace(needle,b'ss2:u8 = const() {"value":143}')} if wrong else None)
    return f['native_linux_nls_euc_jp_finite_uni2char_v1'],f['native_linux_nls_euc_jp_finite_char2uni_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    counts=dict(encode=0,decode=0);unsupported=missing=partial=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha,cpreport,cpsha=cbuild(c,original(a.linux),gen.original(a.linux));enc,dec,g=hbuild(comp,h)
        for x in list(range(256))+list(range(0xff60,0xffa1))+[0x4e00,0x3042,0xffff]:
            for n in (-1,0,1,2,3,7):
                kana=0xff61<=x<=0xff9f
                if n<=0:rc,text=single.ENAMETOOLONG,b''
                elif x<=127:rc,text=1,bytes([x])
                elif kana:rc,text=(single.ENAMETOOLONG,bytes([(x&255)+64])) if n==1 else (2,bytes([142,(x&255)+64]))
                else:rc,text=INVALID,b''
                b=WriteGuard(b'\x91'*4,True);want=text+b'\x91'*(4-len(text))
                try:
                    got=enc(b.pointer if text else b.base,4,x,n&MASK);assert got==rc,(x,n,got,rc);b.check(want)
                    if rc==INVALID:unsupported+=1;continue
                    for e,_,_ in refs:
                        z=WriteGuard(b'\x91'*4,True)
                        try:assert e(x,z.pointer if text else z.base,n)&MASK==rc;z.check(want)
                        finally:z.close()
                    counts['encode']+=1;partial+=kana and n==1;stream.update(struct.pack('<Q',got)+want)
                finally:b.close()
        for x in range(256):
            for y in (0,1,0xa0,0xa1,0xdf,0xe0,0xfe,0xff):
                for n in (-1,0,1,2,3,7):
                    value=None
                    if n<=0:rc=single.ENAMETOOLONG;size=0
                    elif x<=127:rc=1;value=x;size=1
                    elif x==143:rc=single.EINVAL if n<3 else INVALID;size=1 if n<3 else 3
                    elif n<2:rc=single.EINVAL;size=1
                    elif x==142 and 161<=y<=223:rc=2;value=0xff00|(y-64);size=2
                    elif 161<=x<=254 and 161<=y<=254:rc=INVALID;size=2
                    else:rc=single.EINVAL;size=2
                    i=Guard(bytes([x,y,0xa1])[:size],True);b=WriteGuard(b'\x91'*4,True);ptr=i.pointer if size else i.base;want=struct.pack('<H',value)+b'\x91'*2 if value is not None else b.data
                    try:
                        got=dec(ptr,size,b.pointer,4,n&MASK);assert got==rc,(x,y,n,got,rc);b.check(want)
                        if rc==INVALID:unsupported+=1;continue
                        for _,f,_ in refs:
                            z=WriteGuard(b'\x91'*4,True)
                            try:assert f(ptr,n,z.pointer)&MASK==rc;z.check(want)
                            finally:z.close()
                        counts['decode']+=1;stream.update(struct.pack('<Q',got)+want)
                    finally:i.close();b.close()
        b=WriteGuard(b'\x91',True);i=Guard(b'\x8e',True)
        try:assert enc(b.pointer,1,0xff61,2)==INVALID;b.check(b.data);missing+=1;assert dec(i.pointer,1,b.pointer,1,2)==INVALID;b.check(b.data);missing+=1
        finally:b.close();i.close()
        m=d/'wrong';m.mkdir();me,_,mr=hbuild(comp,m,True);b=WriteGuard(b'\x91'*4,True)
        try:assert me(b.pointer,4,0xff61,2)==2;b.check(b'\x8f\xa1\x91\x91')
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<10*(1<<20)
    report=dict(status='PASS',scope='fixed CP932 ordinary supplied ASCII and SS2 kana only; exact short bounds and malformed non-SS3 high bytes; all other encode and complete SS3/complex double-byte routes adapter INVALID',linux_revision=REV,original_source_sha256=SHA,original_git_blob=BLOB,original_tu_sha256=csha,cp932_original_tu_sha256=cpsha,original_builds=creport,cp932_original_builds=cpreport,compiler_sha256=COMPILER_SHA,graph=g,source_sha256=sha(SRC.read_bytes()),valid_rows=counts,original_C_comparisons=3*sum(counts.values()),unsupported_refusals=unsupported,missing_view_refusals=missing,kana_bound1_partial_writes=partial,compiled_wrong_ss2_negative=mr['linked_sha256'],result_stream_sha256=stream.hexdigest(),temporary_allocated_bytes=allocated,production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,unsupported,missing,partial,allocated)
if __name__=='__main__':main()
