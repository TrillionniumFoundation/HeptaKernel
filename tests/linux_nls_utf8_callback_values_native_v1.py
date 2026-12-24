#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original named UTF8 local callbacks, no actual registry or NLS loading."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_utf_scalar_native_v1 as scalar
import linux_nls_singlebyte_native_v1 as single
import argparse,json,hashlib,struct,tempfile,re,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_nls_utf8_callback_values_v1.hepta';ORIG=ROOT/'tests/linux_reference/nls_utf8_callback_locked/fs/nls/nls_utf8.c';OSHA='cb81da1afac9863df0f34fef7486be86883d3589ca02b326597e0a429af5d54d';OBLOB='a0fa0610eaac4e9b4fddd914bfec8a3981be44a7'
def cbuild(d):
    scalar.cbuild(d);raw=locked(ORIG,OSHA,OBLOB);head=locked(scalar.BASE/'include/linux/nls.h',*scalar.LOCK['include/linux/nls.h']);st=re.search(r'^struct nls_table \{.*?\};',head,re.M|re.S).group();inline=head[head.index('static inline unsigned char nls_tolower('):head.index('#define MODULE_ALIAS_NLS(')];body=raw[raw.index('static unsigned char identity[256];'):raw.index('static int __init init_nls_utf8(')];maxdef=re.search(r'^#define MAX_WCHAR_T[^\n]+',head,re.M).group();p=d/'original.c';p.write_text(p.read_text()+'''\n#include <stddef.h>
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define NLS_MAX_CHARSET_SIZE 6
'''+maxdef+'\n'+st+'\n'+body+'\n'+inline+'''
void local_identity_fixture(void){for(int i=0;i<256;i++)identity[i]=i;}
int wrapper_uni2char(wchar_t u,unsigned char *o,int n){return table.uni2char(u,o,n);}
int wrapper_char2uni(const unsigned char *p,int n,wchar_t *o){return table.char2uni(p,n,o);}
unsigned char wrapper_tolower(unsigned char x){return nls_tolower(&table,x);}
unsigned char wrapper_toupper(unsigned char x){return nls_toupper(&table,x);}
int wrapper_strnicmp(const unsigned char *a,const unsigned char *b,int n){return nls_strnicmp(&table,a,b,n);}
int wrapper_nullsize(void){return nls_nullsize(&table);}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'callback{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fwrapv',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));lib.local_identity_fixture();fns={}
        for op in single.OPS:
            f=getattr(lib,'wrapper_'+op);f.argtypes=[C.c_uint16,P,C.c_int] if op=='uni2char' else [P,C.c_int,P] if op=='char2uni' else [C.c_ubyte] if op in ('tolower','toupper') else [P,P,C.c_int] if op=='strnicmp' else [];f.restype=C.c_ubyte if op in ('tolower','toupper') else C.c_int;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    pins=json.loads((ROOT/'compatibility/native-linux-nls-utf-scalar-v1-linux-source-lock.json').read_text())['native_modules'];source=SRC.read_bytes();rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];needle=b'c_q:u64 = const() {"value":63}';assert source.count(needle)==1
    f,g=build_graph(comp,rows,d,30,4,{SRC.stem:source.replace(needle,b'c_q:u64 = const() {"value":33}')} if wrong else None);return {op:f['native_linux_nls_utf8_'+op+'_v1'] for op in single.OPS},g

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;counts={n:0 for n in single.OPS};stream=hashlib.sha256();encode_fallback=decode_fallback=wide=nonpos=noaccess=invalid=0;rng=random.Random(24122515)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c);f,g=hbuild(comp,h)
        def note(op,rc,data=b''):counts[op]+=1;stream.update(op.encode()+b'\0'+struct.pack('<Q',rc&MASK)+data)
        def encode(raw,bound):
            nonlocal encode_fallback,noaccess
            x=raw&65535;n=C.c_int(bound&0xffffffff).value
            if n<=0:rc=single.ENAMETOOLONG;text=b'';noaccess+=1
            else:
                rc,text=scalar.encode_model(x,bound,False)
                if rc in (scalar.EILSEQ,scalar.EOVERFLOW):rc=single.EINVAL;text=b'?';encode_fallback+=1
            b=WriteGuard(b'\x91'*6,True);ptr=b.base if not text else b.pointer;want=text+b'\x91'*(6-len(text))
            try:
                assert f['uni2char'](ptr,6,raw&MASK,bound&MASK)==rc;b.check(want)
                for ref in refs:
                    z=WriteGuard(b'\x91'*6,True)
                    try:assert ref['uni2char'](x,z.base if not text else z.pointer,n)&MASK==rc;z.check(want)
                    finally:z.close()
                note('uni2char',rc,want)
            finally:b.close()
        for x in range(65536):encode(x,3)
        for x in (0,0x7f,0x80,0x7ff,0x800,0xd7ff,0xd800,0xdfff,0xe000,0xffff,0x10000):
            for n in (-2147483648,-1,0,1,2,3,4,0x100000000):encode(x,n)
        def decode(data,bound):
            nonlocal decode_fallback,wide,nonpos
            rc,code,reached=scalar.decode_model(data,bound);assert rc!=INVALID;wide+=rc<1<<63 and code>0xffff;nonpos+=rc==1 and C.c_int(bound&0xffffffff).value<=0
            if rc>=1<<63 or code>0xffff:rc=single.EINVAL;code=63;decode_fallback+=1
            data=data[:reached];inp=Guard(data,True);b=WriteGuard(b'\x91'*4,True);want=struct.pack('<H',code)+b'\x91'*2
            try:
                assert f['char2uni'](inp.pointer,len(data),b.pointer,4,bound&MASK)==rc;b.check(want)
                for ref in refs:
                    z=WriteGuard(b'\x91'*4,True)
                    try:assert ref['char2uni'](inp.pointer,C.c_int(bound&0xffffffff).value,z.pointer)&MASK==rc;z.check(want)
                    finally:z.close()
                note('char2uni',rc,want)
            finally:inp.close();b.close()
        for lead in range(256):
            for second in range(256):decode(bytes([lead,second])+b'\x80'*5,2)
        for x in (0,1,0x7f,0x80,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff):
            for n in (-1,0,1,2,3,4,5):decode(chr(x).encode('utf-8')+b'\x80'*7,n)
        for i in range(2000):
            x=rng.randrange(0x110000)
            if not 0xd800<=x<=0xdfff:decode(chr(x).encode('utf-8'),4)
        for x in range(256):
            for op in ('tolower','toupper'):
                rc=f[op](x|0xff00);assert rc==x and all(ref[op](x)==x for ref in refs);note(op,rc)
            for y in range(256):
                a=Guard(bytes([x]),True);b=Guard(bytes([y]),True)
                try:rc=f['strnicmp'](a.pointer,1,b.pointer,1,1);assert rc==int(x!=y) and all(ref['strnicmp'](a.pointer,b.pointer,1)==rc for ref in refs);note('strnicmp',rc)
                finally:a.close();b.close()
        rc=f['nullsize']();assert rc==1 and all(ref['nullsize']()==1 for ref in refs);note('nullsize',rc)
        dead=Guard(b'',True);b=WriteGuard(b'\x91'*4,True);inp=Guard(b'\xe0',True)
        try:
            assert f['uni2char'](dead.base,0,0xd800,1)==INVALID;invalid+=1
            assert f['uni2char'](dead.base,0,65,1)==INVALID;invalid+=1
            assert f['char2uni'](dead.base,0,b.pointer,4,1)==INVALID;b.check(b.data);invalid+=1
            assert f['char2uni'](inp.pointer,1,b.pointer,4,3)==INVALID;b.check(b.data);invalid+=1
            assert f['char2uni'](inp.pointer,1,b.pointer,1,1)==INVALID;b.check(b.data);invalid+=1
        finally:dead.close();b.close();inp.close()
        md=d/'wrong';md.mkdir();mf,mr=hbuild(comp,md,True);inp=Guard(b'\xff',True);b=WriteGuard(b'\x91'*2,True)
        try:assert mf['char2uni'](inp.pointer,1,b.pointer,2,1)==single.EINVAL;b.check(b'!\0')
        finally:inp.close();b.close()
        assert g['modules'][1:]==mr['modules'][1:]
    report=dict(status='PASS',scope='ordinary named UTF8 supplied wchar16 callbacks and fixed identity case, no actual registration/loading or filesystem',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,source_sha256=sha(SRC.read_bytes()),original_locks={**{p:dict(sha256=s,git_blob=b) for p,(s,b) in scalar.LOCK.items()},'fs/nls/nls_utf8.c':dict(sha256=OSHA,git_blob=OBLOB)},original_builds=creport,original_tu_sha256=csha,valid_rows_by_profile=counts,original_C_comparisons=3*sum(counts.values()),encode_question_fallback_rows=encode_fallback,decode_question_fallback_rows=decode_fallback,valid_supplementary_scalar_fallback_rows=wide,nonpositive_ASCII_original_success_rows=nonpos,encode_noaccess_nonpositive_rows=noaccess,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_fallback_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(sum(counts.values()),3*sum(counts.values()),encode_fallback,decode_fallback,wide,nonpos,noaccess,invalid)
if __name__=='__main__':main()
