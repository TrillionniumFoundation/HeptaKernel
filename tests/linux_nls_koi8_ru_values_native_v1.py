#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original KOI8-RU fixed supplied callback graph, no real registry/load operations."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_singlebyte_native_v1 as single
import linux_nls_utf_scalar_native_v1 as scalar
from linux_nls_singlebyte_roster_native_v1 import profiles
import argparse,json,hashlib,struct,tempfile,re,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_nls_koi8_ru_values_v1.hepta';RU=ROOT/'tests/linux_reference/nls_koi8_ru_locked/fs/nls/nls_koi8-ru.c';RUSHA='31cfbda2cc62e1d7e3ff6829fc730f2cc94fb19e6f1856794cd1be0e12bfb09d';RUBLOB='07afcd9e58c010e9015d46f81e3580d6299e7023'
def cbuild(d,ru,base):
    single.cbuild(d,base);u=d/'original.c';u.write_text(u.read_text()+'''\nconst unsigned char *fixture_lower(void){return table.charset2lower;}\nconst unsigned char *fixture_upper(void){return table.charset2upper;}\n''');head=locked(scalar.BASE/'include/linux/nls.h',*scalar.LOCK['include/linux/nls.h']);st=re.search(r'^struct nls_table \{.*?\};',head,re.M|re.S).group();inline=head[head.index('static inline unsigned char nls_tolower('):head.index('#define MODULE_ALIAS_NLS(')];body=ru[ru.index('static struct nls_table *p_nls;'):ru.index('static int __init init_nls_koi8_ru(')];p=d/'ru.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#define wchar_t linux_wchar_t
typedef uint16_t u16;
typedef u16 wchar_t;
struct module;
#define NLS_MAX_CHARSET_SIZE 6
'''+st+'\n'+body+'\n'+inline+'''
extern int wrapped_uni2char(wchar_t,unsigned char*,int);
extern int wrapped_char2uni(const unsigned char*,int,wchar_t*);
extern const unsigned char *fixture_lower(void);
extern const unsigned char *fixture_upper(void);
static struct nls_table fixture;
void fixture_init(void){fixture.uni2char=wrapped_uni2char;fixture.char2uni=wrapped_char2uni;p_nls=&fixture;table.charset2lower=fixture_lower();table.charset2upper=fixture_upper();}
int ru_uni2char(wchar_t x,unsigned char *p,int n){return table.uni2char(x,p,n);}
int ru_char2uni(const unsigned char *p,int n,wchar_t *x){return table.char2uni(p,n,x);}
unsigned char ru_tolower(unsigned char x){return nls_tolower(&table,x);}
unsigned char ru_toupper(unsigned char x){return nls_toupper(&table,x);}
int ru_strnicmp(const unsigned char *a,const unsigned char *b,int n){return nls_strnicmp(&table,a,b,n);}
int ru_nullsize(void){return nls_nullsize(&table);}
''');refs=[];reports=[]
    for opt in ('-O0','-O2','-O3'):
        so=d/f'ru{len(refs)}.so';run('cc','-shared','-fPIC',opt,str(u),str(p),'-o',str(so));lib=C.CDLL(str(so));lib.fixture_init();fns={}
        for op in single.OPS:
            f=getattr(lib,'ru_'+op);f.argtypes=[C.c_uint16,P,C.c_int] if op=='uni2char' else [P,C.c_int,P] if op=='char2uni' else [C.c_ubyte] if op in ('tolower','toupper') else [P,P,C.c_int] if op=='strnicmp' else [];f.restype=C.c_ubyte if op in ('tolower','toupper') else C.c_int;fns[op]=f
        refs.append(fns);reports.append(dict(opt=opt,sha256=sha(so.read_bytes())))
    return refs,reports,dict(koi8u_tu=sha(u.read_bytes()),koi8ru_tu=sha(p.read_bytes()))
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();pins=json.loads((ROOT/'compatibility/native-linux-nls-koi8-u-values-v1-linux-source-lock.json').read_text())['native_modules'];rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];needle=b'r_same:bool = compare.eq(r_bits,r_ref)';assert source.count(needle)==1
    f,g=build_graph(comp,rows,d,32,8,{SRC.stem:source.replace(needle,b'r_same:bool = compare.ne(r_bits,r_ref)')} if wrong else None);return {op:f['native_linux_nls_koi8_ru_'+op+'_v1'] for op in single.OPS},g

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;ru=locked(RU,RUSHA,RUBLOB);name,s,base_blob,k=profiles()['koi8_u'];base=locked(single.BASE/name,s,base_blob);single.PAGES=k;tables,reverse=single.read_tables(base);counts={op:0 for op in single.OPS};stream=hashlib.sha256();special=zero=delegated=0;invalid=0
    def byte_for(u):return tables[reverse[u>>8]][u&255] if u>>8 in reverse else 0
    def lower(x):return tables['charset2lower'][x] or x
    def upper(x):return tables['charset2upper'][x] or x
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c,ru,base);f,g=hbuild(comp,h)
        def note(op,rc,data=b''):counts[op]+=1;stream.update(op.encode()+b'\0'+struct.pack('<Q',rc&MASK)+data)
        def uni(u,bound):
            nonlocal special,zero,delegated
            n=C.c_int(bound&0xffffffff).value;v=u&65535
            if n<=0:rc=single.ENAMETOOLONG;x=0
            elif v in (0x040e,0x045e):rc=1;x=0xbe if v==0x040e else 0xae;special+=1
            elif v in (0x255d,0x256c):rc=0;x=0;zero+=1
            else:x=byte_for(v);rc=1 if x else single.EINVAL;delegated+=1
            b=WriteGuard(b'\x91'*2,True);ptr=b.pointer if rc==1 else b.base;want=bytes([x])+b'\x91' if rc==1 else b.data
            try:
                assert f['uni2char'](ptr,2,u&MASK,bound&MASK)==rc;b.check(want)
                for ref in refs:
                    z=WriteGuard(b'\x91'*2,True)
                    try:assert ref['uni2char'](v,z.pointer if rc==1 else z.base,n)&MASK==rc;z.check(want)
                    finally:z.close()
                note('uni2char',rc,want)
            finally:b.close()
        for u in range(65536):uni(u,1)
        for u in (0,0x040e,0x045e,0x255d,0x256c,0xffff,0x10000+0x040e):
            for bound in (-1,0,1,2,0x100000000,0x80000000):uni(u,bound)
        mapped_non_ru=0
        for x in range(256):
            value=(0x040e if x&16 else 0x045e) if x&0xef!=0xae else tables['charset2uni'][x];rc=1 if value else single.EINVAL;mapped_non_ru+=value in (0x040e,0x045e);inp=Guard(bytes([x]),True)
            try:
                for bound in (-1,0,1,2,0x80000000):
                    b=WriteGuard(b'\x91'*4,True);want=struct.pack('<H',value)+b'\x91'*2
                    try:
                        assert f['char2uni'](inp.pointer,1,b.pointer,4,bound&MASK)==rc;b.check(want)
                        for ref in refs:
                            z=WriteGuard(b'\x91'*4,True)
                            try:assert ref['char2uni'](inp.pointer,C.c_int(bound&0xffffffff).value,z.pointer)&MASK==rc;z.check(want)
                            finally:z.close()
                        note('char2uni',rc,want)
                    finally:b.close()
            finally:inp.close()
            for op,model in (('tolower',lower),('toupper',upper)):
                got=f[op](x);assert got==model(x) and all(ref[op](x)==got for ref in refs);note(op,got)
        for x in range(256):
            for y in range(256):
                a=Guard(bytes([x]),True);b=Guard(bytes([y]),True)
                try:got=f['strnicmp'](a.pointer,1,b.pointer,1,1);assert got==int(lower(x)!=lower(y)) and all(ref['strnicmp'](a.pointer,b.pointer,1)==got for ref in refs);note('strnicmp',got)
                finally:a.close();b.close()
        got=f['nullsize']();assert got==1 and all(ref['nullsize']()==1 for ref in refs);note('nullsize',got)
        dead=Guard(b'',True);b=WriteGuard(b'\x91'*2,True);inp=Guard(b'A',True)
        try:
            assert f['uni2char'](dead.base,0,0x040e,1)==INVALID;invalid+=1
            assert f['char2uni'](dead.base,0,b.pointer,2,0)==INVALID;b.check(b.data);invalid+=1
            assert f['char2uni'](inp.pointer,1,b.pointer,1,0)==INVALID;b.check(b.data);invalid+=1
            assert f['strnicmp'](dead.base,0,dead.base,0,MASK)==INVALID;invalid+=1
        finally:dead.close();b.close();inp.close()
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);inp=Guard(b'A',True);b=WriteGuard(b'\x91'*2,True)
        try:assert mf['char2uni'](inp.pointer,1,b.pointer,2,1)==1;b.check(struct.pack('<H',tables['charset2uni'][65]))
        finally:inp.close();b.close()
        assert g['modules'][1:]==mr['modules'][1:]
    report=dict(status='PASS',scope='fixed supplied KOI8-RU callback on ordinary bytes with statically bound exact KOI8-U; no real registry or loading',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,source_sha256=sha(SRC.read_bytes()),original_locks={'fs/nls/nls_koi8-ru.c':dict(sha256=RUSHA,git_blob=RUBLOB),'fs/nls/'+name:dict(sha256=s,git_blob=base_blob)},original_builds=creport,original_tu_sha256=csha,valid_rows_by_profile=counts,original_C_comparisons=3*sum(counts.values()),uni2char_special_rows=special,uni2char_original_zero_result_rows=zero,uni2char_delegated_rows=delegated,original_Belarusian_mapped_forward_bytes=mapped_non_ru,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_original_predicate_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(sum(counts.values()),3*sum(counts.values()),special,zero,delegated,mapped_non_ru,invalid)
if __name__=='__main__':main()
