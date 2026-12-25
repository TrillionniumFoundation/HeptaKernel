#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute exact original numbers_simple macro/body in a fixed local capture harness."""
from linux_string_native_v1 import C,P,U,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
import linux_scanf_numeric_narrow_values_native_v1 as narrow
import linux_scanf_numeric_literal_values_native_v1 as base
import argparse,hashlib,json,re,struct,tempfile,shutil,os
from pathlib import Path
OLD=ROOT/'validation/native-linux-scanf-numeric-narrow-values-v1-20261224/report.json'
def build_capture(d):
    src=locked(base.KUNIT,base.KSHA,base.KBLOB)
    a=src.index('static const unsigned long long numbers[]');b=src.index('/*\n * This gives a better variety',a)
    exact=src[a:b]
    overflow=ROOT/'tests/linux_reference/cmdline_locked/include/linux/overflow.h'
    raw=overflow.read_text();macro=raw[raw.index('#define __type_half_max'):raw.index('\n\n',raw.index('#define __type_half_max'))]
    host=d/'capture.c'
    host.write_text('''#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <limits.h>
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define BUF_SIZE 1024
#define is_signed_type(T) (((T)(-1)) < (T)1)
struct kunit { int unused; };
static char storage[BUF_SIZE],*test_buffer=storage;
/* Exact original macros/body generate rows; local typed observer rather than kernel KUnit. */
enum tag {check_ull,check_ll,check_ulong,check_long,check_uint,check_int,check_ushort,check_short,check_uchar,check_char};
typedef void(*observe_fn)(const char*,const char*,unsigned,unsigned,const unsigned char*,const unsigned char*);
static observe_fn observe;
static unsigned rows;
static void _test(struct kunit*t,const char*file,int line,enum tag tag,const void*expected,const char*s,const char*fmt,int n,...){
 (void)t;(void)file;(void)line;assert(n==1);
 va_list ap;va_start(ap,n);
 const unsigned char *poison=0;unsigned bytes=0;
 #define GET(T) do { T *p=va_arg(ap,T*);poison=(const unsigned char*)p;bytes=sizeof(T); } while(0)
 switch(tag){case check_ull:GET(unsigned long long);break;case check_ll:GET(long long);break;case check_ulong:GET(unsigned long);break;case check_long:GET(long);break;case check_uint:GET(unsigned int);break;case check_int:GET(int);break;case check_ushort:GET(unsigned short);break;case check_short:GET(short);break;case check_uchar:GET(unsigned char);break;case check_char:GET(signed char);break;}
 va_end(ap);assert(poison&&bytes);rows++;observe(s,fmt,(unsigned)tag,bytes,(const unsigned char*)expected,poison);
}
'''+macro+'\n'+exact+'''
unsigned execute( observe_fn f){struct kunit t={0};observe=f;rows=0;numbers_simple(&t);return rows;}
''')
    dll=d/'capture.so';run('cc','-shared','-fPIC','-O2','-fwrapv','-fno-builtin',str(host),'-o',str(dll))
    cbtype=C.CFUNCTYPE(None,C.c_char_p,C.c_char_p,C.c_uint,C.c_uint,P,P)
    lib=C.CDLL(str(dll));f=lib.execute;f.argtypes=[cbtype];f.restype=C.c_uint
    rows=[]
    def observe(s,fmt,tag,n,exp,poison):
        rows.append((s+b'\0',fmt.decode(),int(tag),int(n),C.string_at(exp,n),C.string_at(poison,n)))
    cb=cbtype(observe);assert f(cb)==len(rows)==1280
    return rows,sha(exact.encode()),sha(macro.encode()),sha(host.read_bytes())
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    baseline=json.loads(OLD.read_text());digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        for n in ('c','h','a','capture'):(d/n).mkdir()
        rows,body,overflow,capture=build_capture(d/'capture')
        refs,original,_,bodypins=narrow.cbuild(d/'c',narrow.shapes()[0])
        f,g=narrow.hbuild(a.compiler,d/'h');v,vg=narrow.hbuild(a.compiler,d/'a',True)
        assert [g,vg]==baseline['graphs']
        counts={};calls=ccalls=0
        for i,(text,fmt,tag,n,expect,poison) in enumerate(rows):
            assert re.fullmatch(r'%(?:hh|h|ll|l)?[udxi]',fmt)
            m=re.fullmatch(r'%(hh|h|ll|l|)([udxi])',fmt);qual,mode=m.groups()
            q=list(narrow.QUAL).index(qual);mode=narrow.MODES[mode];assert narrow.QUAL[qual][2]==n
            counts[fmt]=counts.get(fmt,0)+1
            raw=narrow.config(mode,0,n);oldout=poison+b'\x73'*3;want=expect+b'\x73'*3
            g0=Guard(text,bool(i&1))
            try:
                rc0,expected64=base.model(text,mode,0)
                assert rc0 and expected64 is not None and expected64.to_bytes(8,'little')[:n]==expect,(text,fmt,expect)
                for fn in (f,v):
                    out=WriteGuard(oldout,not bool(i&1));scratch=WriteGuard(raw,bool(i&1))
                    try:assert fn(g0.pointer,len(text),out.pointer,len(oldout),scratch.pointer,len(raw))==rc0;out.check(want);scratch.check(raw[:8]+expected64.to_bytes(8,'little')+raw[16:]);calls+=1
                    finally:out.close();scratch.close()
                # Match conversion signedness to original literal; kernel body has signed and unsigned
                # hex destination type pairings. Compare correct bit representations, not nonportable
                # host C vararg type mismatches. The capture includes original declared type/poison.
                for ref,_ in refs:
                    out=WriteGuard(oldout,not bool(i&1))
                    try:assert ref(g0.pointer,mode,0,q,out.pointer)==rc0;out.check(want);ccalls+=1
                    finally:out.close()
            finally:g0.close()
            digest.update(fmt.encode()+b'\0'+text+struct.pack('<IIQ',tag,n,rc0)+poison+expect)
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<2<<20
    out=dict(status='PASS',scope='exact original public numbers_simple constants, representability macro, test_one_number/simple_numbers_loop and numbers_simple body executed in local C capture shim; fixed original generated numeric strings and expected/poison bytes. Type-correct original numeric C oracle O0/O2/UBSan and two actual narrow HIA provider alternatives, no general HIA format parsing, no stock KUnit or actual kernel/system. Kernel test signed/unsigned hex pointer pairings handled as same bit pattern in typed oracle, no undefined-host-vararg claim.',original_KUnit_blob=base.KBLOB,exact_body_and_macros_sha256=body,exact_overflow_type_macros_sha256=overflow,capture_TU_sha256=capture,original_C_TU_sha256=original,original_C_body_pins=bodypins,narrow_receipt_sha256=sha(OLD.read_bytes()),original_shape_count=40,original_rows=len(rows),distinct_scan_formats=counts,actual_native_calls=calls,actual_original_C_calls=ccalls,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=peak,production_symbols_replaced=0,stock_KUnit='NOT_RUN',full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(len(rows),calls,ccalls,peak)
if __name__=='__main__':main()
