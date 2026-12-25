#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only five explicitly selected one-number literal conversions; original C fixed-format oracle."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_match_token_native_v1 as token
import linux_string_helpers_native_v1 as helpers
import argparse,hashlib,json,re,random,struct,tempfile,shutil,os
from pathlib import Path
SRC=ROOT/'src/linux_scanf_numeric_literal_values_v1.hepta'
KUNIT=ROOT/'tests/linux_reference/scanf_numeric_literal_locked/lib/tests/scanf_kunit.c'
SOURCE='405959cfbf588a85ab400886c7e61d49536e3d9b7da03782dd72686523b9070b';OBJ='3d3e7fe4d5219c2f3a8617de73ec47a12906a0739b853e3f619ca4512d5db27f'
KSHA='5688c2ccb238205978e482742fd53107fd727ae96d33184bc9050ee56adfa925';KBLOB='e9a36ed80575cb7b885096cfccb5db6e2cd0ea08'
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v20.json'
def function(raw,signature):
    index=raw.index(signature);return raw[index:raw.index('\n}',index)+2]
def cbuild(d):
    vs=locked(token.VSPRINTF,token.VSPRINTF_SHA,token.VSPRINTF_BLOB)
    ks=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB);kh=locked(token.KSTR_H,token.KSTR_H_SHA,token.KSTR_H_BLOB)
    sh=locked(helpers.ORIGINAL,helpers.ORIGINAL_SHA,helpers.ORIGINAL_BLOB)
    defs=[function(ks,'const char *_parse_integer_fixup_radix('),function(ks,'unsigned int _parse_integer_limit('),function(vs,'static unsigned long long simple_strntoull('),function(vs,'static long long simple_strntoll('),function(sh,'char *skip_spaces('),function(vs,'static inline int skip_atoi('),function(vs,'int vsscanf(')]
    ov=re.search(r'^#define KSTRTOX_OVERFLOW\s+[^\n]+',kh,re.M).group(0)
    parse=re.search(r'^#define _parse_integer1\(.*?\n[^\n]+',kh,re.M).group(0)
    p=d/'original.c'
    p.write_text('''#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <linux/ctype.h>
typedef uint8_t u8;
typedef int16_t s16;
#define unlikely(x) (x)
#define fallthrough __attribute__((fallthrough))
#define check_mul_overflow(a,b,r) __builtin_mul_overflow((a),(b),(r))
#define check_add_overflow(a,b,r) __builtin_add_overflow((a),(b),(r))
/* Excluded nonnumeric branches are never used; abort if any bitmap path executes. */
#define DECLARE_BITMAP(n,b) unsigned long n[((b)+63)/64]
#define __set_bit(b,p) abort()
#define __clear_bit(b,p) abort()
#define bitmap_complement(a,b,n) abort()
#define test_bit(b,p) (abort(),0)
#define vsscanf original_vsscanf
'''+ov+'\n'+parse+'\n#define _parse_integer(s,b,p,n) _parse_integer1(s,b,p,n)\n'+'\n'.join(defs)+'''
static int fixed_scan(const char*s,const char*f,...){
 va_list ap;va_start(ap,f);int rc=original_vsscanf(s,f,ap);va_end(ap);return rc;
}
uint64_t original_literal(const char*s,uint64_t mode,uint64_t width,unsigned char*out){
 const char types[]="udxoi";char fmt[20];int nc=-1,rc;unsigned long long u=0x91abcdef91abcdefULL;long long v=(long long)u;
 if(mode>4||width>32767)abort();
 if(width)snprintf(fmt,sizeof(fmt),"%%%llull%c%%n",(unsigned long long)width,types[mode]);
 else snprintf(fmt,sizeof(fmt),"%%ll%c%%n",types[mode]);
 if(mode==1||mode==4){rc=fixed_scan(s,fmt,&v,&nc);u=(unsigned long long)v;}
 else rc=fixed_scan(s,fmt,&u,&nc);
 if(rc==0){if(nc!=-1)abort();return 0;}
 if(rc!=1||nc<0)abort();
 memcpy(out,&u,8);return (uint64_t)nc+1;
}
''')
    shim=d/"linux";shim.mkdir();(shim/"compiler.h").write_text("/* no annotations */\n");(shim/"export.h").write_text("#define EXPORT_SYMBOL(x)\n")
    refs=[];reports=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('c'+str(len(refs))+'.so')
        args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(helpers.CTYPE_BASE/'include'),str(p),str(helpers.TABLE),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.original_literal;f.argtypes=[P,U,U,P];f.restype=U;refs.append(f);reports.append(dict(opt=opt,signed_char=sign,ubsan=ub))
    return refs,reports,sha(p.read_bytes()),[sha(x.encode()) for x in defs]
def hbuild(comp,d,mutated=False):
    base=json.loads(INV.read_text());pins={x['module']:x for x in base['selected_modules']}
    names=('linux_string_helpers_v1','linux_hex_digit_v1','linux_string_v1','linux_string_cstr_v1','linux_parse_integer_helpers_v1','linux_ctype_v1','linux_unaligned_fixed_v1')
    rows=[dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n in names]
    src=SRC.read_bytes();assert sha(src)==SOURCE and sha(native(comp,src))==OBJ
    rows.append(dict(module=SRC.stem,source=src,source_sha256=SOURCE,object_sha256=OBJ))
    needle=b'  enough:bool = compare.lt(prefix,dew)';assert src.count(needle)==1
    change=src.replace(needle,b'  enough:bool = compare.gt(prefix,dew)')
    # Prefix-width mismatch is confined to valid literal test below, never malformed input.
    f,g=build_graph(comp,rows,d,55,17,{SRC.stem:change} if mutated else None)
    return f['native_linux_scanf_numeric_literal_values_v1'],g
SPACE={9,10,11,12,13,32,160}
def digit(x):
    if 48<=x<=57:return x-48
    if 65<=x<=70:return x-55
    if 97<=x<=102:return x-87
    return 99
def model(raw,mode,width):
    s=raw.split(b'\0',1)[0];p=0
    while p<len(s) and s[p] in SPACE:p+=1
    if p==len(s):return 0,None
    signed=mode in (1,4)
    neg=s[p]==45 and signed;limit=width or 4096
    if neg:
        if limit==1:return 0,None
        p+=1;limit-=1
    base=(10,10,16,8,0)[mode]
    if p==len(s) or digit(s[p])>=(base or 10):return 0,None
    if base==0:base=16 if s[p:p+2].lower()==b'0x' and p+2<len(s) and digit(s[p+2])<16 else 8 if s[p:p+1]==b'0' else 10
    prefix=2 if base==16 and s[p:p+2].lower()==b'0x' else 0
    if prefix>=limit:return p+limit+1,0
    p+=prefix;limit-=prefix;v=0
    while p<len(s) and limit and digit(s[p])<base:
        v=min(MASK,v*base+digit(s[p]));p+=1;limit-=1
    return p+1,(-v if neg else v)&MASK
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    k=locked(KUNIT,KSHA,KBLOB);numbers=[int(x,16) for x in re.findall(r'0x([0-9a-f]+)ULL',k[k.index('static const unsigned long long numbers[]'):k.index('#define value_representable_in_type')])];assert len(numbers)==26 or len(numbers)==25
    shapes=re.findall(r'KUNIT_CASE(?:_PARAM)?\((\w+)',k);assert len(shapes)==10
    rows=[];shape_rows=0
    for v in numbers:
        for raw in (v,(-v)&MASK):
            sign=raw if raw<1<<63 else raw-(1<<64)
            for mode,text in [(0,str(raw)),(1,str(sign)),(4,str(sign)),(2,format(raw,'x')),(2,'0x'+format(raw,'x')),(4,'0x'+format(raw,'x'))]:
                rows.append((text.encode()+b'\0',mode,0));shape_rows+=1
    probes=[b'',b' ',b'\xa0',b'\t -',b'+1',b'-1 1',b'0',b'09',b'0x',b'0Xz',b'0xA7',b'0x67',b'-0x80',b'0x0',b'0Xf',b'123x',b'99999999999999999999999999999999',b'-18446744073709551616',b'0xfffffffffffffffffffffff',b'7777777777777777777777777777',b'\0garbage',b'\xff9',b'\t\xa0-7',b'\x819',b'  0x']
    for text in probes:
        for mode in range(5):
            for width in (0,1,2,3,4,7,16,20,32767):rows.append((text+b'\0',mode,width))
    for n in (1,2,19,20,21,63,64,255,1023,4095):
        for mode in range(5):
            rows.append((b'9'*n+b'\0',mode,0))
    rng=random.Random(2412303)
    alphabet=b'0123456789abcdefABCDEFxX+- \t\r\n\xa0\xffZ'
    for i in range(4096):
        raw=bytes(rng.choice(alphabet) for _ in range(i%41))+b'\0'
        rows.append((raw,rng.randrange(5),rng.randrange(0,41)))
    digest=hashlib.sha256();count=matches=0
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        for name in ('c','h','m'):(d/name).mkdir()
        refs,profiles,body,defpins=cbuild(d/'c');f,g=hbuild(a.compiler,d/'h')
        for i,(text,mode,width) in enumerate(rows):
            expect,val=model(text,mode,width);q=Guard(text,bool(i&1));old=b'\x91'*8+b'\x63'*3;x=WriteGuard(old,not bool(i&1))
            try:
                want=struct.pack('<Q',val)+old[8:] if val is not None else old
                got=f(q.pointer,len(text),x.pointer,len(old),mode,width);assert got==expect,(text,mode,width,got,expect);x.check(want)
                for c in refs:
                    y=WriteGuard(old,not bool(i&1))
                    try:assert c(q.pointer,mode,width,y.pointer)==expect,(text,mode,width,expect);y.check(want)
                    finally:y.close()
                count+=1;matches+=bool(expect);digest.update(struct.pack('<QQQ',mode,width,expect)+want)
            finally:q.close();x.close()
        invalid=0
        for text,mode,width,n in [(b'12',0,0,8),(b'',0,0,8),(b'1\0',5,0,8),(b'1\0',0,32768,8),(b'1\0',0,0,7),(b'1\0',0,0,65537),(b'9'*4096+b'\0',0,0,8),(b'0x',2,1,8)]:
            q=Guard(text,True);x=WriteGuard(b'\x99'*n,True)
            try:assert f(q.pointer if q.data else q.base,len(text),x.pointer,n,mode,width)==INVALID;x.check(x.data);invalid+=1
            finally:q.close();x.close()
        m,mg=hbuild(a.compiler,d/'m',True);q=Guard(b'0xA7\0',True);x=WriteGuard(b'X'*8,True)
        try:assert m(q.pointer,5,x.pointer,8,2,4)==5;x.check(bytes(8));assert model(q.data,2,4)==(5,0xa7)
        finally:q.close();x.close()
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<4<<20
    out=dict(status='PASS',scope='only fixed supplied one-number modes 0=%llu,1=%lld,2=%llx,3=%llo,4=%lli with explicit positive width or zero=omitted. Return 0 no match, 1+consumed on success (original appended percent-n observation), INVALID adapter refusal; only eight LE output bytes, no general varargs/format parser or actual system values. Original complete vsscanf body executes fixed local literal formats only, excluded bitmap branch aborts.',compiler_sha256=COMPILER_SHA,source_sha256=SOURCE,object_sha256=OBJ,graph=g,original_KUnit_whole_blob=KBLOB,original_KUnit_sha256=KSHA,original_KUnit_registered=shapes,original_public_number_rows=shape_rows,original_public_number_scope='25 pinned constants and both modulo signs, six exact long-long single-number generation/scan shapes; original registered bodies, multi-conversions and other qualifier widths not executed',initial_C_build_failure='missing linux/compiler.h in isolated adapter; added same no-annotation compiler/export shim as previous original C oracle. Original function bodies and all test rows unchanged.',stock_KUnit='NOT_RUN',original_profile_builds=profiles,original_TU_sha256=body,original_exact_body_sha256=defpins,valid_rows=count,numeric_matches=matches,original_C_comparisons=3*count,adapter_no_write_refusals=invalid,compiled_wrong_prefix_width=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=peak,production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(count,matches,shape_rows,invalid,peak)
if __name__=='__main__':main()
