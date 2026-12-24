#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact four original numeric list/slice generators, deterministic local state and fixed supplied modes."""
from linux_string_native_v1 import C,P,U,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
import linux_scanf_numeric_narrow_values_native_v1 as narrow
import linux_scanf_numeric_literal_values_native_v1 as base
import argparse,hashlib,json,re,struct,tempfile,shutil,os
from pathlib import Path
OLD=ROOT/'validation/native-linux-scanf-numeric-narrow-values-v1-20261224/report.json'
PR=ROOT/'tests/linux_reference/taus113_values_locked'
SEED=3141592653589793238
def func(raw,anchor):
    start=raw.index(anchor);return raw[start:raw.index('\n}',start)+2]
def capture(d):
    src=locked(base.KUNIT,base.KSHA,base.KBLOB)
    start=src.index('static u32 next_test_random(');end=src.index('#define test_number_prefix(',start);exact=src[start:end]
    delim_start=src.index('static const char * const number_delimiters[]');delim_end=src.index('\n};',delim_start)+3;delims=src[delim_start:delim_end]
    assert str(SEED)+'ULL' in src
    # Previously locked original seeded deterministic numerical state functions; no system RNG/source.
    ph=(PR/'include/linux/prandom.h').read_text();pc=(PR/'lib/random32.c').read_text()
    pri=(PR/'include/linux/prandom.h').read_bytes();prc=(PR/'lib/random32.c').read_bytes()
    psha={str((PR/'include/linux/prandom.h').relative_to(ROOT)):sha(pri),str((PR/'lib/random32.c').relative_to(ROOT)):sha(prc)}
    for path,h in psha.items():
        old=[r for r in json.loads((ROOT/'compatibility/native-linux-reference-provenance-v10.json').read_text())['records'] if r['path']==path];assert len(old)==1 and old[0]['retained_sha256']==h
    state=ph[ph.index('struct rnd_state {'):ph.index('};',ph.index('struct rnd_state {'))+2]
    seed=func(ph,'static inline u32 __seed(')+'\n'+func(ph,'static inline void prandom_seed_state(')
    step=func(pc,'u32 prandom_u32_state(')
    host=d/'capture.c';host.write_text('''#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <limits.h>
typedef uint32_t u32;typedef uint32_t __u32;typedef uint64_t u64;
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define BUF_SIZE 1024
#define BITS_PER_TYPE(t) (8*sizeof(t))
#define BITS_PER_LONG 64
#define is_signed_type(T) (((T)(-1)) < (T)1)
#define hweight32(x) __builtin_popcount(x)
#define GENMASK(h,l) ((~0UL >> (63-(h))) & (~0UL << (l)))
#define GENMASK_ULL(h,l) ((~0ULL >> (63-(h))) & (~0ULL << (l)))
#define __printf(a,b)
#define BUILD_BUG_ON(c) _Static_assert(!(c),"size")
#define KUNIT_ASSERT_PTR_EQ(t,a,b) assert((a)==(b))
struct kunit{const void *param_value;};
static char tbuf[BUF_SIZE],fbuf[BUF_SIZE],*test_buffer=tbuf,*fmt_buffer=fbuf;
enum tag {check_ull,check_ll,check_ulong,check_long,check_uint,check_int,check_ushort,check_short,check_uchar,check_char};
typedef void(*observe_fn)(const char*,const char*,unsigned,unsigned,const unsigned char*,unsigned,unsigned);
static observe_fn observe;
static unsigned rows,body_id,param_id;
static void _test(struct kunit*t,const char*file,int line,enum tag tag,const void*expected,const char*s,const char*fmt,int n,...){
 (void)t;(void)file;(void)line;assert(n==8);
 unsigned bytes=(tag<4)?8:(tag<6)?4:(tag<8)?2:1;
 rows++;observe(s,fmt,(unsigned)tag,bytes,expected,body_id,param_id);
}
'''+state+'\nstatic struct rnd_state rnd_state;\n'+seed+'\n'+step+'\n'+exact+'\n'+delims+'''
unsigned execute(observe_fn fn){
 observe=fn;rows=0;prandom_seed_state(&rnd_state,3141592653589793238ULL);
 for(body_id=0;body_id<3;body_id++)for(param_id=0;param_id<ARRAY_SIZE(number_delimiters);param_id++){
  struct kunit test={&number_delimiters[param_id]};
  if(body_id==0)numbers_list(&test);
  else if(body_id==1)numbers_list_field_width_typemax(&test);
  else numbers_list_field_width_val_width(&test);
 }
 struct kunit last={0};body_id=3;param_id=5;numbers_slice(&last);return rows;
}
''')
    dll=d/'capture.so';run('cc','-shared','-fPIC','-O2','-fwrapv','-fno-builtin',str(host),'-o',str(dll))
    cbtype=C.CFUNCTYPE(None,C.c_char_p,C.c_char_p,C.c_uint,C.c_uint,P,C.c_uint,C.c_uint)
    lib=C.CDLL(str(dll));f=lib.execute;f.argtypes=[cbtype];f.restype=C.c_uint
    rows=[]
    def observe(s,fmt,tag,n,expect,b,p):
        rows.append((s+b'\0',fmt.decode(),int(tag),int(n),C.string_at(expect,8*n),int(b),int(p)))
    cb=cbtype(observe);assert f(cb)==len(rows)==480
    return rows,dict(exact_original_body_macros_sha256=sha(exact.encode()),original_delimiter_roster_sha256=sha(delims.encode()),original_seed_step_body_sha256=[sha(seed.encode()),sha(step.encode())],original_prng_source_sha256=psha,capture_TU_sha256=sha(host.read_bytes()))
def original_build(d):
    refs,_,orig,body=base.cbuild(d);p=d/'original.c'
    p.write_text(p.read_text()+'''
#define LIST(T) do { T a[8];memset(a,0x91,sizeof(a));rc=fixed_scan(s,fmt,&a[0],&a[1],&a[2],&a[3],&a[4],&a[5],&a[6],&a[7]);memcpy(out,a,sizeof(a)); } while(0)
uint64_t original_list(const char*s,const char*fmt,unsigned tag,unsigned char*out){
 int rc;
 switch(tag){
 case 0:LIST(unsigned long long);break;case 1:LIST(long long);break;
 case 2:LIST(unsigned long);break;case 3:LIST(long);break;
 case 4:LIST(unsigned int);break;case 5:LIST(int);break;
 case 6:LIST(unsigned short);break;case 7:LIST(short);break;
 case 8:LIST(unsigned char);break;case 9:LIST(signed char);break;
 default:abort();
 } return rc;
}
''')
    fs=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('list'+str(len(fs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(base.helpers.CTYPE_BASE/'include'),str(p),str(base.helpers.TABLE),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.original_list;f.argtypes=[P,C.c_char_p,C.c_uint,P];f.restype=U;fs.append(f)
    return fs,sha(p.read_bytes()),orig,body
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    expected_delims=(' ',':',',','-','/','');old=json.loads(OLD.read_text());digest=hashlib.sha256();counts={};calls=ccalls=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for n in ('c','h','a','capture'):(d/n).mkdir()
        rows,pins=capture(d/'capture');refs,tu,base_tu,bodypins=original_build(d/'c')
        f,g=narrow.hbuild(a.compiler,d/'h');v,vg=narrow.hbuild(a.compiler,d/'a',True);assert [g,vg]==old['graphs']
        for i,(text,fmt,tag,n,expected,body,param) in enumerate(rows):
            delim=expected_delims[param];specs=re.findall(r'%(\d*)(hh|h|ll|l|)([udxi])',fmt);assert len(specs)==8
            assert fmt==delim.join('%'+w+q+c for w,q,c in specs)
            assert all(narrow.QUAL[q][2]==n for _,q,_ in specs)
            # exact local format literal known by capture, all 8 result types match.
            for _,q,c in specs:assert (c in 'di')==bool(tag&1)
            inp=Guard(text,bool(i&1))
            try:
                for ref in refs:
                    out=WriteGuard(b'\x91'*(n*8)+b'X'*3,True)
                    try:assert ref(inp.pointer,fmt.encode(),tag,out.pointer)==8,(text,fmt,tag);out.check(expected+b'XXX');ccalls+=1
                    finally:out.close()
            finally:inp.close()
            for fn in (f,v):
                pos=0;joined=b''
                for index,(width,qual,conv) in enumerate(specs):
                    if index and delim:
                        db=delim.encode();assert text[pos:pos+len(db)]==db,(fmt,text,pos,db);pos+=len(db)
                    suffix=text[pos:];mode=narrow.MODES[conv];width0=int(width or 0);sc=narrow.config(mode,width0,n);want=expected[index*n:(index+1)*n]
                    q=Guard(suffix,bool(i&1));out=WriteGuard(b'X'*n+b'Y'*3,True);scratch=WriteGuard(sc,False)
                    try:
                        expect,val=base.model(suffix,mode,width0);assert expect and val.to_bytes(8,'little')[:n]==want,(suffix,fmt,index,want)
                        got=fn(q.pointer,len(suffix),out.pointer,n+3,scratch.pointer,len(sc));assert got==expect;out.check(want+b'YYY');scratch.check(sc[:8]+val.to_bytes(8,'little')+sc[16:]);pos+=got-1;joined+=want;calls+=1
                    finally:q.close();out.close();scratch.close()
                assert pos==len(text)-1 and joined==expected,(text,fmt,pos)
            key=str(body)+':'+str(param);counts[key]=counts.get(key,0)+1
            digest.update(struct.pack('<IIII',body,param,tag,n)+fmt.encode()+b'\0'+text+expected)
        assert len(counts)==16 and set(counts.values())=={30}
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<2<<20
    out=dict(status='PASS',scope='original four deterministic public numeric generator macro/bodies executed in local typed host shim; exact seed, five original delimiters, slice empty; actual original vsscanf complete body fixed captured eight-number formats only. Existing HIA numeric narrow with externally supplied explicit qualifier/width and known fixed delimiter consumption per field; no HIA arbitrary format parser, actual RNG, system configuration/real kernel or production. Original generator -fwrapv, original C numeric vsscanf O0/O2/UBSan, stock KUnit not executed.',**pins,initial_host_compile_failure="Original rnd_state uses __u32; initial local typedef omitted alias. Added exact unsigned 32-bit host typedef only, original macros/bodies/data unchanged.",seed=SEED,original_whole_KUnit=base.KBLOB,original_C_TU_sha256=tu,original_base_C_TU_sha256=base_tu,original_C_body_pins=bodypins,narrow_receipt_sha256=sha(OLD.read_bytes()),original_generator_rows=len(rows),original_parameter_shapes=counts,original_numeric_fields=3840,actual_native_calls=calls,actual_original_vsscanf_C_calls=ccalls,original_C_result_assignments=ccalls*8,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=peak,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(len(rows),calls,ccalls,peak)
if __name__=='__main__':main()
