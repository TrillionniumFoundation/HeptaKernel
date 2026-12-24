#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact four original simple_strto* public bodies with explicit local value and end capture."""
from linux_string_native_v1 import C,P,U,MASK,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_scanf_numeric_literal_values_native_v1 as base
import argparse,hashlib,json,re,struct,tempfile,shutil,os,subprocess
from pathlib import Path
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v21.json'
def build(d):
    _,_,original,bodypins=base.cbuild(d)
    p=d/'original.c';vs=locked(base.token.VSPRINTF,base.token.VSPRINTF_SHA,base.token.VSPRINTF_BLOB);kt=locked(base.KUNIT,base.KSHA,base.KBLOB)
    four=[base.function(vs,'unsigned long long simple_strtoull('),base.function(vs,'unsigned long simple_strtoul('),base.function(vs,'long simple_strtol('),base.function(vs,'long long simple_strtoll(')]
    a=kt.index('static const unsigned long long numbers[]');b=kt.index('\n};',a)+3;nums=kt[a:b]
    a=kt.index('#define _test_simple_strtoxx(');b=kt.index('/* Selection of common delimiters',a);exact=kt[a:b]
    p.write_text(p.read_text()+'\n'+'\n'.join(four)+'\n'+'''
#define BUF_SIZE 1024
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define is_signed_type(T) (((T)(-1)) < (T)1)
struct kunit {int unused;};
static char storage[BUF_SIZE],*test_buffer=storage;
typedef void(*observe_fn)(unsigned,const char*,unsigned,uint64_t,uint64_t);
static observe_fn observe;static unsigned rows;
static void record(unsigned family,const char*s,unsigned b,uint64_t v,char*end){
 assert(s<=end&&end<=s+strlen(s));observe(family,s,b,v,(uint64_t)(end-s));rows++;
}
#define TRACE(T,fn,id) static T traced_##fn(const char*s,char**end,unsigned b){T v=fn(s,end,b);record(id,s,b,(uint64_t)v,*end);return v;}
TRACE(unsigned long long,simple_strtoull,0)
TRACE(long long,simple_strtoll,1)
TRACE(unsigned long,simple_strtoul,2)
TRACE(long,simple_strtol,3)
#define simple_strtoull traced_simple_strtoull
#define simple_strtoll traced_simple_strtoll
#define simple_strtoul traced_simple_strtoul
#define simple_strtol traced_simple_strtol
/* Fail on any original mismatch, but do not print process addresses. */
#define KUNIT_FAIL(test,...) abort()
'''+nums+'\n'+exact+'''
unsigned execute(observe_fn f){
 struct kunit t={0};rows=0;observe=f;
 test_simple_strtoull(&t);test_simple_strtoll(&t);test_simple_strtoul(&t);test_simple_strtol(&t);return rows;
}
static void discard(unsigned a,const char*b,unsigned c,uint64_t d,uint64_t e){(void)a;(void)b;(void)c;(void)d;(void)e;}
int main(void){return execute(discard)!=750;}
''')
    # assert.h included as capture wrappers require it.
    p.write_text('#include <assert.h>\n'+p.read_text())
    # All four full original public test bodies under original kernel-style signed wrap;
    # strict sanitizer negative control is independent below.
    outputs=[];profiles=[]
    cbtype=C.CFUNCTYPE(None,C.c_uint,C.c_char_p,C.c_uint,U,U)
    for opt,sign in [('-O0',True),('-O2',True),('-O2',False)]:
        so=d/('capture'+str(len(outputs))+'.so')
        run('cc','-shared','-fPIC','-fno-builtin','-fwrapv',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(base.helpers.CTYPE_BASE/'include'),str(p),str(base.helpers.TABLE),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.execute;f.argtypes=[cbtype];f.restype=C.c_uint;rows=[]
        def cb(family,s,b,v,n):rows.append((int(family),s+b'\0',int(b),int(v),int(n)))
        callback=cbtype(cb);assert f(callback)==len(rows)==750
        outputs.append(rows);profiles.append(dict(optimization=opt,signed_char=sign,original_test_generator_wrap=True,actual_body_calls=750))
    assert outputs[0]==outputs[1]==outputs[2]
    exe=d/'strict'
    run('cc','-fno-builtin','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I'+str(d),'-I'+str(base.helpers.CTYPE_BASE/'include'),str(p),str(base.helpers.TABLE),'-o',str(exe))
    ub=subprocess.run([str(exe)],capture_output=True,timeout=10)
    diag=ub.stderr.decode().replace(str(d),'FIXTURE')
    assert ub.returncode!=0 and 'negation of -9223372036854775808' in diag,(ub.returncode,diag)
    return outputs[0],profiles,dict(exit=ub.returncode,diagnostic=diag,source='exact original signed minimum sample negation in generator, strict profile explicitly fails'),sha(p.read_bytes()),[sha(x.encode()) for x in four],sha(nums.encode()),sha(exact.encode()),original,bodypins
def hbuild(comp,d):
    pins={r['module']:r for r in json.loads(INV.read_text())['selected_modules']};sym={s:r['module'] for r in pins.values() for s in r['exports']}
    names={'linux_simple_number_radix_link_v2'}
    while True:
        n=len(names);names|={sym[x] for m in list(names) for x in pins[m]['imports']}
        if len(names)==n:break
    rows=[dict(pins[m],source=(ROOT/'src'/(m+'.hepta')).read_bytes()) for m in sorted(names)]
    f,g=build_graph(comp,rows,d,sum(len(r['exports']) for r in rows),sum(len(r['recorded_relocations']) for r in rows))
    return f['native_linux_simple_number_end_v1'],f['native_linux_simple_number_value_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    digest=hashlib.sha256();counts={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'c').mkdir();(d/'h').mkdir()
        rows,profiles,strict,tu,pins,num,exact,base_tu,base_pins=build(d/'c');end,value,graph=hbuild(a.compiler,d/'h')
        for i,(family,s,b,v,n) in enumerate(rows):
            q=Guard(s,bool(i&1));out=WriteGuard(b'X'*11,not bool(i&1));config=b|((1<<32) if family in (1,3) else 0)
            try:assert end(q.pointer,len(s),0,config)==n and value(q.pointer,len(s),0,config,out.pointer,11)==n,(family,s,b,v,n);out.check(struct.pack('<Q',v)+b'XXX')
            finally:q.close();out.close()
            counts[str(family)]=counts.get(str(family),0)+1;digest.update(struct.pack('<IIQQ',family,b,v,n)+s)
        assert counts=={'0':125,'1':250,'2':125,'3':250}
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<2<<20
    r=dict(status='PASS_WRAP_ORIGINAL_STRICT_GENERATOR_HOLD',scope='exact four original public simple_strtoxx bodies and macros with original deterministic constants, actual signed-wrap reference C and end/value callback. Existing HIA linked ordinary parsing provider actual end and value, with anonymous guarded fixed literal only. Strict original signed MIN negation generator failure explicitly retained. Not generic arbitrary format, actual system or kernel, stock KUnit not executed.',compiler_sha256=COMPILER_SHA,original_KUnit=base.KBLOB,original_constants_sha256=num,original_four_test_bodies_sha256=exact,original_four_function_sha256=pins,original_base_C_body_pins=base_pins,original_base_C_TU_sha256=base_tu,original_C_TU_sha256=tu,original_wrap_profiles=profiles,strict_original_generator_failure=strict,actual_native_calls=2*len(rows),actual_original_C_calls=len(rows)*3,original_rows_by_family=counts,graph=graph,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=peak,production_symbols_replaced=0,stock_KUnit='NOT_RUN',full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(len(rows),2*len(rows),3*len(rows),strict['diagnostic'],peak)
if __name__=='__main__':main()
