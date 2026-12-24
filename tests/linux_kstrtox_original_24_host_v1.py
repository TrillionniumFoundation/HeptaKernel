#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact 24 public original numeric test bodies, existing pinned HIA provider graph."""
from linux_string_native_v1 import C,P,U,MASK,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_scanf_numeric_literal_values_native_v1 as base
import linux_kstrto_narrow_native_v1 as narrow
import linux_kstrto_alias_lp64_native_v1 as alias
import linux_kstrtodec64_native_v1 as decimal
import argparse,hashlib,json,re,struct,tempfile,shutil,os
from pathlib import Path
REF=ROOT/'tests/linux_reference/kstrto32_locked/lib/test-kstrtox.c'
RSHA='44205c2f6425abd66efe8f05354e2f5d6c9515722a97b10436d930b007a1b8ab';RBLOB='9255234752db0314ee34d730788636e79792ddb1'
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v22.json'
TYPES=[('kstrtoull','unsigned long long',8),('kstrtoll','long long',8),('kstrtou64','u64',8),('kstrtos64','s64',8),('kstrtou32','u32',4),('kstrtos32','s32',4),('kstrtou16','u16',2),('kstrtos16','s16',2),('kstrtou8','u8',1),('kstrtos8','s8',1),('kstrtoudec64','u64',8),('kstrtodec64','s64',8)]
def build(d):
    kt=locked(REF,RSHA,RBLOB);ks=locked(base.token.KSTR,base.token.KSTR_SHA,base.token.KSTR_BLOB);kh=locked(base.token.KSTR_H,base.token.KSTR_H_SHA,base.token.KSTR_H_BLOB)
    ph=locked(alias.HEADER,alias.HEADER_SHA,alias.HEADER_BLOB);pow=locked(decimal.POW,decimal.POW_SHA,decimal.POW_BLOB)
    defs=[]
    for text,signature in [(pow,'u64 int_pow('),(ks,'const char *_parse_integer_fixup_radix('),(ks,'unsigned int _parse_integer_limit('),(ks,'static int _kstrtoull('),(ks,'int kstrtoull('),(ks,'int kstrtoll('),(ks,'int kstrtouint('),(ks,'int kstrtoint('),(ks,'int kstrtou16('),(ks,'int kstrtos16('),(ks,'int kstrtou8('),(ks,'int kstrtos8('),(ks,'static int _kstrtoudec64('),(ks,'int kstrtoudec64('),(ks,'int kstrtodec64('),*((ph,'static inline int __must_check '+n+'(') for n in ('kstrtou64','kstrtos64','kstrtou32','kstrtos32'))]:
        defs.append(base.function(text,signature))
    ov=re.search(r'^#define KSTRTOX_OVERFLOW\s+[^\n]+',kh,re.M).group(0)
    macro=[re.search(r'^#define _parse_integer'+str(i)+r'\(.*?\n[^\n]+',kh,re.M).group(0) for i in range(3)]
    start=kt.index('#define for_each_test');end=kt.index('static int __init test_kstrtox_init(');bodies=kt[start:end]
    order=re.findall(r'^\s*(test_kstrto\w+)\(\);',kt[end:],re.M);assert len(order)==24 and len(set(order))==24
    p=d/'original.c'
    code='''#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <limits.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <linux/ctype.h>
typedef unsigned long long u64;typedef long long s64;typedef uint32_t u32;typedef int32_t s32;typedef uint16_t u16;typedef int16_t s16;typedef uint8_t u8;typedef int8_t s8;
#define unlikely(x) (x)
#define __must_check
#define check_mul_overflow(a,b,r) __builtin_mul_overflow((a),(b),(r))
#define check_add_overflow(a,b,r) __builtin_add_overflow((a),(b),(r))
'''+ov+'\n'+'\n'.join(macro)+'''
#define PARSE_SEL(_1,_2,_3,_4,_5,NAME,...) NAME
#define _parse_integer(...) PARSE_SEL(__VA_ARGS__,_parse_integer2,_parse_integer1,_parse_integer0)(__VA_ARGS__)
'''+ '\n'.join(defs)+'''
#define __init
#define __initconst
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define WARN(c,...) do {if(c)abort();} while(0)
typedef void(*observer)(unsigned,const char*,unsigned,int,const unsigned char*,unsigned);
static observer observe;static unsigned rows;
#define TRACE(T,fn,id) static int traced_##fn(const char*s,unsigned b,T*out){T local;memset(&local,0x91,sizeof(local));int rc=fn(s,b,&local);if(rc==0)*out=local;else{const unsigned char*p=(const unsigned char*)&local;for(unsigned j=0;j<sizeof(T);j++)assert(p[j]==0x91);}rows++;observe(id,s,b,rc,(const unsigned char*)&local,sizeof(local));return rc;}
'''
    for i,(name,typ,n) in enumerate(TYPES):code+=f'TRACE({typ},{name},{i})\n'
    for name,_,_ in TYPES:code+=f'#define {name} traced_{name}\n'
    code+=bodies+'\nunsigned execute(observer o){observe=o;rows=0;\n'+'\n'.join(n+'();' for n in order)+'\nreturn rows;}\n'
    p.write_text(code)
    shim=d/'linux';shim.mkdir();(shim/'compiler.h').write_text('/* no annotations */\n');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    outputs=[];profiles=[]
    cbtype=C.CFUNCTYPE(None,C.c_uint,C.c_char_p,C.c_uint,C.c_int,P,C.c_uint)
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('ref'+str(len(outputs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(base.helpers.CTYPE_BASE/'include'),str(p),str(base.helpers.TABLE),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.execute;f.argtypes=[cbtype];f.restype=C.c_uint;rows=[]
        def cb(id,s,b,rc,p,n):rows.append((int(id),s+b'\0',int(b),int(rc),C.string_at(p,n)))
        callback=cbtype(cb);assert f(callback)==len(rows)
        outputs.append(rows);profiles.append(dict(optimization=opt,signed_char=sign,ubsan=ub,original_body_calls=len(rows)))
    assert outputs[0]==outputs[1]==outputs[2]
    return outputs[0],profiles,sha(p.read_bytes()),[sha(x.encode()) for x in defs],sha(bodies.encode()),order
def hbuild(comp,d):
    pins={r['module']:r for r in json.loads(INV.read_text())['selected_modules']};sym={s:r['module'] for r in pins.values() for s in r['exports']}
    names={sym['native_linux_'+n+'_v1'] for n,_,_ in TYPES}
    while True:
        n=len(names);names|={sym[x] for m in list(names) for x in pins[m]['imports']}
        if len(names)==n:break
    rows=[dict(pins[m],source=(ROOT/'src'/(m+'.hepta')).read_bytes()) for m in sorted(names)]
    f,g=build_graph(comp,rows,d,sum(len(r['exports']) for r in rows),sum(len(r['recorded_relocations']) for r in rows))
    return f,g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    counts={};digest=hashlib.sha256();exact_adapter_refusal=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'c').mkdir();(d/'h').mkdir()
        rows,profiles,tu,defs,body,order=build(d/'c');fns,graph=hbuild(a.compiler,d/'h')
        q=Guard(b'0\0',True);x=WriteGuard(b'\x91'*11,True)
        try:
            assert fns['native_linux_kstrtoull_v1'](q.pointer,2,10,x.pointer,11)==((-22)&MASK);x.check(x.data);exact_adapter_refusal=1
        finally:q.close();x.close()
        for i,(id,s,b,rc,value) in enumerate(rows):
            name,_,width=TYPES[id];assert len(value)==width
            f=fns['native_linux_'+name+'_v1'];x=WriteGuard(b'\x91'*width,True)
            try:
                if name in narrow.OPS:
                    q=Guard(struct.pack('<Q',b)+s,bool(i&1));scratch=WriteGuard(b'Y'*8,not bool(i&1))
                    try:
                        r,w,ww=narrow.model(name,s,b,x.data,scratch.data)
                        assert r==(rc&MASK) and w==value,(name,s,b,rc,r,w,value)
                        assert f(q.pointer,len(q.data),x.pointer,len(x.data),scratch.pointer,8)==r
                        x.check(w);scratch.check(ww)
                    finally:q.close();scratch.close()
                else:
                    q=Guard(s,bool(i&1))
                    try:assert f(q.pointer,len(s),b,x.pointer,len(x.data))==(rc&MASK),(name,s,b,rc);x.check(value)
                    finally:q.close()
                key=name+(' ok' if rc==0 else ' fail');counts[key]=counts.get(key,0)+1
                digest.update(name.encode()+b'\0'+s+struct.pack('<Ii',b,rc)+value)
            finally:x.close()
        assert len(counts)==24
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<2<<20
    r=dict(status='PASS',scope='Actual exact 24 public original numeric test-kstrtox bodies including unsigned/signed 64/32/16/8 and scaled decimal. Original TEST_OK/TEST_FAIL macros executed in isolated C typed harness (no module_init, userptr/kernel/sysctl/config). Trace uses local poison to check exact failure no-write, actual original functions and existing HIA graph. Exact Linux type aliases on LP64 host only, no new native export or whole Linux/stock module claim.',fixed_main_source_commit='f4113c532949b4673af53295927d7eaf39285ca5',original_existing_whole_test_path=str(REF.relative_to(ROOT)),original_existing_whole_blob=RBLOB,original_existing_whole_sha256=RSHA,original_test_bodies_sha256=body,original_body_names=order,original_C_TU_sha256=tu,original_exact_C_function_sha256=defs,original_profiles=profiles,prior_main_source_audits=['tests/fixtures/linux_kstrto32_native_integration/kstrto32-original-source22-report.json (source interpreter)','tests/fixtures/linux_kstrto32_native_integration/kstrtoll-original-source19-report.json (source interpreter)','tests/fixtures/linux_kstrtoull_native_integration/qualified-native-summary.json (ordinary host qualification)'],compiler_sha256=COMPILER_SHA,graph=graph,initial_adapter_refusal='Initial kstrtoull original literal output comparison used 11-byte view; exact native output width requires 8. Real -EINVAL/no-write reproduced separately; initial test expected generic INVALID mistakenly, corrected to exact pinned -EINVAL contract. Corrected original-valued fixture to exact type width without changing provider or domain.',explicit_width_no_write_refusal=exact_adapter_refusal,actual_native_calls=len(rows),actual_original_C_calls=3*len(rows),counts=counts,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=peak,actual_stock_module='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(len(rows),3*len(rows),len(counts),peak)
if __name__=='__main__':main()
