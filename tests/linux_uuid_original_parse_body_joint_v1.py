#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original four public synthetic UUID/GUID parse bodies and typed ordinary same-ELF value graph."""
from linux_string_native_v1 import C,P,U,MASK,Guard,ROOT,COMPILER_SHA,sha,run,extract,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import link
import linux_uuid_parse_native_v1 as base
import linux_uuid_early_stop_values_native_v1 as early
import argparse,hashlib,json,re,struct,tempfile,shutil,os
from pathlib import Path
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v25.json'
REF=ROOT/'tests/linux_reference/uuid_early_stop_locked/uuid_parse_kunit_selected.c'
def cbuild(d,ex):
    assert REF.read_text()==ex
    base.cbuild(d)
    p=d/'original.c';s=p.read_text();old=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    # The existing original parse C adapter is unchanged; exact original memcmp is used
    # by the original inline equality in this new fixture, not host libc.
    s=s.replace('#include <linux/uuid.h>','#define memcmp original_memcmp\n#define __visible\n#include <linux/uuid.h>',1)
    mem=extract(old,'memcmp');s+='\n'+mem+'''
#include <assert.h>
struct kunit{unsigned count;};
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define KUNIT_EXPECT_EQ(t,a,b) do{assert((a)==(b));(t)->count++;}while(0)
#define KUNIT_EXPECT_TRUE(t,a) do{assert(a);(t)->count++;}while(0)
'''+ex+'''
uint64_t execute(unsigned i){struct kunit t={0};
 switch(i){case 0:uuid_test_guid_valid(&t);break;case 1:uuid_test_uuid_valid(&t);break;case 2:uuid_test_guid_invalid(&t);break;case 3:uuid_test_uuid_invalid(&t);break;default:__builtin_trap();}return t.count;}
void original_expected(unsigned i,unsigned char*le,unsigned char*be){assert(i<3);memcpy(le,test_uuid_test_data[i].le.b,16);memcpy(be,test_uuid_test_data[i].be.b,16);}
'''
    p.write_text(s)
    refs=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('body'+str(len(refs))+'.so');flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*flags,'-I'+str(d),'-I'+str(base.BASE/'include'),'-I'+str(base.CTYPE_BASE/'include'),str(p),str(base.TABLE),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.execute;f.argtypes=[C.c_uint];f.restype=U;g=lib.original_expected;g.argtypes=[C.c_uint,P,P];g.restype=None
        assert [f(i) for i in range(4)]==[6,6,3,3];refs.append(g)
    return refs,sha(p.read_bytes()),sha(mem.encode())
def hbuild(comp,d,wrong=False):
    r=json.loads(INV.read_text());pins={x['module']:x for x in r['selected_modules']};sym={s:x['module'] for x in r['selected_modules'] for s in x['exports']}
    need=['native_linux_uuid_init_fields_values_v1','native_linux_uuid_parse_early_stop_v1','native_linux_guid_parse_early_stop_v1','native_linux_uuid_opaque16_equal_v1']
    names={sym[s] for s in need}
    while True:
        n=len(names);names|={sym[x] for m in list(names) for x in pins[m]['imports']}
        if len(names)==n:break
    rows=[dict(pins[m],source=(ROOT/'src'/(m+'.hepta')).read_bytes()) for m in sorted(names)]
    name='linux_uuid_init_fields_values_v1';src=next(x['source'] for x in rows if x['module']==name);needle=b'flip0:u64 = select(first,three_m,one_m)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,38,8,{name:src.replace(needle,b'flip0:u64 = select(first,one_m,three_m)')} if wrong else None)
    return [f[n] for n in need],g
def bind(so):
    lib=C.CDLL(str(so));f=lib.native_linux_uuid_init_fields_values_v1;u=lib.native_linux_uuid_parse_early_stop_v1;g=lib.native_linux_guid_parse_early_stop_v1;e=lib.native_linux_uuid_opaque16_equal_v1
    f.argtypes=[P,U,P,U,U];u.argtypes=g.argtypes=e.argtypes=[P,U,P,U]
    for x in (f,u,g,e):x.restype=U
    return f,u,g,e
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    valid,invalid,ex,cases=early.original(a.linux);assert REF.read_text()==ex
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for n in ('c','h','m'):(d/n).mkdir()
        refs,tu,mem=cbuild(d/'c',ex)
        fs,g=hbuild(a.compiler,d/'h');objs=[d/'h'/(r['module']+'.o') for r in g['modules']]
        rv=link(d/'h',objs[::-1],'reverse.so');f2=bind(rv)
        expected=[]
        for i,(text,le,be) in enumerate(valid):
            for r in refs:
                x=WriteGuard(b'X'*16,True);y=WriteGuard(b'Y'*16,False)
                try:r(i,x.pointer,y.pointer);x.check(le);y.check(be)
                finally:x.close();y.close()
            expected.append((text,le,be))
        profiles=[]
        for order,funcs in [('forward',fs),('reverse',f2)]:
            init,u,gd,equal=funcs;digest=hashlib.sha256();calls=0
            for i,(text,le,be) in enumerate(expected):
                # This is the original fixed published synthetic field tuple; no actual identity.
                fields=le
                for mode,parser,want in [(0,gd,le),(1,u,be)]:
                    q=Guard(text,bool(i&1));input0=Guard(fields,not bool(i&1));x=WriteGuard(b'X'*16,True);y=WriteGuard(b'Y'*16,False)
                    try:
                        assert init(x.pointer,16,input0.pointer,16,mode)==0;x.check(want)
                        assert parser(q.pointer,len(text),y.pointer,16)==0;y.check(want)
                        assert equal(x.pointer,16,y.pointer,16)==1;calls+=3;digest.update(want)
                    finally:q.close();input0.close();x.close();y.close()
            for text in invalid:
                for parser in (gd,u):
                    q=Guard(text,True);out=WriteGuard(b'X'*16,True)
                    try:assert parser(q.pointer,len(text),out.pointer,16)==((-22)&MASK);out.check(out.data);calls+=1;digest.update(text)
                    finally:q.close();out.close()
            assert calls==24
            profiles.append(dict(order=order,actual_native_calls=calls,valid_init_parse_equal_chains=6,invalid_original_rows=6,result_stream_sha256=digest.hexdigest()))
        assert profiles[0]['result_stream_sha256']==profiles[1]['result_stream_sha256']
        wrong,mg=hbuild(a.compiler,d/'m',True);text,le,be=expected[0];q=Guard(text,True);inp=Guard(le,True);x=WriteGuard(b'X'*16,True);y=WriteGuard(b'Y'*16,True)
        try:
            assert wrong[0](x.pointer,16,inp.pointer,16,1)==0;x.check(bytes([le[1],le[0],le[3],le[2],le[7],le[6],le[5],le[4]])+le[8:])
            assert wrong[1](q.pointer,len(text),y.pointer,16)==0;y.check(be);assert wrong[3](x.pointer,16,y.pointer,16)==0
        finally:q.close();inp.close();x.close();y.close()
        peak=sum(p.stat().st_blocks*512 for p in d.rglob('*'));assert peak<2<<20
    r=dict(status='PASS',scope='Actual original first four public synthetic parse KUnit bodies executed in local C assertion shim only, original fixed three anonymous field tuples and three malformed literals. Existing HIA same-ELF typed providers init, early parse, opaque equality, host coordinates calls, no new native export/general formatting or actual identifiers. Four upstream random generation bodies explicitly NOT_RUN, no kernel/stock KUnit.',original_whole_test_blob=early.KUNIT_BLOB,original_retained_excerpt_sha256=sha(ex.encode()),original_C_TU_sha256=tu,original_memcmp_body_sha256=mem,original_case_names=cases[:4],random_cases_not_run=cases[4:],original_C_profiles=3,actual_original_assertions=54,actual_original_parse_calls=36,actual_original_equal_calls=18,graph=g,actual_link_orders=profiles,compiled_wrong_init_same_graph=mg['linked_sha256'],temporary_allocated_bytes=peak,stock_KUnit='NOT_RUN',full_linux='HOLD',production_symbols_replaced=0)
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(profiles,peak)
if __name__=='__main__':main()
