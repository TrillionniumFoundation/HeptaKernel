#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned original string_helpers KUnit escape/unescape operation shapes."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import locked
import linux_string_escape_native_v1 as esc
import linux_string_unescape_native_v1 as unesc
import linux_string_unescape_any_native_v1 as any_un
from linux_string_helpers_kunit_size_case_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,struct,tempfile,shutil,os
from pathlib import Path
assert __debug__
NAMES=('linux_string_escape_wrappers_hex_link_v3','linux_string_unescape_v1','linux_string_unescape_any_v1','linux_string_cstr_v1','linux_ctype_v1','linux_hex_digit_v1','linux_hex_nibble_pack_v1')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_helpers_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;t=raw.decode()
    a=t.index('struct test_string {');b=t.index('static void test_string_unescape(',a);arrays0=t[a:b]
    a=t.index('struct test_string_1 {');b=t.index('static const struct test_string strings_upper[]',a);arrays1=t[a:b]
    a=t.index('static const char *test_string_find_match(');b=t.index('\n}',a)+2;find=t[a:b]
    a=t.index('for (i = 0; i < ARRAY_SIZE(strings); i++)');b=t.index("in[p++] = '\\0';",a)+len("in[p++] = '\\0';");unloop=t[a:b]
    a=t.index('for (; s2->in; s2++)');b=t.index('\n\tq_real = string_escape_mem',a);esloop=t[a:b]
    return arrays0,arrays1,find,unloop,esloop
def fixture(d,parts):
    header=locked(unesc.HEADER,unesc.HEADER_SHA,unesc.HEADER_BLOB)
    a=header.index('#define UNESCAPE_SPACE');b=header.index('\n',header.index('#define UNESCAPE_ALL_MASK',a));flags=header[a:b]
    a=header.index('#define ESCAPE_SPACE');b=header.index('\n',header.index('#define ESCAPE_ALL_MASK',a));flags+='\n'+header[a:b]
    arrays0,arrays1,find,unloop,esloop=parts;p=d/'shape.c'
    p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define BIT(x) (1U << (x))
#define GENMASK(h,l) (((1U << ((h)+1))-1)&~((1U<<(l))-1))
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
'''+flags+'\n'+arrays0+arrays1+find+'''
unsigned build_unescape(unsigned flags,char *in,char *out_test,unsigned *expected_len){
  int i,p=0,q_test=0;
'''+unloop+'''
  *expected_len=q_test;return p;
}
unsigned build_escape(unsigned which,unsigned flags,char *in,char *out_test,unsigned *expected_len){
 const struct test_string_2 *s2=which?escape1:escape0;
 const char *esc=which?TEST_STRING_2_DICT_1:TEST_STRING_2_DICT_0;
 int p=0,q_test=0;
'''+esloop+'''
 *expected_len=q_test;return p;
}
const char *dictionary(void){return TEST_STRING_2_DICT_1;}
''')
    so=d/'shape.so';run('cc','-shared','-fPIC','-O2','-fno-builtin',str(p),'-o',str(so));lib=C.CDLL(str(so));lib.build_unescape.argtypes=[C.c_uint,P,P,P];lib.build_escape.argtypes=[C.c_uint,C.c_uint,P,P,P];lib.build_unescape.restype=lib.build_escape.restype=C.c_uint;lib.dictionary.restype=C.c_char_p
    return lib,sha(p.read_bytes()),sha(so.read_bytes())
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    parts=original(a.linux);digest=hashlib.sha256();counts=dict(escape_output=0,escape_overflow=0,unescape_disjoint=0,unescape_inplace_one_original_shape=0,unescape_inplace_additional_flags=0)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);dirs=[d/n for n in ('h','escape','unescape','any','shape')]
        for q in dirs:q.mkdir()
        h,e,u,an,s=dirs;inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==name) for name in NAMES];f,g=build_graph(comp,[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins],h,35,16);er,erep,esha=esc.cbuild(e);ur,urep,usha=unesc.cbuild(u);ar,arep,asha=any_un.cbuild(an);shape,ssha,sbin=fixture(s,parts)
        dictionary=shape.dictionary()+b'\0';assert dictionary==b'b\\ \t\r\xcf\0'
        ef=f['native_linux_string_escape_mem_v1'];uf=(f['native_linux_string_unescape_v1'],f['native_linux_string_unescape_inplace_v1']);af=(f['native_linux_string_unescape_any_v1'],f['native_linux_string_unescape_any_inplace_v1'])
        for which in (0,1):
            for flags in range(512):
                inputbuf=(C.c_char*256)();expectedbuf=(C.c_char*512)();q=C.c_uint();n=shape.build_escape(which,flags,inputbuf,expectedbuf,C.byref(q));assert n<=256 and q.value<=512;data=C.string_at(inputbuf,n);expected=C.string_at(expectedbuf,q.value);only=dictionary if which else None
                rc,want=esc.check(ef,er,data,b'\0'*512,flags,only,True,0);assert rc==q.value and want[:rc]==expected,(which,flags,data,expected,want[:rc]);counts['escape_output']+=1;digest.update(struct.pack('<III',which,flags,rc)+want)
                inp=Guard(data,True);cfg=Guard(esc.config(flags,only),True);di=Guard(only,True) if only is not None else None
                try:
                    actual=ef(0,0,inp.pointer,len(data),cfg.pointer,len(cfg.data));assert actual==q.value
                    assert all(ref(inp.pointer,len(data),None,0,flags,di.pointer if di else None)==q.value for ref in er);counts['escape_overflow']+=1;digest.update(struct.pack('<Q',actual))
                finally:inp.close();cfg.close()
                if di:di.close()
        for flags in range(16):
            inputbuf=(C.c_char*256)();expectedbuf=(C.c_char*256)();q=C.c_uint();n=shape.build_unescape(flags,inputbuf,expectedbuf,C.byref(q));assert 0<n<=256 and q.value<256;data=C.string_at(inputbuf,n);expected=C.string_at(expectedbuf,q.value)
            for ip in (False,True):
                old=(data+b'\0'*(256-n)) if ip else b'\0'*256;row=(old if ip else data,old,0 if ip else 256,flags,True,0,ip)
                rc,want=any_un.check(af,ar,*row) if flags==15 else unesc.check(uf,ur,*row)
                assert rc==q.value and want[:rc]==expected,(flags,ip,rc,q.value,want[:rc],expected);assert want[rc]==0
                count='unescape_disjoint' if not ip else 'unescape_inplace_one_original_shape' if flags==15 else 'unescape_inplace_additional_flags';counts[count]+=1;digest.update(struct.pack('<IIQ',flags,ip,rc)+want)
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<3*(1<<20)
    assert counts==dict(escape_output=1024,escape_overflow=1024,unescape_disjoint=16,unescape_inplace_one_original_shape=1,unescape_inplace_additional_flags=15)
    report=dict(status='PASS',scope='exact pinned original string_helpers escape/unescape input/expected array and loop host projection, all flags and deterministic exhaustive inplace incl one original random-slot shape, not stock KUnit',linux_revision=REV,original_kunit_git_blob=KUNIT_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_excerpt_sha256=sha('\n\n'.join(parts).encode()),expected_shape_tu_sha256=ssha,expected_shape_binary_sha256=sbin,compiler_sha256=COMPILER_SHA,original_c_tu_sha256=dict(escape=esha,unescape=usha,any=asha),original_C_builds=dict(escape=erep,unescape=urep,any=arep),graph=g,counts=counts,original_C_comparisons=3*sum(counts.values()),result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,candidate_sources_changed=0,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
