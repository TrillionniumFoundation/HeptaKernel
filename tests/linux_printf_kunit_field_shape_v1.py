#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit ordinary numeric/string field descriptor projections of original printf tests."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV
import linux_printf_number_values_native_v1 as num
import linux_printf_string_values_native_v1 as string
import argparse,json,hashlib,struct,tempfile,shutil,os,re
from pathlib import Path
assert __debug__
KUNIT_BLOB='eccf041ebd56816355b804395a3d02f20639c539';KUNIT_SHA='10f3e1edfe0acf1c8f6824a5363d06d8ebc470bb6461e210b62cc3adff820cf9'
NAMES=('linux_printf_number_values_v1','linux_printf_string_widen_link_v2','linux_printf_widen_values_v1','linux_string_move_v1','linux_string_v1','linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/printf_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;t=raw.decode();parts=[];expected={}
    for op in ('test_number','test_string'):
        a=t.index(op+'(struct kunit *kunittest)');b=t.index('\n}',a)+2;part=t[a:b];parts.append(part);expected[op]=[(x.encode(),y) for x,y in re.findall(r'\btest\("([^"]*)", "([^"]*)",',part)]
    assert len(expected['test_number'])==7 and len(expected['test_string'])==9
    return expected,'\n\n'.join(parts)+'\n'
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    expected,ex=original(a.linux);stream=hashlib.sha256();counts=dict(number_fields=0,string_fields=0,number_test_literals=0,string_test_literals=0)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);h=d/'h';nc=d/'number';sc=d/'string';h.mkdir();nc.mkdir();sc.mkdir();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];f,g=build_graph(comp,[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins],h,15,6);nr,nrep,nsha=num.cbuild(nc);sr,srep,ssha=string.cbuild(sc)
        def n(value,flags=1,base=10,precision=-1,width=-1):
            value&=MASK;spec=num.spec(flags,base,precision,width);want=num.model(value,flags,base,precision,width);b=WriteGuard(b'\x91'*64,True);expected_bytes=want+b'\x91'*(64-len(want))
            try:
                rc=f['native_linux_printf_number_values_v1'](b.pointer,64,value,spec);assert rc==len(want);b.check(expected_bytes)
                for ref in nr:
                    z=WriteGuard(b'\x91'*64,True)
                    try:assert ref(z.pointer,64,value,spec)==rc;z.check(expected_bytes)
                    finally:z.close()
                counts['number_fields']+=1;return want
            finally:b.close()
        def s(data,flags=0,precision=-1,width=-1):
            raw=data.encode()+b'\0';spec=string.spec(flags,precision,width);want=string.model(raw,flags,precision,width);a0=Guard(raw,True);b=WriteGuard(b'\x91'*64,True);expected_bytes=want+b'\x91'*(64-len(want))
            try:
                rc=f['native_linux_printf_string_nocheck_values_v1'](b.pointer,64,a0.pointer,len(raw),spec);assert rc==len(want);b.check(expected_bytes)
                for ref in sr:
                    z=WriteGuard(b'\x91'*64,True)
                    try:assert ref(z.pointer,64,a0.pointer,spec)==rc;z.check(expected_bytes)
                    finally:z.close()
                counts['string_fields']+=1;return want
            finally:a0.close();b.close()
        # Explicit review of original literal field specs, not a dynamic printf decoder.
        number_rows=[
          ('%#-12x',n(0x1234abcd,98,16,-1,12)),
          ('%#12x',n(0x1234abcd,96,16,-1,12)),
          ('%d|%03d|%3d|%+d|% d|%+d|% d',b'|'.join([n(0),n(1,17,10,-1,3),n(12,1,10,-1,3),n(123,5),n(1234,9),n(-123,5),n(-1234,9)])),
          ('%hhu|%hhu|%hhu|%hhu|%hhu',b'|'.join(n(C.c_uint8(x).value,0) for x in (0,1,257,128,-1))),
          ('%hhd|%hhd|%hhd|%hhd|%hhd',b'|'.join(n(C.c_int8(x).value) for x in (0,1,257,128,-1))),
          ('%ho%ho%#ho',n(C.c_uint16(1037).value,0,8)+n(C.c_uint16(5282).value,0,8)+n(C.c_uint16(-11627).value,64,8)),
          ('%.2d|%.1d|%.0d|%.*d|%1.0d',b'|'.join([n(0,1,10,2),n(0,1,10,1),n(0,1,10,0),n(0,1,10,0),n(0,1,10,0,1)]))]
        string_rows=[
          ('%s%.0s',s('')+s('123',0,0)),
          ('%s|%.3s|%.*s',b'|'.join([s('ABCD'),s('abcdef',0,3),s('123456',0,3)])),
          ('%-3s|%3s|%-*s|%*s|%*s',b'|'.join([s('1',2,-1,3),s('2',0,-1,3),s('3',2,-1,3),s('4',0,-1,3),s('5',2,-1,3)])),
          ('%-10.4s',s('123456',2,4,10)),
          ('%10.4s',s('123456',0,4,10)),
          ('%4.*s',s('123456',0,0,4)),
          ('%.s',s('123456',0,-1)),
          ('%.s|%.0s|%.*s',b'|'.join([s('a',0,-1),s('b',0,0),s('c',0,0)])),
          ('%-3.s|%-3.0s|%-3.*s',b'|'.join([s('a',2,-1,3),s('b',2,0,3),s('c',2,0,3)]))]
        for op,rows in (('test_number',number_rows),('test_string',string_rows)):
            assert len(rows)==len(expected[op])
            for (fmt,out),(want,sourcefmt) in zip(rows,expected[op]):
                assert fmt==sourcefmt and out==want,(op,fmt,out,want);counts['number_test_literals' if op=='test_number' else 'string_test_literals']+=1;stream.update(fmt.encode()+b'\0'+out+b'\0')
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS',scope='ordinary explicit number/string field descriptors derived from original literal printf test cases; original helper C/native and expected concatenated bytes, no dynamic format parser, full printf/varargs or actual KUnit',linux_revision=REV,original_kunit_git_blob=KUNIT_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_excerpt_sha256=sha(ex.encode()),compiler_sha256=COMPILER_SHA,original_number_tu_sha256=nsha,original_string_tu_sha256=ssha,original_C_builds=dict(number=nrep,string=srep),graph=g,counts=counts,original_C_comparisons=3*(counts['number_fields']+counts['string_fields']),result_stream_sha256=stream.hexdigest(),temporary_allocated_bytes=allocated,candidate_sources_changed=0,format_parser_HOLD=True,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
