#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pure supplied numeric width conversion and true ordinary number consumer."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_printf_number_values_native_v1 as num
import linux_num_to_str_native_v1 as decimal
from linux_printf_kunit_field_shape_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_convert_num_spec_v1.hepta'
def original():
    raw=locked(decimal.VSPRINTF,decimal.VSPRINTF_SHA,decimal.VSPRINTF_BLOB);a=raw.index('static unsigned long long convert_num_spec(');b=raw.index('\n}',a)+2;return raw[a:b]+'\n'
def cbuild(d,body):
    num.cbuild(d);p=d/'original.c';p.write_text(p.read_text()+'\n'+body+'''
uint64_t convert_wrap(uint64_t v,uint64_t size,uint64_t raw){
 struct printf_spec p={.flags=raw&255};
 return convert_num_spec((unsigned int)v,(int)size,p);
}
uint64_t narrow_number_wrap(char *out,uint64_t limit,uint64_t val,uint64_t size,uint64_t raw){
 struct printf_spec p={.flags=raw&255,.base=(raw>>8)&255,.precision=(short)(raw>>16),.field_width=(int)(raw>>32)};
 return number(out,out+limit,convert_num_spec((unsigned int)val,(int)size,p),p)-out;
}
''')
    refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'convert{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fwrapv','-fno-strict-aliasing',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));c=lib.convert_wrap;n=lib.narrow_number_wrap;c.argtypes=[U,U,U];n.argtypes=[P,U,U,U,U];c.restype=n.restype=U;refs.append((c,n));reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in ('linux_printf_number_values_v1','linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1')];rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];needle=b'result:u64 = select(exbit,enlarged,value)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,9,4,{SRC.stem:src.replace(needle,b'result:u64 = select(exbit,value,enlarged)')} if wrong else None);return f['native_linux_printf_convert_num_spec_v1'],f['native_linux_printf_narrow_number_values_v1'],g
def model(v,size,flags):
    mask=(1<<(size*8))-1;v&=mask
    return ((v-(1<<(size*8)))&MASK) if flags&1 and v&(1<<(size*8-1)) else v
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    body=original();count=narrow=invalid=0;digest=hashlib.sha256();rng=random.Random(24122604)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,body);f,n,g=hbuild(comp,h)
        def scalar(v,size,flags):
            nonlocal count
            want=model(v,size,flags);got=f(v&MASK,size,flags);assert got==want and all(r[0](v&MASK,size,flags)==want for r in refs);count+=1;digest.update(struct.pack('<Q',got))
        for size in (1,2):
            for value in range(1<<(size*8)):
                for flags in (0,1):scalar(value|0xfedc000000000000,size,flags)
        for i in range(4096):
            value=rng.getrandbits(64)
            for flags in (0,1,0xff):scalar(value,4,flags)
        def field(v,size,flags,base,precision=-1,width=-1):
            nonlocal narrow
            conv=model(v,size,flags);want=num.model(conv,flags,base,precision,width);spec=num.spec(flags,base,precision,width);b=WriteGuard(b'\x91'*64,True);expected=want+b'\x91'*(64-len(want))
            try:
                got=n(b.pointer,64,v&MASK,size,spec);assert got==len(want);b.check(expected)
                for _,r in refs:
                    z=WriteGuard(b'\x91'*64,True)
                    try:assert r(z.pointer,64,v&MASK,size,spec)==got;z.check(expected)
                    finally:z.close()
                narrow+=1;digest.update(struct.pack('<Q',got)+expected);return want
            finally:b.close()
        assert b'|'.join(field(v,1,0,10) for v in (0,1,257,128,-1))==b'0|1|1|128|255'
        assert b'|'.join(field(v,1,1,10) for v in (0,1,257,128,-1))==b'0|1|1|-128|-1'
        assert b''.join((field(1037,2,0,8),field(5282,2,0,8),field(-11627,2,64,8)))==b'2015122420151225'
        for i in range(1000):field(rng.getrandbits(64),(1,2,4)[i%3],rng.randrange(128),(8,10,16)[i%3],rng.randrange(-1,25),rng.randrange(-1,32))
        for sz in (0,3,5,8,0xffffffff,MASK):
            assert f(1,sz,1)==INVALID;b=WriteGuard(b'\x91'*8,True)
            try:assert n(b.base,8,1,sz,num.spec(1,10,-1,-1))==INVALID;b.check(b.data);invalid+=1
            finally:b.close()
        m=d/'wrong';m.mkdir();mf,mn,mr=hbuild(comp,m,True);assert mf(128,1,1)==128 and f(128,1,1)==((-128)&MASK);b=WriteGuard(b'\x91'*8,True)
        try:assert mn(b.pointer,8,128,1,num.spec(1,10,-1,-1))==3;b.check(b'128'+b'\x91'*5)
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS',scope='ordinary supplied integer convert_num_spec for 1,2,4 byte sizes and actual native number consumer; no varargs/format parser, kernel or pointer',linux_revision=REV,original_source_sha256=decimal.VSPRINTF_SHA,original_git_blob=decimal.VSPRINTF_BLOB,original_excerpt_sha256=sha(body.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_C_builds=creport,graph=g,scalar_rows=count,actual_narrow_number_rows=narrow,original_KUnit_narrow_fields=13,original_C_comparisons=3*(count+narrow),adapter_invalid_no_write=invalid,compiled_wrong_sign_negative=mr['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,initial_compiler_failures=2,initial_compiler_correction='distinct block-parameter identifiers; full subsequent source tests pass',original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,narrow,invalid,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
