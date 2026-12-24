#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied scalar special_hex_number wrapper; no pointer formatting."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_printf_number_values_native_v1 as number
import linux_num_to_str_native_v1 as decimal
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_special_hex_values_v1.hepta'
def cbuild(d):
    number.cbuild(d);raw=locked(decimal.VSPRINTF,decimal.VSPRINTF_SHA,decimal.VSPRINTF_BLOB);a=raw.index('#define special_hex_spec');b=raw.index('static void move_right(',a);path=d/'original.c';path.write_text(path.read_text()+'\n'+raw[a:b]+'''\nuint64_t special_hex_value_wrap(char *out,uint64_t limit,uint64_t num,int size){return special_hex_number(out,out+limit,num,size)-out;}\n''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'special{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fwrapv','-fno-strict-aliasing',opt,*flags,str(path),'-o',str(so));lib=C.CDLL(str(so));f=lib.special_hex_value_wrap;f.argtypes=[P,U,U,C.c_int];f.restype=U;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(path.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();pins=json.loads((ROOT/'compatibility/native-linux-printf-number-values-v1-linux-source-lock.json').read_text())['native_modules'];rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))];rows += [dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins];provider=number.SRC.read_bytes();needle=b's_prefix:u64 = select(s_special,s_prefixlen,s_zero)';assert provider.count(needle)==1
    f,g=build_graph(comp,rows,d,8,4,{number.SRC.stem:provider.replace(needle,b's_prefix:u64 = const() {"value":0}')} if wrong else None);return f['native_linux_printf_special_hex_values_v1'],g

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;rng=random.Random(24122512);n=clip=zero=invalid=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c);f,g=hbuild(comp,h)
        def row(num,size,cap,raw_size):
            nonlocal n,clip,zero
            want=number.model(num,112,16,-1,2+2*size);out=WriteGuard(b'\x91'*cap,True);expected=want[:cap]+b'\x91'*max(0,cap-len(want));backing=max(cap,len(want))
            try:
                got=f(out.base if cap==0 else out.pointer,cap,num,raw_size&MASK);assert got==len(want);out.check(expected)
                for r in refs:
                    z=WriteGuard(b'\x91'*backing,False)
                    try:assert r(z.pointer,cap,num,size)==len(want);z.check(expected+b'\x91'*(backing-cap))
                    finally:z.close()
                n+=1;clip+=len(want)>cap;zero+=cap==0;stream.update(struct.pack('<Q',got)+expected)
            finally:out.close()
        for size in range(-16,33):
            for num in (0,1,0xf,0x10,0xabcdef,1<<63,MASK):
                for cap in (0,1,2,7,19,64):row(num,size,cap,(rng.getrandbits(32)<<32)|(size&0xffffffff))
        for size in (-32768,-32767,32766,32767):
            for cap in (0,1,64,65536):row(MASK,size,cap,size)
        for i in range(512):
            size=rng.randrange(-8,64);row(rng.getrandbits(64),size,rng.randrange(65),size)
        b=WriteGuard(b'\x91'*8,True)
        try:
            for size in (-32769,32768,0x7fffffff,0x80000000):assert f(b.base,8,1,size&MASK)==INVALID;b.check(b.data);invalid+=1
            assert f(b.base,65537,1,8)==INVALID;b.check(b.data);invalid+=1
        finally:b.close()
        m=d/'m';m.mkdir();mf,mr=hbuild(comp,m,True);b=WriteGuard(b'\x91'*8,True)
        try:assert mf(b.pointer,8,0xaf,1)==4;b.check(b'00af'+b'\x91'*4)
        finally:b.close()
        assert g['modules'][0]['object_sha256']==mr['modules'][0]['object_sha256']
    report=dict(status='PASS',scope='only ordinary supplied scalar special hex wrapper, no pointer formatting or real state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',source_sha256=sha(SRC.read_bytes()),compiler_sha256=COMPILER_SHA,original_locks={'lib/vsprintf.c':dict(sha256=decimal.VSPRINTF_SHA,git_blob=decimal.VSPRINTF_BLOB)},original_builds=creport,original_tu_sha256=csha,valid_rows=n,original_C_comparisons=3*n,clipped_rows=clip,zero_extent_rows=zero,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_number_provider_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,clip,zero,invalid)
if __name__=='__main__':main()
