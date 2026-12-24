#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned original number() pure supplied integer/flags only; not actual printf/log."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_num_to_str_native_v1 as decimal
import linux_hex_native_v1 as hexlib
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_number_values_v1.hepta'
def cbuild(d):
    decimal.cbuild(d);raw=locked(decimal.VSPRINTF,decimal.VSPRINTF_SHA,decimal.VSPRINTF_BLOB);hx=locked(hexlib.ORIGINAL,hexlib.ORIGINAL_SHA,hexlib.ORIGINAL_BLOB);a=raw.index('#define SIGN\t');b=raw.index('#define special_hex_spec',a);body=raw[a:b];table=re.search(r'^const char hex_asc_upper\[\] = "[^"]+";',hx,re.M).group();path=d/'original.c';path.write_text(path.read_text()+'''\n#include <stdbool.h>
#define __packed __attribute__((packed))
#define static_assert(x) _Static_assert(x,#x)
'''+table+'\n'+body+'''
uint64_t number_value_wrap(char* out,uint64_t limit,uint64_t num,uint64_t raw){
 struct printf_spec p={.flags=raw&255,.base=(raw>>8)&255,.precision=(short)(raw>>16),.field_width=(int)(raw>>32)};
 return number(out,out+limit,num,p)-out;
}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'num{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fwrapv','-fno-strict-aliasing',opt,*flags,str(path),'-o',str(so));lib=C.CDLL(str(so));f=lib.number_value_wrap;f.argtypes=[P,U,U,U];f.restype=U;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(path.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();data=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v4.json').read_text());pins={r['module']:r for r in data['selected_modules']};rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source)))]
    for n in ('linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1'):rows.append(dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()))
    hx=rows[2]['source'];needle=b'lower:u64 = const() {"value":87}';assert hx.count(needle)==1
    mut=None
    if wrong=='nibble':mut={'linux_hex_nibble_pack_v1':hx.replace(needle,b'lower:u64 = const() {"value":88}')}
    if wrong=='quotient':
        provider=rows[1]['source'];dneedle=b'  d:u64 = int.cast(divisor) {"mode":"wrap"}';assert provider.count(dneedle)==2;mut={'linux_div_u64_scalar_v1':provider.replace(dneedle,b'  d:u64 = const() {"value":11}',1)}
    return build_graph(comp,rows,d,7,3,mut)
def spec(flags,base,precision,width):return flags|(base<<8)|((precision&0xffff)<<16)|((width&0xffffffff)<<32)
def model(num,flags,base,prec,width):
    sign=b''
    if flags&1:
        signed=C.c_int64(num).value
        if signed<0:sign=b'-';num=-signed
        elif flags&4:sign=b'+'
        elif flags&8:sign=b' '
    pre=b''
    if flags&64:
        if base==16:pre=b'0x' if flags&32 else b'0X'
        elif base==8 and num:pre=b'0'
    text=(str(num) if base==10 else format(num,'o' if base==8 else 'x' if flags&32 else 'X')).encode();digits=b'0'*max(0,prec-len(text))+text;pad=max(0,width-len(sign)-len(pre)-len(digits))
    if flags&2:return sign+pre+digits+b' '*pad
    if flags&16:return sign+pre+b'0'*pad+digits
    return b' '*pad+sign+pre+digits
def corpus():
    rng=random.Random(24122510);nums=(0,1,7,8,9,10,15,16,0xafa,1<<63,(1<<63)-1,MASK)
    for flags in range(128):
        for base in (8,10,16):
            for j,n in enumerate(nums):
                for k in range(2):
                    prec=(-1,0,1,7,20,23)[(flags+j+k)%6];width=(-2,0,1,8,24,35)[(flags+2*j+k)%6];cap=(0,1,7,64)[(flags+j+k)%4];yield n,flags,base,prec,width,cap,bool(k),j%8
    for i in range(1600):yield rng.getrandbits(64),rng.randrange(128),(8,10,16)[i%3],rng.randrange(-2,30),rng.randrange(-2,50),rng.randrange(65),bool(i&1),i%8
    for base in (8,10,16):
        for width in (-65536,65536):
            for prec in (-32768,32767):
                for cap in (0,31,65536):yield MASK,64|32|16|1,base,prec,width,cap,True,0

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    n=clip=zero=invalid=0;counts={8:0,10:0,16:0};stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c);fs,g=hbuild(comp,h);f=fs['native_linux_printf_number_values_v1']
        for num,flags,base,prec,width,cap,end,pad in corpus():
            want=model(num,flags,base,prec,width);specword=spec(flags,base,prec,width);b=WriteGuard(b'\x91'*cap,end,pad);expected=want[:cap]+b'\x91'*max(0,cap-len(want));backing=max(cap,len(want));
            try:
                got=f(b.base if cap==0 else b.pointer,cap,num,specword);assert got==len(want),(num,flags,base,prec,width,cap,got,want[:32]);b.check(expected)
                for r in refs:
                    # Real C pointer arithmetic remains within a backing array even when end clips.
                    z=WriteGuard(b'\x91'*backing,end,pad)
                    try:assert r(z.pointer,cap,num,specword)==len(want);z.check(expected+b'\x91'*(backing-cap))
                    finally:z.close()
                n+=1;clip+=len(want)>cap;zero+=cap==0;counts[base]+=1;stream.update(struct.pack('<Q',got)+expected)
            finally:b.close()
        for flags,base,prec,width,cap in ((128,10,0,0,8),(0,2,0,0,8),(0,0,0,0,8),(0,10,0,65537,8),(0,10,0,-65537,8),(0,10,0,0,65537)):
            b=WriteGuard(b'\x91'*8,True)
            try:assert f(b.base,cap,0,spec(flags,base,prec,width))==INVALID;b.check(b.data);invalid+=1
            finally:b.close()
        m=d/'m';m.mkdir();mf,mr=hbuild(comp,m,'nibble');b=WriteGuard(b'\x91'*8,True)
        try:assert mf['native_linux_printf_number_values_v1'](b.pointer,8,0xaf,spec(32,16,0,0))==2;b.check(b'bg'+b'\x91'*6)
        finally:b.close()
        q=d/'q';q.mkdir();qf,qr=hbuild(comp,q,'quotient');b=WriteGuard(b'\x91'*8,True)
        try:assert qf['native_linux_printf_number_values_v1'](b.pointer,8,42,spec(0,10,0,0))==2;b.check(b'3C'+b'\x91'*6)
        finally:b.close()
        good={r['module']:r['object_sha256'] for r in g['modules']};assert [k for k,v in good.items() if v!={r['module']:r['object_sha256'] for r in mr['modules']}[k]]==['linux_hex_nibble_pack_v1'];assert [k for k,v in good.items() if v!={r['module']:r['object_sha256'] for r in qr['modules']}[k]]==['linux_div_u64_scalar_v1']
    report=dict(status='PASS',scope='ordinary supplied integer number() formatting profile only; no actual printf/kernel log/pointer or state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,source_sha256=sha(SRC.read_bytes()),original_locks={'lib/vsprintf.c':dict(sha256=decimal.VSPRINTF_SHA,git_blob=decimal.VSPRINTF_BLOB),'include/asm-generic/div64.h':dict(sha256=decimal.DIV_SHA,git_blob=decimal.DIV_BLOB),'lib/hexdump.c':dict(sha256=hexlib.ORIGINAL_SHA,git_blob=hexlib.ORIGINAL_BLOB)},original_builds=creport,original_tu_sha256=csha,valid_rows=n,original_C_comparisons=3*n,valid_rows_by_base=counts,clipped_rows=clip,zero_extent_no_access_rows=zero,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_nibble_negative=mr['linked_sha256'],compiled_wrong_quotient_negative=qr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,counts,clip,zero,invalid)
if __name__=='__main__':main()
