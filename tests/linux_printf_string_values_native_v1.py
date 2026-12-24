#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned string_nocheck() on disjoint supplied bytes; no pointer checks/log/output state."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run,extract
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_num_to_str_native_v1 as decimal
import linux_string_native_v1 as strings
import argparse,json,hashlib,struct,tempfile,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_string_values_v1.hepta'
def cbuild(d):
    raw=locked(decimal.VSPRINTF,decimal.VSPRINTF_SHA,decimal.VSPRINTF_BLOB);st=locked(strings.ORIGINAL,strings.ORIGINAL_SHA,strings.ORIGINAL_BLOB);a=raw.index('#define SIGN\t');b=raw.index('static noinline_for_stack\nchar *number(',a);spec=raw[a:b];a=raw.index('static void move_right(');body=raw[a:raw.index('static char *err_ptr(',a)];p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define __packed __attribute__((packed))
#define noinline_for_stack __attribute__((noinline))
#define static_assert(x) _Static_assert(x,#x)
#define likely(x) (x)
#define memmove original_memmove
#define memset original_memset
'''+extract(st,'memmove')+'\n'+extract(st,'memset')+'\n'+spec+'\n'+body+'''
uint64_t string_value_wrap(char *out,uint64_t cap,const char *s,uint64_t raw){struct printf_spec p={.flags=raw&255,.base=(raw>>8)&255,.precision=(short)(raw>>16),.field_width=(int)(raw>>32)};return string_nocheck(out,out+cap,s,p)-out;}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'ref{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.string_value_wrap;f.argtypes=[P,U,P,U];f.restype=U;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();p=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v4.json').read_text());provider=next(r for r in p['selected_modules'] if r['module']=='linux_string_v1');raw=(ROOT/'src/linux_string_v1.hepta').read_bytes();needle=b'equal:bool = compare.eq(byte,i_character)';assert raw.count(needle)==1
    rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(provider,source=raw)];return build_graph(comp,rows,d,5,1,{'linux_string_v1':raw.replace(needle,b'equal:bool = compare.ne(byte,i_character)')} if wrong else None)
def spec(flags,precision,width,base=0):return flags|(base<<8)|((precision&65535)<<16)|((width&0xffffffff)<<32)
def model(data,flags,prec,width):
    bounded=data if prec<0 else data[:prec];n=bounded.find(b'\0');s=bounded if n==-1 else bounded[:n];pads=b' '*max(0,width-len(s));return s+pads if flags&2 else pads+s
def corpus():
    rng=random.Random(24122511);samples=(b'\0',b'a\0',b'abc\0tail',b'\xff\x80\x01\0',b'abc',b'',b'\0ignored')
    for flags in range(256):
        for j,data in enumerate(samples):
            for k in range(4):
                prec=(-32768,-1,0,1,2,5,32767)[(flags+j+k)%7];width=(-1,0,1,4,8,32)[(flags+j+k)%6];cap=(0,1,2,4,16,64)[(flags+j+k)%6]
                if (prec<0 or prec>len(data)) and b'\0' not in data:continue
                yield data,flags,prec,width,cap,bool(k&1),j%8
    for i in range(1500):
        data=rng.randbytes(i%32)+b'\0';prec=rng.randrange(-2,40);yield data,rng.randrange(256),prec,rng.randrange(-8,64),rng.randrange(65),bool(i&1),i%8
    for n in (32767,65535):
        data=b'z'*n+b'\0'
        for flags in (0,2):
            for prec in (-32768,-1,32767):
                for cap in (0,64,65536):yield data,flags,prec,65536,cap,True,0

def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    n=clip=zero=neg=exact=invalid=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c);f,g=hbuild(comp,h);f=f['native_linux_printf_string_nocheck_values_v1']
        for data,flags,prec,width,cap,end,pad in corpus():
            want=model(data,flags,prec,width);packed=spec(flags,prec,width,flags);inp=Guard(data,end,pad);out=WriteGuard(b'\x91'*cap,not end,pad);expected=want[:cap]+b'\x91'*max(0,cap-len(want));backing=max(cap,len(want));ptr=inp.base if prec==0 else inp.pointer
            try:
                got=f(out.base if cap==0 else out.pointer,cap,ptr,len(data),packed);assert got==len(want),(data[:20],flags,prec,width,cap,got,len(want));out.check(expected)
                for r in refs:
                    z=WriteGuard(b'\x91'*backing,end,pad)
                    try:assert r(z.pointer,cap,ptr,packed)==len(want);z.check(expected+b'\x91'*(backing-cap))
                    finally:z.close()
                n+=1;clip+=len(want)>cap;zero+=prec==0;neg+=prec<0;exact+=prec>=0 and prec==len(data) and b'\0' not in data;stream.update(struct.pack('<Q',got)+expected)
            finally:inp.close();out.close()
        for data,prec,width,extent in ((b'abc',-1,0,8),(b'abc',4,0,8),(b'',1,0,8),(b'\0',1,65537,8),(b'\0',1,-65537,8),(b'\0',1,0,65537)):
            inp=Guard(data,True);out=WriteGuard(b'\x91'*8,True)
            try:assert f(out.base,extent,inp.pointer,len(data),spec(0,prec,width))==INVALID;out.check(out.data);invalid+=1
            finally:inp.close();out.close()
        md=d/'wrong';md.mkdir();mf,mr=hbuild(comp,md,True);inp=Guard(b'abc\0',True);out=WriteGuard(b'\x91'*8,True)
        try:assert mf['native_linux_printf_string_nocheck_values_v1'](out.pointer,8,inp.pointer,4,spec(0,4,5))==5;out.check(b' '*5+b'\x91'*3)
        finally:inp.close();out.close()
        assert g['modules'][0]['object_sha256']==mr['modules'][0]['object_sha256']
    report=dict(status='PASS',scope='only ordinary disjoint supplied bytes string_nocheck with width precision; no check_pointer/err_ptr/general printf/kernel log/state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',source_sha256=sha(SRC.read_bytes()),compiler_sha256=COMPILER_SHA,original_locks={'lib/vsprintf.c':dict(sha256=decimal.VSPRINTF_SHA,git_blob=decimal.VSPRINTF_BLOB),'lib/string.c':dict(sha256=strings.ORIGINAL_SHA,git_blob=strings.ORIGINAL_BLOB)},original_builds=creport,original_tu_sha256=csha,valid_rows=n,original_C_comparisons=3*n,clipped_rows=clip,precision_zero_input_noaccess_rows=zero,negative_precision_rows=neg,exact_extent_nonnull_rows=exact,adapter_no_write_refusals=invalid,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_shared_strnlen_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(n,3*n,clip,zero,neg,exact,invalid)
if __name__=='__main__':main()
