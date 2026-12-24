#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure original printf spec flag and signed field-clamp values, no format dispatch."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,U,MASK
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_spec_values_v1.hepta'
def original():
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('#define SIGN\t');b=raw.index('static noinline_for_stack\nchar *number(',a);spec=raw[a:b];a=raw.index('#define SPEC_CHAR(');b=raw.index('\n}',raw.index('static void set_precision(',a))+2;return spec,raw[a:b]+'\n'
def cbuild(d,parts):
    spec,body=parts;p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#define __packed __attribute__((packed))
#define static_assert(x) _Static_assert(x,#x)
#define clamp(x,l,h) ((x)<(l)?(l):(x)>(h)?(h):(x))
#define WARN_ONCE(cond,...) ((void)(cond))
'''+spec+'\n'+body+'''
static struct printf_spec unpack(uint64_t x){struct printf_spec p={.flags=x&255,.base=(x>>8)&255,.precision=(short)(x>>16),.field_width=(int)(x>>32)};return p;}
static uint64_t pack(struct printf_spec p){return (uint64_t)p.flags|((uint64_t)p.base<<8)|((uint64_t)(uint16_t)p.precision<<16)|((uint64_t)(uint32_t)p.field_width<<32);}
uint64_t flag_wrap(uint64_t x){return spec_flag((unsigned char)x);}
uint64_t width_wrap(uint64_t x,uint64_t v){struct printf_spec p=unpack(x);set_field_width(&p,(int)v);return pack(p);}
uint64_t precision_wrap(uint64_t x,uint64_t v){struct printf_spec p=unpack(x);set_precision(&p,(int)v);return pack(p);}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.flag_wrap;w=lib.width_wrap;q=lib.precision_wrap;f.argtypes=[U];w.argtypes=q.argtypes=[U,U];f.restype=w.restype=q.restype=U;refs.append((f,w,q));reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))];needle=b'max:u64 = const() {"value":32767}';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,3,0,{SRC.stem:src.replace(needle,b'max:u64 = const() {"value":32766}')} if wrong else None)
    return (f['native_linux_printf_spec_flag_v1'],f['native_linux_printf_set_field_width_v1'],f['native_linux_printf_set_precision_v1']),g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    parts=original();counts=dict(flag=0,width=0,precision=0);digest=hashlib.sha256();rng=random.Random(24122617)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,parts);f,g=hbuild(comp,h)
        for x in range(256):
            for raw in (x,x|0xfedc123456700000):
                want={32:8,35:64,43:4,45:2,48:16}.get(x,0);got=f[0](raw);assert got==want and all(r[0](raw)==want for r in refs);counts['flag']+=1;digest.update(struct.pack('<Q',got))
        def field(op,spec,v):
            x=C.c_int32(v&0xffffffff).value
            if op==1:clamped=max(-8388607,min(8388607,x));want=(spec&0xffffffff)|((clamped&0xffffffff)<<32);key='width'
            else:clamped=max(0,min(32767,x));want=(spec&0xffffffff0000ffff)|(clamped<<16);key='precision'
            got=f[op](spec,v&MASK);assert got==want and all(r[op](spec,v&MASK)==want for r in refs),(op,spec,v,got,want);counts[key]+=1;digest.update(struct.pack('<Q',got))
        for op in (1,2):
            for base in (-2147483648,-8388608,-8388607,-32768,-1,0,1,32767,32768,8388607,8388608,2147483647):
                for delta in range(-2,3):
                    for spec in (0,MASK,0x123456789abcdef0):field(op,spec,base+delta)
            for i in range(12000):field(op,rng.getrandbits(64),rng.getrandbits(64))
        for x in range(65536):field(2,rng.getrandbits(64),x|0xffffffff00000000)
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);assert f[2](0,32767)==32767<<16 and mf[2](0,32767)==32766<<16
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',scope='pure supplied format flag lookup and packed field width/precision clamping; original warning/log side effects omitted; no dynamic parser, actual formatting or pointer operations',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_excerpt_sha256=sha('\n'.join(parts).encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_C_builds=creport,graph=g,counts=counts,valid_rows=sum(counts.values()),original_C_comparisons=3*sum(counts.values()),compiled_wrong_precision_negative=mr['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,renderer_existing_65536_resource_cap_unchanged=True,production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
