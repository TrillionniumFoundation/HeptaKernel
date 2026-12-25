#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary supplied literal bytes to ASCII hex with explicit separator/width."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
import linux_hex_native_v1 as hex_src
import linux_uuid_literal_ascii_values_native_v1 as uuid_fmt
import linux_printf_kunit_field_shape_v1 as shapes
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_hex_literal_ascii_values_v1.hepta'
REF=ROOT/'tests/linux_reference/hex_literal_ascii_locked'
def original(linux):
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('#define SIGN\t');b=raw.index('static noinline_for_stack\nchar *number(',a);spec=raw[a:b]
    a=raw.index('char *hex_string(');b=raw.index('if (spec.field_width == 0)',a);c=raw.index('\n\n\tif (check_pointer',b);zero=raw[b:c];d=raw.index('if (spec.field_width > 0)',c);e=raw.index('\n}',d);loop=raw[d:e];assert loop.rstrip().endswith('return buf;')
    h=locked(hex_src.ORIGINAL,hex_src.ORIGINAL_SHA,hex_src.ORIGINAL_BLOB);table=re.search(r'^const char hex_asc\[\] = ".*?";',h,re.M).group();locked(hex_src.HEADER,hex_src.HEADER_SHA,hex_src.HEADER_BLOB)
    k=run('git','-C',str(linux),'show',REV+':lib/tests/printf_kunit.c');assert sha(k)==shapes.KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==shapes.KUNIT_BLOB
    t=k.decode();parts=[]
    for name in ('hex_string','uuid'):
        a=t.index('static void\n'+name+'(');b=t.index('\n}',a)+2;parts.append(t[a:b]+'\n')
    return spec,zero,loop,table,parts
def cbuild(d,spec,zero,loop,table):
    shim=d/'linux';shim.mkdir();(shim/'types.h').write_text('#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n#define __must_check\n')
    p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <linux/hex.h>
#define __packed __attribute__((packed))
#define static_assert(x) _Static_assert(x,#x)
#define min(a,b) ((a)<(b)?(a):(b))
'''+spec+'\n'+table+'''
static char *original_loop(char *buf,char *end,const u8 *addr,int32_t width,unsigned mode){
    struct printf_spec spec={.field_width=width};
    int i,len=1;char separator=(mode==0)?' ':(mode==1)?':':(mode==2)?'-':0;
    '''+zero+'\n'+loop+'''
}
uint64_t original(char *out,uint64_t cap,const u8 *in,uint32_t width,unsigned mode){return original_loop(out,out+cap,in,(int32_t)width,mode)-out;}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(hex_src.BASE/'include'),*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.original;f.argtypes=[P,U,P,C.c_uint32,C.c_uint32];f.restype=U;refs.append(f);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v16.json').read_text());pin=next(r for r in inv['selected_modules'] if r['module']=='linux_hex_nibble_pack_v1');rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(pin,source=(ROOT/'src'/(pin['module']+'.hepta')).read_bytes())]
    u=next(r for r in inv['selected_modules'] if r['module']=='linux_uuid_literal_ascii_values_v1');rows.append(dict(u,source=(ROOT/'src'/(u['module']+'.hepta')).read_bytes()))
    needle=b'colon:u64 = const() {"value":58}';assert src.count(needle)==1
    return build_graph(comp,rows,d,6,4,{SRC.stem:src.replace(needle,b'colon:u64 = const() {"value":63}')} if wrong else None)
def model(data,width,mode,cap):
    if width>0xffffffff or not 0<=mode<=3 or len(data)>65536 or not 0<=cap<=65536:return None
    w=C.c_int32(width).value
    if not w:return 0,b'',0,0
    n=1 if w<0 else min(w,64);sep=(b' ',b':',b'-',b'')[mode];stride=2+len(sep);logical=n*stride-len(sep);visible=min(logical,cap);needed=(visible+stride-1)//stride
    if len(data)<needed:return None
    known=sep.join(bytes([x]).hex().encode() for x in data[:needed])
    if needed<n and needed:known+=sep
    expected=known[:visible];assert len(expected)==visible
    return logical,expected,needed,n
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    spec,zero,loop,table,parts=original(a.linux)
    if a.author_reference:
        REF.mkdir(parents=True,exist_ok=True);(REF/'width_zero.c').write_text(zero);(REF/'visible_hex_loop.c').write_text(loop);(REF/'hex_string_kunit.c').write_text(parts[0]);(REF/'uuid_kunit.c').write_text(parts[1])
    assert (REF/'width_zero.c').read_text()==zero and (REF/'visible_hex_loop.c').read_text()==loop and (REF/'hex_string_kunit.c').read_text()==parts[0] and (REF/'uuid_kunit.c').read_text()==parts[1]
    count=invalid=clipped=short_view=no_access=0;digest=hashlib.sha256();rng=random.Random(24122651)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';u=d/'uuid-c';h=d/'h';m=d/'wrong'
        for x in (c,u,h,m):x.mkdir()
        refs,creport,csha=cbuild(c,spec,zero,loop,table);ur,ureport,usha=uuid_fmt.cbuild(u,*uuid_fmt.original());f,g=hbuild(comp,h);hexfn=f['native_linux_hex_literal_ascii_values_v1']
        def row(data,width,mode,cap,end=True):
            nonlocal count,invalid,clipped,short_view,no_access
            width=width&MASK;want=model(data,width,mode,cap);a0=Guard(data,end);out=WriteGuard(b'\xa5'*cap,not end);pi=a0.pointer if data else a0.base
            try:
                got=hexfn(out.pointer if cap else out.base,cap,pi,len(data),width,mode)
                if want is None:assert got==INVALID,(data[:8],width,mode,cap,got);out.check(out.data);invalid+=1;return None
                logical,expected,needed,n=want;assert got==logical
                # Actual input can be shorter than logical length only when exact
                # original clipped loop never accesses the missing bytes.
                whole=expected+b'\xa5'*(cap-len(expected));out.check(whole)
                backing=max(cap,logical)
                for ref in refs:
                    z=WriteGuard(b'\xa5'*backing,not end)
                    try:assert ref(z.pointer if backing else z.base,cap,pi,width,mode)==logical;z.check(whole+b'\xa5'*(backing-cap))
                    finally:z.close()
                count+=1;clipped+=cap<logical;short_view+=len(data)<n;no_access+=needed==0;digest.update(struct.pack('<Q',logical)+expected);return expected
            finally:a0.close();out.close()
        for w in (-2147483648,-5,-1,0,1,2,3,63,64,65,2147483647):
            for mode in range(4):
                for cap in (0,1,2,3,4,7,16,63,64,127,128,189,190,191,192,256):
                    for size in (0,1,2,3,16,63,64,65):
                        row(bytes((j*17+5)&255 for j in range(size)),w&0xffffffff,mode,cap,bool(size&1))
        for i in range(2000):
            n=i%70;row(rng.randbytes(n),rng.choice([0xffffffff,0,i%80]),i%4,rng.randrange(200),bool(i&1))
        for width,mode,cap,data in ((1,4,8,b'A'),(0,4,0,b''),(1,0,65537,b'A'),(0,0,37,b'a'*65537),(1<<32,0,2,b'A')):
            row(data,width,mode,cap)
        # Exact upstream literal value expectations, without executing pointer dispatch.
        shape_hex=re.findall(r'test\("([^"]+)"',parts[0]);assert len(shape_hex)==2 and shape_hex[0]==shape_hex[1]
        assert '{0xc0, 0xff, 0xee}' in parts[0]
        for want in shape_hex:
            got=b'|'.join(row(bytes([0xc0,0xff,0xee]),3,mode,16) for mode in range(4));assert got==want.encode()
        shape_uuid=re.findall(r'test\("([^"]+)"',parts[1]);assert len(shape_uuid)==4 and '0x0, 0x1, 0x2, 0x3' in parts[1]
        data=bytes(range(16));a0=Guard(data,True)
        try:
            for mode,want in enumerate(shape_uuid):
                expected=want.encode()+b'\0';z=WriteGuard(b'\xa5'*40,True)
                try:
                    assert f['native_linux_uuid_literal_ascii_values_v1'](z.pointer,40,a0.pointer,16,mode)==36;z.check(expected+b'\xa5'*3);assert expected==uuid_fmt.model(data,mode)
                    for r in ur:
                        o=WriteGuard(b'\xa5'*40,True)
                        try:assert r(o.pointer,a0.pointer,mode)==36;o.check(expected+b'\xa5'*3)
                        finally:o.close()
                finally:z.close()
        finally:a0.close()
        mf,mg=hbuild(comp,m,True);a0=Guard(b'\xc0\xff',True);out=WriteGuard(b'X'*5,True)
        try:assert mf['native_linux_hex_literal_ascii_values_v1'](out.pointer,5,a0.pointer,2,2,1)==5;out.check(b'c0?ff');assert model(a0.data,2,1,5)[1]==b'c0:ff'
        finally:a0.close();out.close()
        assert mg['modules'][1:]==g['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',initial_host_compile_failure='host C shim omitted bool for unrelated original hex.h declaration; added stdbool.h, no changed original loop; full replay',scope='ordinary supplied anonymous byte span to ASCII lowercase hex with explicit numeric delimiter and signed32 width bit encoding; original width0/default1/clamp64 and clipped source-access footprint only, original pointer check/format switch/actual resources/logs/complete printf HOLD; two upstream hex and four UUID literal projected values, not pointer dispatch or stock KUnit',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_width_zero_sha256=sha(zero.encode()),original_loop_sha256=sha(loop.encode()),original_KUnit_source_sha256=shapes.KUNIT_SHA,original_KUnit_git_blob=shapes.KUNIT_BLOB,original_hex_KUnit_excerpt_sha256=sha(parts[0].encode()),original_uuid_KUnit_excerpt_sha256=sha(parts[1].encode()),compiler_sha256=COMPILER_SHA,original_C_builds=creport,original_TU_sha256=csha,original_UUID_C_builds=ureport,original_UUID_TU_sha256=usha,graph=g,valid_hex_rows=count,original_hex_C_comparisons=3*count,adapter_no_write_refusals=invalid,clipped_rows=clipped,valid_short_actual_source_view_rows=short_view,no_source_access_rows=no_access,original_hex_literal_value_projections=2,original_uuid_literal_value_projections=4,original_uuid_C_comparisons=12,compiled_wrong_delimiter_negative=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,clipped,short_view,no_access,allocated)
if __name__=='__main__':main()
