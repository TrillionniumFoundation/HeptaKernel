#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary explicit scalar character width/clip; no varargs or real printf/output."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
import linux_printf_format_decode_values_native_v1 as fmt
import linux_printf_kunit_field_shape_v1 as shapes
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_char_value_v1.hepta'
REF=ROOT/'tests/linux_reference/printf_char_value_locked'
NAMES=('linux_printf_format_decode_values_v1','linux_string_cstr_v1','linux_ctype_v1','linux_unaligned_fixed_v1','linux_printf_spec_values_v1','linux_printf_skip_atoi_values_v1','linux_string_write_v1')
def original(linux):
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('#define SIGN\t');b=raw.index('static noinline_for_stack\nchar *number(',a);spec=raw[a:b]
    a=raw.index('case FORMAT_STATE_CHAR: {',raw.index('while (*fmt.str) {'));b=raw.index('\n\t\tcase FORMAT_STATE_STR:',a)
    char=raw[a:b];a=raw.index('case FORMAT_STATE_PERCENT_CHAR:',b);b=raw.index('\n\t\tdefault:',a);percent=raw[a:b]
    k=run('git','-C',str(linux),'show',REV+':lib/tests/printf_kunit.c');assert sha(k)==shapes.KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==shapes.KUNIT_BLOB
    t=k.decode();a=t.index('static void\ntest_basic(');b=t.index('\n}',a)+2;basic=t[a:b]+'\n'
    return spec,char,percent,basic
def cbuild(d,spec,char,percent):
    # Only the scalar acquisition is substituted. Pointer arithmetic runs in
    # an original-C backing object big enough for the full logical result.
    a=char.index('char c;');b=char.rindex('continue;');body=char[a:b].replace('c = (unsigned char) va_arg(args, int);','c = (unsigned char) supplied;')
    assert 'va_arg' not in body
    a=percent.index('if (str < end)');b=percent.index('continue;');pct=percent[a:b]
    p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#define __packed __attribute__((packed))
#define static_assert(x) _Static_assert(x,#x)
'''+spec+'''
uint64_t original_char(char *buf,uint64_t cap,uint64_t supplied,uint64_t packed){
 char *str=buf,*end=buf+cap;
 struct printf_spec spec={.flags=packed&255,.base=(packed>>8)&255,.precision=(short)(packed>>16),.field_width=(int)(packed>>32)};
 '''+body+'''
 return str-buf;
}
uint64_t original_percent(char *buf,uint64_t cap){char *str=buf,*end=buf+cap;
 '''+pct+'''
 return str-buf;
}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));ch=lib.original_char;pct=lib.original_percent;ch.argtypes=[P,U,U,U];pct.argtypes=[P,U];ch.restype=pct.restype=U;refs.append((ch,pct));reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,linked=False,wrong=False):
    src=SRC.read_bytes();rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))];needle=b'charpos:u64 = select(left,zero_s,last)';assert src.count(needle)==1
    if linked:
        inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v16.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];rows.extend(dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins)
    return build_graph(comp,rows,d,53 if linked else 1,12 if linked else 0,{SRC.stem:src.replace(needle,b'charpos:u64 = select(left,last,zero_s)')} if wrong else None)
def model(raw,spec):
    flags,base,prec,width=fmt.fields(spec)
    if not -65536<=width<=65536:return None
    pads=b' '*max(0,width-1);val=bytes([raw&255]);return val+pads if flags&2 else pads+val
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    spec,char,percent,basic=original(a.linux)
    if a.author_reference:
        REF.mkdir(parents=True,exist_ok=True);(REF/'char_case.c').write_text(char);(REF/'percent_case.c').write_text(percent);(REF/'test_basic.c').write_text(basic)
    assert (REF/'char_case.c').read_text()==char and (REF/'percent_case.c').read_text()==percent and (REF/'test_basic.c').read_text()==basic
    count=invalid=clipped=0;digest=hashlib.sha256();rng=random.Random(24122647)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';m=d/'m';ch=d/'graph';dc=d/'decode-c';stages={}
        def measure(stage):
            n=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert n<500000,(stage,n);assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000;stages[stage]=n
        for x in (c,h,m,ch,dc):x.mkdir()
        refs,creport,csha=cbuild(c,spec,char,percent);fn,g=hbuild(comp,h);f=fn['native_linux_printf_char_value_v1']
        def row(raw,packed,cap,end=True):
            nonlocal count,invalid,clipped
            want=model(raw,packed) if cap<=65536 else None;out=WriteGuard(b'\xa5'*cap,end)
            try:
                rc=f(out.pointer if cap else out.base,cap,raw&MASK,packed)
                if want is None:assert rc==INVALID;out.check(out.data);invalid+=1;return
                assert rc==len(want);expected=want[:cap]+b'\xa5'*max(0,cap-len(want));out.check(expected)
                backing=max(len(want),cap)
                for ref,_ in refs:
                    z=WriteGuard(b'\xa5'*backing,not end)
                    try:assert ref(z.pointer,cap,raw&MASK,packed)==rc;z.check(expected+b'\xa5'*(backing-cap))
                    finally:z.close()
                count+=1;clipped+=cap<len(want);digest.update(struct.pack('<Q',rc)+expected)
            finally:out.close()
        for x in range(256):
            for flags in (0,2,16,18,255):
                for width in (-2,-1,0,1,2,17):
                    row(x|0xfedc123456700000,fmt.pack(flags,0,-1,width),x%20,end=bool(x&1))
        for i in range(1024):row(rng.getrandbits(64),fmt.pack(rng.randrange(256),rng.randrange(256),rng.randrange(-5,30),rng.randrange(-5,50)),rng.randrange(65),bool(i&1))
        for width in (-65536,65535,65536):
            for flags in (0,2):
                for cap in (0,1,65535,65536):row(0,fmt.pack(flags,10,0,width),cap)
        for width,cap in ((-65537,6),(65537,6),(-2147483648,4),(2147483647,4),(1,65537)):row(1,fmt.pack(0,0,-1,width),cap)
        mf,mg=hbuild(comp,m,wrong=True);out=WriteGuard(b'X'*4,True)
        try:assert mf['native_linux_printf_char_value_v1'](out.pointer,4,65,fmt.pack(0,0,-1,4))==4;out.check(b'A   ');assert model(65,fmt.pack(0,0,-1,4))==b'   A'
        finally:out.close()
        measure('standalone_and_mutant');shutil.rmtree(c);shutil.rmtree(h);shutil.rmtree(m)
        assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(1<<20)
        # Test-only link of actual ordinary token/char and previously verified fixed byte copy/fill.
        funcs,gg=hbuild(comp,ch,linked=True);measure('actual_linked_graph');shutil.rmtree(ch);dr,drep,dsha=fmt.cbuild(dc,fmt.original());measure('original_decode_C');basic_tokens=0;basic_cases=0
        for literal,raw,expected in ((b'',None,b''),(b'100%%',None,b'100%'),(b'xxx%cyyy',37,b'xxx%yyy'),(b'xxx%cyyy',0,b'xxx\0yyy')):
            text=literal+b'\0';inp=Guard(text,True);pos=ss=specraw=0;result=bytearray()
            try:
                while pos<len(literal):
                    ds=WriteGuard(b'X'*16,True)
                    try:
                        assert funcs['native_linux_printf_format_decode_values_v1'](ds.pointer,16,inp.pointer,len(text),pos|(ss<<32),specraw)==0;token,new=struct.unpack('<QQ',C.string_at(ds.pointer,16));ds.check(struct.pack('<QQ',token,new));assert (token,new)==fmt.model(text,pos,ss,specraw)
                        for r in dr:
                            z=(U*2)();r(z,inp.pointer,pos,ss,specraw);assert tuple(z)==(token,new)
                    finally:ds.close()
                    nx=token&0xffffffff;state=(token>>32)&255;sz=token>>40;assert nx>pos
                    if state==0:
                        piece=text[pos:nx];a0=Guard(piece,True);out=WriteGuard(b'X'*len(piece),True)
                        try:assert funcs['native_linux_memcpy_v1'](out.pointer,len(piece),a0.pointer,len(piece),len(piece))==0;out.check(piece);result+=piece
                        finally:a0.close();out.close()
                    elif state==4:
                        assert raw is not None;out=WriteGuard(b'X',True)
                        try:
                            assert funcs['native_linux_printf_char_value_v1'](out.pointer,1,raw,new)==1;piece=bytes([raw]);out.check(piece);result+=piece
                            for r,_ in refs:
                                z=WriteGuard(b'X',True)
                                try:assert r(z.pointer,1,raw,new)==1;z.check(piece)
                                finally:z.close()
                        finally:out.close()
                    elif state==7:
                        out=WriteGuard(b'X',True)
                        try:
                            assert funcs['native_linux_memset_v1'](out.pointer,1,37,1)==0;out.check(b'%');result+=b'%'
                            for _,r in refs:
                                z=WriteGuard(b'X',True)
                                try:assert r(z.pointer,1)==1;z.check(b'%')
                                finally:z.close()
                        finally:out.close()
                    else:raise AssertionError(state)
                    pos=nx;ss=state|(sz<<8);specraw=new;basic_tokens+=1
            finally:inp.close()
            assert result==expected;basic_cases+=1;digest.update(result)
        measure('completion');allocated=max(stages.values());assert allocated<500000
    report=dict(status='PASS',scope='ordinary supplied scalar char width and logical clipping; exact case fragments with explicit scalar acquisition replacing va_arg; test-only ordinary basic literal/token/char/percent composition, no varargs/generic printf, real logs or actual pointers',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_case_sha256=sha(char.encode()),original_percent_sha256=sha(percent.encode()),original_KUnit_sha256=shapes.KUNIT_SHA,original_KUnit_blob=shapes.KUNIT_BLOB,original_basic_excerpt_sha256=sha(basic.encode()),compiler_sha256=COMPILER_SHA,original_C_builds=creport,original_TU_sha256=csha,original_decode_C_builds=drep,original_decode_TU_sha256=dsha,native_graph=g,linked_basic_graph=gg,valid_rows=count,standalone_original_C_comparisons=3*count,clipped_rows=clipped,adapter_no_write_refusals=invalid,original_basic_literal_cases=basic_cases,original_basic_token_rows=basic_tokens,compiled_wrong_padding_negative=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,stage_allocated_bytes=stages,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,clipped,basic_cases,basic_tokens,allocated)
if __name__=='__main__':main()
