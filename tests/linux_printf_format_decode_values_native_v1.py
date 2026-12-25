#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded ordinary literal token descriptors: no varargs, pointer formats or actual output."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
import linux_printf_kunit_field_shape_v1 as shapes
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_format_decode_values_v1.hepta'
EX=ROOT/'tests/linux_reference/printf_format_decode_locked/format_decode_selected.c'
def original():
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB)
    a=raw.index('#define SIGN\t');b=raw.index('static noinline_for_stack\nchar *number(',a);spec=raw[a:b]
    a=raw.index('static inline int skip_atoi(');b=raw.index('\n}',a)+2;digit=raw[a:b]
    a=raw.index('struct fmt {');b=raw.index('\n}',raw.index('struct fmt format_decode(',a))+2
    return '\n\n'.join((spec,digit,raw[a:b]))+'\n'
def cbuild(d,body):
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB);shim=d/'linux';shim.mkdir();(shim/'compiler.h').write_text('');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <linux/ctype.h>
typedef uint8_t u8;
#define __packed __attribute__((packed))
#define static_assert(x) _Static_assert(x,#x)
#define clamp(x,l,h) ((x)<(l)?(l):(x)>(h)?(h):(x))
#define WARN_ONCE(cond,...) ((void)(cond))
#define unlikely(x) (x)
#define noinline_for_stack __attribute__((noinline))
'''+body+'''
static struct printf_spec unpack(uint64_t x){struct printf_spec p={.flags=x&255,.base=(x>>8)&255,.precision=(short)(x>>16),.field_width=(int)(x>>32)};return p;}
static uint64_t pack(struct printf_spec p){return (uint64_t)p.flags|((uint64_t)p.base<<8)|((uint64_t)(uint16_t)p.precision<<16)|((uint64_t)(uint32_t)p.field_width<<32);}
void original(uint64_t *out,const char *in,uint64_t offset,uint64_t ss,uint64_t specraw){struct printf_spec p=unpack(specraw);struct fmt f={.str=in+offset,.state=ss&255,.size=(ss>>8)&255};f=format_decode(f,&p);out[0]=(uint64_t)(f.str-in)|((uint64_t)f.state<<32)|((uint64_t)f.size<<40);out[1]=pack(p);}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin','-fwrapv',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(BASE/'include'),*flags,str(p),str(TABLE),'-o',str(so));lib=C.CDLL(str(so));fn=lib.original;fn.argtypes=[P,P,U,U,U];fn.restype=None;refs.append(fn);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,wrapv=True,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v13.json').read_text());names=('linux_string_cstr_v1','linux_ctype_v1','linux_unaligned_fixed_v1')
    pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in names]
    for n in ('printf-spec-values','printf-skip-atoi-values'):
        l=json.loads((ROOT/f'compatibility/native-linux-{n}-v1-linux-source-lock.json').read_text())
        pins.append(l['native_modules'][0])
    rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'sixteen:u64 = const() {"value":16}';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,47,12,{SRC.stem:src.replace(needle,b'sixteen:u64 = const() {"value":8}')} if wrong else None);return f,g
def fields(spec):
    return spec&255,(spec>>8)&255,C.c_int16(spec>>16).value,C.c_int32(spec>>32).value
def pack(flags,base,prec,width):
    return flags|(base<<8)|((prec&65535)<<16)|((width&0xffffffff)<<32)
def model(data,x,ss,spec):
    end=data.find(b'\0');state=ss&255;size=ss>>8
    if len(data)>65536 or end<0 or x>end or ss>65535 or state not in (0,1,2,3,4,5,7):return None
    flags,base,prec,width=fields(spec)
    def result(s,z=size):return x|(s<<32)|(z<<40),pack(flags,base,prec,width)
    def digits():
        nonlocal x
        v=0
        while 48<=data[x]<=57:v=(v*10+data[x]-48)&0xffffffff;x+=1
        return C.c_int32(v).value
    def supported_tail(pos,width_star):
        if width_star and data[pos]==46:
            pos+=1
            if data[pos]==42:pos+=1
            else:
                while 48<=data[pos]<=57:pos+=1
        q=data[pos]
        if q in b'hHlLzt':
            pos+=1
            if q in b'hl' and data[pos]==q:pos+=1
        return data[pos] in b'cs%diuoxX'
    if state==2:
        if not -8388607<=width<=8388607:return None
        if width<0:width=-width;flags|=2
    elif state==3:
        prec=max(0,prec)
    else:
        start=x
        while data[x] not in (0,37):x+=1
        if x!=start or not data[x]:return result(0)
        x+=1;flags=0
        while data[x] in b' #+-0':
            flags|={32:8,35:64,43:4,45:2,48:16}[data[x]];x+=1
        width=-1
        if 48<=data[x]<=57:width=max(-8388607,min(8388607,digits()))
        elif data[x]==42:
            x+=1;return result(2) if supported_tail(x,True) else None
    if state!=3:
        prec=-1
        if data[x]==46:
            x+=1
            if 48<=data[x]<=57:prec=max(0,min(32767,digits()))
            elif data[x]==42:
                x+=1;return result(3) if supported_tail(x,False) else None
    base=10;size=4
    q=data[x]
    if q in b'hHlLzt':
        size={104:2,72:1,108:8,76:8,122:8,116:8}[q];x+=1
        if q in b'hl' and data[x]==q:
            size=1 if q==104 else 8;x+=1
    t=data[x];x+=1
    if t not in b'cs%diuoxX':return None
    if t in b'di':flags|=1
    if t==120:flags|=32
    if t==111:base=8
    if t in b'xX':base=16
    return result({99:4,115:5,37:7}.get(t,1),size)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-excerpt',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    body=original()
    if a.author_excerpt:EX.parent.mkdir(parents=True,exist_ok=True);EX.write_text(body)
    assert EX.read_text()==body
    expected,_=shapes.original(a.linux);count=invalid=stars=0;digest=hashlib.sha256();rng=random.Random(24122631);literal_steps=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,body);f,g=hbuild(comp,h);decode=f['native_linux_printf_format_decode_values_v1']
        def row(data,x,ss,spec,outlen=24):
            nonlocal count,invalid
            want=model(data,x,ss,spec) if 16<=outlen<=65536 else None
            b=Guard(data,True);out=WriteGuard(b'\xa5'*outlen,True)
            try:
                rc=decode(out.pointer if outlen else out.base,outlen,b.pointer if data else b.base,len(data),x|(ss<<32),spec)
                if want is None:
                    assert rc==INVALID,(data[:30],x,ss,spec,rc);out.check(b'\xa5'*outlen);invalid+=1;return None
                assert rc==0,(data[:30],x,ss,spec,rc,want)
                expected_bytes=struct.pack('<QQ',*want);out.check(expected_bytes+b'\xa5'*(outlen-16))
                for r in refs:
                    words=(U*2)();r(words,b.pointer,x,ss,spec);assert tuple(words)==want,(data[:30],x,ss,spec,tuple(words),want)
                count+=1;digest.update(expected_bytes);return want
            finally:b.close();out.close()
        def walk(fmt,vals):
            nonlocal stars
            data=fmt.encode()+b'\0';x=ss=spec=0;steps=0;viter=iter(vals)
            while x<len(data)-1:
                first,spec=row(data,x,ss,spec);nextx=first&0xffffffff;state=(first>>32)&255;size=first>>40
                assert nextx>x
                x=nextx;ss=state|(size<<8);steps+=1
                if state in (2,3):
                    val=next(viter);flags,base,prec,width=fields(spec)
                    if state==2:
                        want=pack(flags,base,prec,max(-8388607,min(8388607,val)));spec=f['native_linux_printf_set_field_width_v1'](spec,val&MASK)
                    else:
                        want=pack(flags,base,max(0,min(32767,val)),width);spec=f['native_linux_printf_set_precision_v1'](spec,val&MASK)
                    assert spec==want;stars+=1
            assert next(viter,None) is None
            return steps
        for k,rows in expected.items():
            for i,(_,fmt) in enumerate(rows):
                vals=({6:[0]} if k=='test_number' else {1:[3],2:[3,3,-3],5:[-5],7:[0],8:[0]}).get(i,[])
                literal_steps+=walk(fmt,vals)
        for fmt in ('100%%','xxx%cyyy','plain literal','%%','%hhd','%Hc','%llX','%Lx','%zu','%td','%h%','%.s','%#0+ -10.4i','%9999999999.99999999999d','%8388608.32768u'):
            walk(fmt,[])
        for i in range(5000):
            flags=''.join(rng.choice(' #+-0') for _ in range(i%9));width=rng.choice(['','1','3','8388607','8388608','2147483648','4294967296','9999999999','*'])
            prec=rng.choice(['','.','.0','.1','.32767','.32768','.2147483648','.9999999999','.*'])
            qual=rng.choice(['','h','hh','H','l','ll','L','z','t']);conv=rng.choice('cs%diuoxX')
            vals=([rng.choice([-8388608,-3,0,3,8388608])] if width=='*' else [])+([rng.choice([-5,0,32767,32768])] if prec=='.*' else [])
            walk('%'+flags+width+prec+qual+conv,vals)
        for off in range(6):
            for state in (0,1,4,5,7):
                row(b'ab%dx\0',off,state|0xf100,0x87654321abcdef01)
        for data in (b'',b'a',b'%d',b'%\0',b'%p\0',b'%n\0',b'%q\0',b'%hh\0',b'%h\xff\0',b'%pX\0',b'%*p\0',b'%*.*p\0',b'%.*p\0',b'%*hlx\0',b'%*.32q\0',b'%*.\0',b'%.*\0',b'a'*65536+b'\0'):
            row(data,0,0,0)
        for x,ss,spec in ((3,0,0),(0,6,0),(0,8,0),(0,65536,0),(1,2,0x8000000000000000),(1,2,0x7fffffff00000000)):row(b'%d\0',x,ss,spec)
        for n in (0,15,65537):row(b'%d\0',0,0,0,n)
        row(b'a'*65535+b'\0',0,0,0,16)
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);z=Guard(b'%x\0',True);o=WriteGuard(b'\xa5'*16,True)
        try:
            assert mf['native_linux_printf_format_decode_values_v1'](o.pointer,16,z.pointer,3,0,0)==0
            wrong=struct.unpack('<QQ',C.string_at(o.pointer,16));assert wrong[0]==model(b'%x\0',0,0,0)[0] and fields(wrong[1])[1]==8 and fields(model(b'%x\0',0,0,0)[1])[1]==16;o.check(struct.pack('<QQ',*wrong))
        finally:z.close();o.close()
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS_ORDINARY_LITERAL_TOKEN_WRAP_PROFILE',prior_local_failures=['assembler rejected duplicate SSA, unencodable seven-register exported ABI and blank lines; corrected by unique variables, packed state/offset and line grammar','first complete differential reached compiled wrong-base check but guard teardown rejected changed mutant destination because check() was not called; corrected helper check and replayed whole corpus'],scope='LP64 copied ordinary literal format token descriptor and explicit supplied star continuation; no varargs actual rendering pointer formats/logs; unknown and p reject adapter only, including malformed or unsupported complete star-token suffix before interim descriptor; no original unsupported-token parity',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_excerpt_sha256=sha(body.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_wrap_C_builds=creport,original_strict_overflow_failure_prior='native-linux-printf-skip-atoi-values-v1-20261224',graph=g,valid_rows=count,original_C_comparisons=3*count,adapter_no_write_refusals=invalid,explicit_star_continuations=stars,original_literal_field_shapes=16,original_literal_steps=literal_steps,compiled_wrong_base_negative=mr['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,stars,literal_steps,allocated)
if __name__=='__main__':main()
