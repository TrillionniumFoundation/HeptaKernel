#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied u32 display only, no actual format pointer or device codes."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB,extract
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
import linux_printf_number_values_native_v1 as num
import linux_printf_kunit_field_shape_v1 as shapes
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,re,sys
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_fourcc_literal_ascii_values_v1.hepta'
REF=ROOT/'tests/linux_reference/fourcc_literal_ascii_locked'
NAMES=('linux_ctype_v1','linux_printf_special_hex_values_v1','linux_printf_number_values_v1','linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1')
SWAB=dict(repository='TrillionniumFoundation/HeptaKernel',commit='8a4b1d624da44475c6c1139461a8f76d9f40c4cb',path='src/linux_scalar_byte_swap_values_v1.hepta',git_blob='44a86d718f84bcd6fb7a581d1ce442be233f2a98',source_sha256='094717a205171bb28def01aeefe402616a781fe4dd00b96e69c2eea5b8624779',object_sha256='75f9384d2283ad29056ec07b41976cd7fa34f213cae29fef46492b61b4986b14',receipt='docs/evidence/native-linux-scalar-byte-swap-values-v1.json',receipt_git_blob='9d5eeafcffa8e7a453686edc7010cc0128cc84d8',receipt_sha256='1f8b0b207db64ec56e5ec5b5f1a3d856dcf9cefe977a1af5aec1e7c4256e5d42')
SWAB_HEADER=ROOT/'tests/linux_reference/unaligned_locked/include/uapi/linux/swab.h'
SWAB_HEADER_SHA='ff86981a34dd0092b9ac98549e133f725eef9e6021e0ddf98759e7fe2575207a';SWAB_HEADER_BLOB='01717181339eb0fb5128668ca13f38205c03fa28'
def original(linux):
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('char *fourcc_string(');b=raw.index('val = pixel_fmt ? swab32',a);e=raw.index('\n\n\treturn string(',b);body=raw[b:e];assert body.rstrip().endswith("*p = '\\0';")
    a=raw.index('#define special_hex_spec');b=raw.index('static void move_right(',a);special=raw[a:b]
    swab=locked(SWAB_HEADER,SWAB_HEADER_SHA,SWAB_HEADER_BLOB);a=swab.index('#define ___constant_swab32');b=swab.index('#define ___constant_swab64',a);macro=swab[a:b]
    string=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB);a=string.index('char *strcpy(');b=string.index('\n}',a)+2;copy=string[a:b]+'\n'+extract(string,'strlen')
    k=run('git','-C',str(linux),'show',REV+':lib/tests/printf_kunit.c');assert sha(k)==shapes.KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==shapes.KUNIT_BLOB
    t=k.decode();a=t.index('static void fourcc_pointer(struct');b=t.index('\n}',a)+2;case=t[a:b]+'\n';return body,special,macro,copy,case
def cbuild(d,body,special,macro,copy):
    num.cbuild(d);locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB);shim=d/'linux';shim.mkdir();(shim/'compiler.h').write_text('');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    p=d/'original.c';p.write_text(p.read_text()+'''
#include <stddef.h>
#include <linux/ctype.h>
typedef uint32_t u32;
typedef uint32_t __u32;
#define BIT(n) (1UL<<(n))
'''+macro+'''
#define swab32(x) ___constant_swab32(x)
#define strcpy original_strcpy
#define strlen original_strlen
'''+copy+'\n'+special+'''
uint64_t original(char *out,uint64_t cap,uint32_t supplied,unsigned mode){
 char output[sizeof("0123 little-endian (0x01234567)")];char *p=output;
 unsigned int i;bool pixel_fmt=mode==4;u32 orig=(mode==1||mode==3)?swab32(supplied):supplied,val;
 '''+body+'''
 uint64_t n=p-output;
 for(uint64_t j=0;j<cap&&j<n;j++)out[j]=output[j];
 return n;
}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'fourcc{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin','-fno-strict-aliasing',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(BASE/'include'),*flags,str(p),str(TABLE),'-o',str(so));lib=C.CDLL(str(so));f=lib.original;f.argtypes=[P,U,C.c_uint32,C.c_uint32];f.restype=U;refs.append(f);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def graph(comp,d,swab,wrong=False):
    src=SRC.read_bytes();provider=swab.read_bytes();assert sha(provider)==SWAB['source_sha256'] and hashlib.sha1(b'blob '+str(len(provider)).encode()+b'\0'+provider).hexdigest()==SWAB['git_blob']
    inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v17.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(module='linux_scalar_byte_swap_values_v1',source=provider,source_sha256=SWAB['source_sha256'],object_sha256=SWAB['object_sha256'])]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'dot:u64 = const() {"value":46}';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,32,9,{SRC.stem:src.replace(needle,b'dot:u64 = const() {"value":63}')} if wrong else None);return f['native_linux_fourcc_literal_ascii_values_v1'],g
def model(raw,mode,cap):
    if raw>0xffffffff or mode>4 or cap>65536:return None
    orig=int.from_bytes(raw.to_bytes(4,'little'),'big') if mode in (1,3) else raw
    value=(orig&0x7fffffff).to_bytes(4,'little') if mode==4 else orig.to_bytes(4,'big')
    letters=bytes(x if 32<=x<=126 else 46 for x in value)
    tag=(b' big-endian' if orig&0x80000000 else b' little-endian') if mode==4 else b''
    return letters+tag+f' (0x{orig:08x})'.encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--swab-source',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and sys.byteorder=='little';assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    body,special,macro,copy,case=original(a.linux)
    for name,part in [('display_loop.c',body),('fourcc_kunit.c',case)]:
        if a.author_reference:REF.mkdir(parents=True,exist_ok=True);(REF/name).write_text(part)
        assert (REF/name).read_text()==part
    count=invalid=clipped=0;digest=hashlib.sha256();rng=random.Random(24122659)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';m=d/'wrong'
        for x in (c,h,m):x.mkdir()
        refs,creport,csha=cbuild(c,body,special,macro,copy);f,g=graph(comp,h,a.swab_source)
        def row(raw,mode,cap,end=True):
            nonlocal count,invalid,clipped
            want=model(raw,mode,cap);out=WriteGuard(b'\xa5'*cap,end)
            try:
                got=f(out.pointer if cap else out.base,cap,raw,mode)
                if want is None:assert got==INVALID;out.check(out.data);invalid+=1;return None
                assert got==len(want);expected=want[:cap]+b'\xa5'*max(0,cap-len(want));out.check(expected)
                for ref in refs:
                    z=WriteGuard(b'\xa5'*cap,not end)
                    try:assert ref(z.pointer if cap else z.base,cap,raw,mode)==got;z.check(expected)
                    finally:z.close()
                count+=1;clipped+=cap<len(want);digest.update(struct.pack('<Q',got)+expected);return want
            finally:out.close()
        for i in range(4):
            for x in range(256):
                data=bytes(x if i==j else 65+j for j in range(4));raw=int.from_bytes(data,'little')
                for mode in range(5):row(raw,mode,x%34,bool(i&1))
        for i in range(1024):
            raw=rng.getrandbits(32)
            for mode in range(5):row(raw,mode,rng.randrange(40),bool(i&1))
        for raw in (0,0xffffffff,0x7fffffff,0x80000000,0x41424344):
            for mode in range(5):
                for cap in (0,1,4,5,16,17,27,28,30,31,32,65536):row(raw,mode,cap)
        for raw,mode,cap in ((1<<32,0,30),(MASK,4,30),(0,5,30),(0,MASK,30),(0,0,65537)):
            row(raw,mode,cap)
        original_shapes=re.findall(r'\{[^\n]*?"([^"]+)"',case);assert len(original_shapes)==8
        # Raw host values for the original fixed literal arrays: explicit mode,
        # little-endian host cpu_to_le32 identity and cpu_to_be32 reversal.
        values=[(0x3231564e,4),(0xb231564e,4),(0x10111213,4),(0x20303159,4),(0x41424344,0),(0x41424344,1),(0x41424344,2),(0x44434241,3)]
        for (raw,mode),expected in zip(values,original_shapes):assert row(raw,mode,64)==expected.encode()
        mf,mg=graph(comp,m,a.swab_source,True);out=WriteGuard(b'X'*31,True)
        try:assert mf(out.pointer,31,0x10111213,4)==31;out.check(b'???? little-endian (0x10111213)');assert model(0x10111213,4,31)==b'.... little-endian (0x10111213)'
        finally:out.close()
        assert mg['modules'][1:]==g['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',initial_host_compile_failure='host C translation unit omitted stddef.h for original strlen size_t; added header only, original body unchanged and entire corpus replayed',scope='ordinary anonymous supplied U32 fixed ASCII character/numeric display projection, explicit LP64 little-endian numeric mode and literal bit31 tag only; original pure loop and local numeric rendering; no actual pixel/driver/device/pointer/get_unaligned/format dispatcher/log',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_display_loop_sha256=sha(body.encode()),original_special_hex_sha256=sha(special.encode()),original_swab_git_blob=SWAB_HEADER_BLOB,original_swab_sha256=SWAB_HEADER_SHA,original_swab_macro_sha256=sha(macro.encode()),original_string_copy_sha256=sha(copy.encode()),original_KUnit_source_sha256=shapes.KUNIT_SHA,original_KUnit_git_blob=shapes.KUNIT_BLOB,original_KUnit_excerpt_sha256=sha(case.encode()),compiler_sha256=COMPILER_SHA,external_shared_swap_source=SWAB,original_C_builds=creport,original_TU_sha256=csha,graph=g,valid_rows=count,original_C_comparisons=3*count,clipped_rows=clipped,adapter_no_write_refusals=invalid,original_literal_value_projections=8,compiled_wrong_nonprintable_negative=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,clipped,allocated)
if __name__=='__main__':main()
