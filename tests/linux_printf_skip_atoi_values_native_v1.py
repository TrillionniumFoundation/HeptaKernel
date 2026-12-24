#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ordinary decimal skip_atoi value and offset with defined wrap profile."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
import linux_num_to_str_native_v1 as dec
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,subprocess
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_printf_skip_atoi_values_v1.hepta'
def original():
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('static inline int skip_atoi(');b=raw.index('\n}',a)+2;return raw[a:b]+'\n'
def cbuild(d,body):
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB);shim=d/'linux';shim.mkdir();(shim/'compiler.h').write_text('');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    p=d/'original.c';p.write_text('#include <stdint.h>\n#include <stddef.h>\n#include <linux/ctype.h>\n'+body+'''
uint64_t original(const char *in){const char *s=in;int v=skip_atoi(&s);return ((uint64_t)(s-in)<<32)|(uint32_t)v;}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin','-fwrapv',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(BASE/'include'),*flags,str(p),str(TABLE),'-o',str(so));lib=C.CDLL(str(so));fn=lib.original;fn.argtypes=[P];fn.restype=U;refs.append(fn);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,wrapv=True,sha256=sha(so.read_bytes())))
    strict=d/'strict.c';strict.write_text(p.read_text()+'''
int main(int argc,char **argv){const char *s=argc>1?argv[1]:"123!";return skip_atoi(&s)!=123;}
''');exe=d/'strict';run('cc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I'+str(d),'-I'+str(BASE/'include'),str(strict),str(TABLE),'-o',str(exe));ok=subprocess.run([str(exe),'123!'],capture_output=True,timeout=10);bad=subprocess.run([str(exe),'9999999999!'],capture_output=True,timeout=10);assert ok.returncode==0 and bad.returncode!=0 and b'signed integer overflow' in bad.stderr
    return refs,reports,sha(p.read_bytes()),dict(status='FAIL_ORIGINAL_STRICT_SIGNED_OVERFLOW',positive_exit=ok.returncode,overflow_exit=bad.returncode,diagnostic=bad.stderr.decode().strip().split('runtime error: ')[-1],strict_tu_sha256=sha(strict.read_bytes()))
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pin=next(r for r in inv['selected_modules'] if r['module']=='linux_ctype_v1');rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(pin,source=(ROOT/'src'/(pin['module']+'.hepta')).read_bytes())];needle=b'ten:u64 = const() {"value":10}';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,19,1,{SRC.stem:src.replace(needle,b'ten:u64 = const() {"value":9}')} if wrong else None);return f['native_linux_printf_skip_atoi_values_v1'],g
def model(data):
    if len(data)>65536:return INVALID
    v=0
    for i,x in enumerate(data):
        if not 48<=x<=57:return (i<<32)|v if i else INVALID
        v=(v*10+x-48)&0xffffffff
    return INVALID
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    body=original();count=invalid=0;digest=hashlib.sha256();rng=random.Random(24122625)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha,strict=cbuild(c,body);f,g=hbuild(comp,h)
        def row(data):
            nonlocal count,invalid
            want=model(data);b=Guard(data,True)
            try:
                got=f(b.pointer if data else b.base,len(data));assert got==want,(data[:20],got,want)
                if want==INVALID:invalid+=1;return
                assert all(r(b.pointer)==want for r in refs);count+=1;digest.update(struct.pack('<Q',got))
            finally:b.close()
        for x in range(256):
            for l in (b'0',b'1',b'2147483647',b'4294967295',b'4294967296',b'9999999999'):row(l+bytes([x]))
            row(bytes([x])+b'!')
        for i in range(2000):
            data=bytes(48+rng.randrange(10) for _ in range(1+i%128))+b'\0';row(data)
        for data in (b'',b'1',b'1234',b'x',b'\0',b'9'*65535+b'!',b'9'*65536,b'1'+b'\0'*65536):row(data)
        m=d/'wrong';m.mkdir();mf,mr=hbuild(comp,m,True);b=Guard(b'12!',True)
        try:assert f(b.pointer,3)==(2<<32)|12 and mf(b.pointer,3)==(2<<32)|11
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS_ORDINARY_WRAP_PROFILE_STRICT_ORIGINAL_C_FAIL_RETAINED',scope='ordinary supplied decimal skip_atoi value and consumed offset, original first digit precondition and observed delimiter, original C -fwrapv profile; strict C signed overflow retained separately',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_excerpt_sha256=sha(body.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_wrap_C_builds=creport,strict_original_C_UBSan=strict,graph=g,valid_rows=count,original_C_comparisons=3*count,adapter_invalid=invalid,compiled_wrong_radix_negative=mr['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,strict,allocated)
if __name__=='__main__':main()
