#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary 16 supplied opaque bytes to anonymous ASCII output; no format or pointer route."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
import linux_uuid_parse_native_v1 as uuid_src
import linux_hex_native_v1 as hex_src
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,re,uuid
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_uuid_literal_ascii_values_v1.hepta'
REF=ROOT/'tests/linux_reference/uuid_literal_ascii_locked/uuid_ascii_loop.c'
def original():
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('char *uuid_string(');b=raw.index('for (i = 0; i < 16; i++) {',a);c=raw.index('\n\treturn string_nocheck',b)
    loop=raw[b:c];assert loop.rstrip().endswith('*p = 0;')
    indexes=locked(uuid_src.ORIGINAL,uuid_src.ORIGINAL_SHA,uuid_src.ORIGINAL_BLOB);ix='\n'.join(re.search(r'^const u8 '+name+r'\[16\] = .*?;',indexes,re.M).group() for name in ('guid_index','uuid_index'))
    h=locked(hex_src.ORIGINAL,hex_src.ORIGINAL_SHA,hex_src.ORIGINAL_BLOB);tables='\n'.join(re.search(r'^const char '+name+r'\[\] = ".*?";',h,re.M).group() for name in ('hex_asc','hex_asc_upper'))
    locked(hex_src.HEADER,hex_src.HEADER_SHA,hex_src.HEADER_BLOB)
    return loop,ix,tables
def cbuild(d,loop,ix,tables):
    shim=d/'linux';shim.mkdir();(shim/'types.h').write_text('#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;\n#define __must_check\n')
    p=d/'original.c';p.write_text('#include <stdint.h>\n#include <stdbool.h>\n#include <linux/hex.h>\n'+ix+'\n'+tables+'''
uint64_t original(char *buf,const u8 *addr,unsigned mode){
  char *p=buf;int i;const u8 *index=(mode&2)?guid_index:uuid_index;bool uc=(mode&1)!=0;
  '''+loop+'''
  return (uint64_t)(p-buf);
}
''');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(hex_src.BASE/'include'),*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.original;f.argtypes=[P,P,C.c_uint32];f.restype=U;refs.append(f);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v15.json').read_text());pin=next(r for r in inv['selected_modules'] if r['module']=='linux_hex_nibble_pack_v1');rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src))),dict(pin,source=(ROOT/'src'/(pin['module']+'.hepta')).read_bytes())]
    needle=b'thirteen:u64 = const() {"value":13}';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,5,2,{SRC.stem:src.replace(needle,b'thirteen:u64 = const() {"value":12}')} if wrong else None);return f['native_linux_uuid_literal_ascii_values_v1'],g
def model(data,mode):
    # Python's fixed UUID value constructor only, with no creation of real IDs.
    expected=str(uuid.UUID(bytes_le=data) if mode&2 else uuid.UUID(bytes=data));want=(expected.upper() if mode&1 else expected).encode()+b'\0'
    # Independent explicit group widths and fixed permutation.
    raw=data[0:4][::-1]+data[4:6][::-1]+data[6:8][::-1]+data[8:] if mode&2 else data
    text=raw.hex();b='-'.join((text[:8],text[8:12],text[12:16],text[16:20],text[20:])).encode()
    assert want==(b.upper() if mode&1 else b)+b'\0'
    return want
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    loop,ix,tables=original()
    if a.author_reference:REF.parent.mkdir(parents=True,exist_ok=True);REF.write_text(loop)
    assert REF.read_text()==loop
    count=invalid=0;counts=[0]*4;digest=hashlib.sha256();rng=random.Random(24122641)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,loop,ix,tables);f,g=hbuild(comp,h)
        def row(data,mode,cap=37,end=True):
            nonlocal count,invalid
            valid=len(data)==16 and mode in (0,1,2,3) and 37<=cap<=65536
            inp=Guard(data,end);out=WriteGuard(b'\xa5'*cap,not end)
            try:
                rc=f(out.pointer if cap else out.base,cap,inp.pointer if data else inp.base,len(data),mode)
                if not valid:assert rc==INVALID;out.check(out.data);invalid+=1;return
                want=model(data,mode);assert rc==36;expected=want+b'\xa5'*(cap-37);out.check(expected)
                for ref in refs:
                    z=WriteGuard(b'\xa5'*cap,not end)
                    try:assert ref(z.pointer,inp.pointer,mode)==36;z.check(expected)
                    finally:z.close()
                count+=1;counts[mode]+=1;digest.update(want)
            finally:inp.close();out.close()
        for i in range(16):
            for x in range(256):
                data=bytes(x if j==i else j*13&255 for j in range(16))
                for mode in range(4):row(data,mode,37+(i%5),bool(i&1))
        for i in range(1024):
            data=rng.randbytes(16)
            for mode in range(4):row(data,mode,37+i%17,bool(i&1))
        for data in (bytes(16),b'\xff'*16,bytes(range(16)),bytes(reversed(range(16)))):
            for mode in range(4):row(data,mode,37);row(data,mode,65536)
        for data,mode,cap in ((b'',0,37),(b'a'*15,0,37),(b'a'*17,0,37),(b'a'*16,4,37),(b'a'*16,MASK,37),(b'a'*16,0,0),(b'a'*16,3,36),(b'a'*16,2,65537),(b'a'*65537,0,37)):
            row(data,mode,cap)
        m=d/'wrong';m.mkdir();mf,mg=hbuild(comp,m,True);data=bytes(range(16));inp=Guard(data,True);out=WriteGuard(b'\xa5'*37,True)
        try:
            assert mf(out.pointer,37,inp.pointer,16,2)==36;got=C.string_at(out.pointer,37);assert got==b'03020100-0504-0605-0809-0a0b0c0d0e0f\0' and got!=model(data,2);out.check(got)
        finally:inp.close();out.close()
        assert g['modules'][1:]==mg['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',initial_host_compile_failure='host linux/types.h shim lacked size_t for untouched original hex.h unrelated declarations; added stddef.h only and replayed; original loop unchanged',scope='ordinary supplied 16 opaque literal bytes mapped by original UUID/GUID index and upper/lower hex loop to anonymous 37-byte caller buffer; returns length36 excluding NUL; explicit numeric order/case mode only; original check_pointer, pointer format dispatch, actual identifiers, logs and full formatter HOLD/not called',linux_revision=REV,original_source=dict(path='lib/vsprintf.c',git_blob=dec.VSPRINTF_BLOB,sha256=dec.VSPRINTF_SHA,loop_sha256=sha(loop.encode())),original_index=dict(path='lib/uuid.c',git_blob=uuid_src.ORIGINAL_BLOB,sha256=uuid_src.ORIGINAL_SHA,selected_sha256=sha(ix.encode())),original_hex=dict(path='lib/hexdump.c',git_blob=hex_src.ORIGINAL_BLOB,sha256=hex_src.ORIGINAL_SHA,selected_sha256=sha(tables.encode()),header_path='include/linux/hex.h',header_git_blob=hex_src.HEADER_BLOB,header_sha256=hex_src.HEADER_SHA),original_TU_sha256=csha,compiler_sha256=COMPILER_SHA,original_C_builds=creport,graph=g,valid_rows=count,mode_rows=counts,original_C_comparisons=3*count,adapter_no_write_refusals=invalid,compiled_wrong_guid_index_negative=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,production_symbols_replaced=0,stock_KUnit='NOT_RUN',full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,counts,allocated)
if __name__=='__main__':main()
