#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original whitespace count on synthetic supplied text; no argv construction/exec."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_search_native_v1 import CTYPE,TABLE,CTYPE_SHA,CTYPE_BLOB,TABLE_SHA,TABLE_BLOB,BASE
import argparse,json,hashlib,tempfile,struct,random,shutil,os
from pathlib import Path
assert __debug__
REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';BLOB='e28db8e3b58c8154ef571b5359cab90b32f6acba';SHA='7ef3fe31c583e1e0d675e7eade7aa50bc5d3506c5ee706c77967776f4fdd5468'
SRC=ROOT/'src/linux_count_argc_values_v1.hepta'
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/argv_split.c');assert sha(raw)==SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==BLOB
    x=raw.decode();return x[x.index('static int count_argc('):x.index('/**\n * argv_free')]
def cbuild(d,body):
    locked(CTYPE,CTYPE_SHA,CTYPE_BLOB);locked(TABLE,TABLE_SHA,TABLE_BLOB)
    shim=d/'linux';shim.mkdir();(shim/'compiler.h').write_text('');(shim/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    p=d/'ref.c';p.write_text('#include <stdbool.h>\n#include <linux/ctype.h>\n'+body+'\nint original(const char *x){return count_argc(x);}\n');refs=[];reports=[]
    for opt,sign,ubsan in (('-O0',True,False),('-O2',False,False),('-O2',True,True)):
        so=d/f'c{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char','-I'+str(d),'-I'+str(BASE/'include'),*flags,str(p),str(TABLE),'-o',str(so));lib=C.CDLL(str(so));fn=lib.original;fn.argtypes=[P];fn.restype=C.c_int;refs.append(fn);reports.append(dict(opt=opt,signed_char=sign,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    source=SRC.read_bytes();pin=next(r for r in json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text())['selected_modules'] if r['module']=='linux_ctype_v1');rows=[dict(module=SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=(ROOT/'src/linux_ctype_v1.hepta').read_bytes())]
    needle=b'nextw:u64 = select(issp,one_c,z)';assert source.count(needle)==1
    f,g=build_graph(comp,rows,d,19,1,{SRC.stem:source.replace(needle,b'nextw:u64 = select(issp,z,one_c)')} if wrong else None);return f['native_linux_count_argc_values_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    body=original(a.linux);rng=random.Random(24122542);cases=[b'\0',b'a\0',b'a a\0',b'\t\na\t\0',b'a\0\xff',b'a '*32767+b'a\0',b'\xa0'*65535+b'\0']
    for x in range(256):
        for fmt in (lambda b:b+b'\0',lambda b:b'a'+b+b'b\0',lambda b:b+b' '+b+b'\0',lambda b:b' '+b+b'\x00\xff'):
            cases.append(fmt(bytes([x])))
    for i in range(3000):cases.append(rng.randbytes(i%257)+b'\0')
    stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';c.mkdir();h.mkdir();refs,creport,csha=cbuild(c,body);f,g=hbuild(comp,h)
        # Independent whitespace set from pinned original _ctype; '-' and quote are ordinary values.
        whitespace=set(b'\t\n\v\f\r \xa0')
        for i,row in enumerate(cases):
            data=row.split(b'\0',1)[0];want=sum(x not in whitespace and (j==0 or data[j-1] in whitespace) for j,x in enumerate(data));b=Guard(row,True)
            try:
                got=f(b.pointer,len(row));assert got==want,(i,row[:32],got,want);assert all(r(b.pointer)==want for r in refs);stream.update(struct.pack('<Q',got))
            finally:b.close()
        refused=0
        for row in (b'',b'a',b'a '*32768,b'\0'*65537):
            b=Guard(row,True)
            try:assert f(b.pointer if row else b.base,len(row))==INVALID;refused+=1
            finally:b.close()
        m=d/'m';m.mkdir();mf,mr=hbuild(comp,m,True);b=Guard(b'a a\0',True)
        try:assert mf(b.pointer,4)!=2
        finally:b.close()
        assert g['modules'][1:]==mr['modules'][1:]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<1<<20
    report=dict(status='PASS',scope='ordinary private count_argc whitespace word count on synthetic supplied C strings, not argv construction, command parsing, or execution',linux_revision=REV,original_git_blob=BLOB,original_source_sha256=SHA,original_excerpt_sha256=sha(body.encode()),original_tu_sha256=csha,compiler_sha256=COMPILER_SHA,original_builds=creport,graph=g,valid_rows=len(cases),original_C_comparisons=len(cases)*3,adapter_unterminated_or_oversized_refusals=refused,result_stream_sha256=stream.hexdigest(),wrong_space_transition_compiled_negative=mr['linked_sha256'],temporary_allocated_bytes=allocated,production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(len(cases),len(cases)*3,refused,allocated)
if __name__=='__main__':main()
