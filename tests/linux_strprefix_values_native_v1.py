#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original inline literal prefix comparisons with shared bounded early-stop providers."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run,extract,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import argparse,hashlib,json,re,struct,tempfile,random,itertools,shutil,os
from pathlib import Path
SRC=ROOT/'src/linux_strprefix_values_v1.hepta';REF=ROOT/'tests/linux_reference/strprefix_locked/strprefix.h'
S='cb9306ac5836ad04b2a047721ad98eddda842e0241e33395aeac3598deb5888c';O='5d6842ee75a447991400bc048f1770cc22d273e13e0a27fc8608da1c5e819646'
RS='6aea6cad0d34abfe97dbc1b41d8be6d64d3a2b9245733ac461acde3433428586';RB='1b45d2b0de0a62a2734a3cc11cd4fb4cd2bbaccb'
UP='5702daca4326b7ebbfcecf6a84f710fe75ef8542';UPS='4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5';REV='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v22.json'
def cbuild(d):
    ref=locked(REF,RS,RB);original=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    defs=[extract(original,n) for n in ('strlen','strncmp')]
    p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#undef __always_inline
#define __always_inline inline
#define strlen original_strlen
#define strncmp original_strncmp
'''+''.join(defs)+ref+'''
uint64_t ref_has(const char *a,const char*b){return str_has_prefix(a,b);}
uint64_t ref_starts(const char*a,const char*b){return strstarts(a,b);}
''')
    refs=[]
    for opt,sg,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('c'+str(len(refs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sg else '-funsigned-char',*args,str(p),'-Wl,-Bsymbolic','-o',str(so));lib=C.CDLL(str(so));f=lib.ref_has;g=lib.ref_starts
        for h in (f,g):h.argtypes=[P,P];h.restype=U
        refs.append((f,g))
    return refs,sha(p.read_bytes()),[sha(x.encode()) for x in defs]
def hbuild(comp,d,wrong=False):
    pins={r['module']:r for r in json.loads(INV.read_text())['selected_modules']};names=['linux_string_cstr_v1','linux_string_compare_early_stop_v1','linux_ctype_v1']
    rows=[dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n in names]
    src=SRC.read_bytes();assert sha(src)==S and sha(native(comp,src))==O
    rows.append(dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O))
    needle=b'select(rb,one,rn)';assert src.count(needle)==1
    fs,g=build_graph(comp,rows,d,26,4,{SRC.stem:src.replace(needle,b'select(rb,rn,one)')} if wrong else None)
    return fs['native_linux_str_has_prefix_v1'],fs['native_linux_strstarts_v1'],g
def model(text,prefix):
    if len(text)>65536 or len(prefix)>65536 or b'\0' not in prefix:return INVALID,INVALID
    p=prefix.split(b'\0',1)[0]
    for i,c in enumerate(p):
        if i>=len(text):return INVALID,INVALID
        if text[i]!=c:return 0,0
    return len(p),1
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    whole=run('git','-C',str(a.linux),'show',REV+':include/linux/string.h');assert sha(whole)==UPS and hashlib.sha1(b'blob '+str(len(whole)).encode()+b'\0'+whole).hexdigest()==UP;assert REF.read_bytes() in whole
    rng=random.Random(20261224);rows=[];small=[bytes(p) for n in range(4) for p in itertools.product((1,97,98,128,255),repeat=n)]
    for i in range(8192):
        t=small[i%len(small)];p0=small[rng.randrange(len(small))]
        if i%2:t+=b'\0'+b'after'
        if i%3:p0+=b'\0'+b'tail'
        rows.append((t,p0))
    for n in (0,1,2,31,32,255,256,4095,4096,65534,65535):
        p0=b'a'*n+b'\0'
        rows.extend(((b'a'*n,p0),(b'a'*n+b'\0',p0),(b'a'*max(n-1,0),p0),(b'a'*max(n-1,0)+b'\0',p0),(b'z'+b'a'*max(n-1,0),p0)))
    rows.extend(((b'',b'\0'),(b'',b'a\0'),(b'a',b'ab\0'),(b'\0',b'ab\0'),(b'b',b'ab\0'),(b'a'*65536+b'\0',b'\0'),(b'\0',b'a'*65536+b'\0')))
    d0=hashlib.sha256();valid=invalid=zero=early=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for n in ('c','h','m'):(d/n).mkdir()
        refs,tu,defs=cbuild(d/'c');f,g,graph=hbuild(a.compiler,d/'h')
        for i,(t,p0) in enumerate(rows):
            want=model(t,p0);tx=Guard(t,bool(i&1));px=Guard(p0,not bool(i&1))
            try:
                tp=tx.pointer if t else tx.base;pp=px.pointer if p0 else px.base
                actual=(f(tp,len(t),pp,len(p0)),g(tp,len(t),pp,len(p0)));assert actual==want,(t[:30],p0[:30],actual,want)
                if want[0]!=INVALID:
                    for cf,cg in refs:assert (cf(tp,pp),cg(tp,pp))==want,(t[:30],p0[:30],want)
                    valid+=1;zero+=int(not p0.split(b'\0',1)[0]);early+=int(len(t)<len(p0.split(b'\0',1)[0]))
                else:invalid+=1
                d0.update(struct.pack('<QQQQ',len(t),len(p0),*want)+t+p0)
            finally:tx.close();px.close()
        mf,mg,wrong=hbuild(a.compiler,d/'m',True);t=Guard(b'ab',True);p0=Guard(b'ab\0',False)
        try:assert (mf(t.pointer,2,p0.pointer,3),mg(t.pointer,2,p0.pointer,3))==(1,2);assert model(t.data,p0.data)==(2,1)
        finally:t.close();p0.close()
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<1<<20
    r=dict(status='PASS',scope='Two original inline ordinary copied literal prefix comparisons: str_has_prefix returns length or zero, strstarts returns bool, empty prefix no text access; bounded actual views <=65536 and no invented read. Exact original C strlen/strncmp/inline body, static prefix needs NUL; text need not NUL when matched count complete or earlier mismatch sufficient. No real path/commands/filter/strategy/system or kernel.',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_header_git_blob=UP,original_header_sha256=UPS,retained_contiguous_excerpt_sha256=RS,retained_excerpt_git_blob=RB,original_C_TU_sha256=tu,original_C_string_bodies_sha256=defs,valid_rows=valid,native_valid_calls=2*valid,original_C_comparisons=6*valid,native_invalid_view_rows=invalid,empty_prefix_rows=zero,text_shorter_than_prefix_defined_early_rows=early,compiled_wrong_bool_length_selection=wrong['linked_sha256'],graph=graph,result_stream_sha256=d0.hexdigest(),temporary_allocated_bytes=peak,production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(valid,invalid,zero,early,peak)
if __name__=='__main__':main()
