#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original whole bool/plural short label header versus bounded ordinary literal values."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import locked
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,re,struct,tempfile,random,subprocess,shutil,os,sys
from pathlib import Path
SRC=ROOT/'src/linux_string_choices_literal_v1.hepta';HEADER=ROOT/'tests/linux_reference/string_choices_locked/include/linux/string_choices.h';HOST=ROOT/'tests/fixtures/linux_string_choices_v1/guard.c'
HSHA='057c043cfc1ed90beaab10874e239d4b994d34d850c8a960be1857da31ad20eb';HBLOB='ee84087d4b26bca214cb288f0251af0ed97b253d'
S='92eb89cded1dcb98fa1a77726edf32a580ab94cda5d623ccc71e99c9395a630d';O='414830315bcf12592375fa996486acd4d722ba1d7538c44dc56c4b034d71fd69'
def original(d):
    t=locked(HEADER,HSHA,HBLOB);pairs=re.findall(r'static inline const char \*(str_\w+)\(bool v\)\s*\{\s*return v \? "([a-z]+)" : "([a-z]+)";\s*\}',t);assert len(pairs)==11
    x=[]
    for name,a,b in pairs:x.extend((name,'str_'+b+'_'+a))
    x.append('str_plural');assert len(x)==23
    p=d/'original.c';p.write_text('''#include <stdint.h>
#include <stdlib.h>
#include <linux/string_choices.h>
const char *original_label(uint64_t mode,uint64_t value){
 switch(mode){
'''+''.join(f'case {i}:return {fn}(value);\n' for i,fn in enumerate(x))+'default:abort();}}\n')
    shim=d/'linux';shim.mkdir();(shim/'types.h').write_text('#include <stdbool.h>\n#include <stddef.h>\n')
    fs=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('c'+str(len(fs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(HEADER.parents[1]),str(p),'-o',str(so))
        lib=C.CDLL(str(so));f=lib.original_label;f.argtypes=[U,U];f.restype=C.c_char_p;fs.append(f)
    return fs,[(a.encode(),b.encode()) for _,a,b in pairs],x,sha(p.read_bytes())
def hbuild(comp,d,mutant=False):
    src=SRC.read_bytes();assert sha(src)==S and sha(native(comp,src))==O
    needle=b'  actual:bool = compare.ne(truth,inverse)';assert src.count(needle)==1
    f,g=build_graph(comp,[dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O)],d,1,0,{SRC.stem:src.replace(needle,b'  actual:bool = compare.eq(truth,inverse)')} if mutant else None)
    return f['native_linux_string_choices_literal_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    assert run(sys.executable,str(ROOT/'tools/author_linux_string_choices_literal_v1.py')).decode().strip()==S
    digest=hashlib.sha256();n=short=ccalls=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for z in ('c','h','m'):(d/z).mkdir()
        refs,pairs,forms,tu=original(d/'c');f,g=hbuild(a.compiler,d/'h')
        rng=random.Random(20261224);vals=[0,1,2,127,255,256,1<<31,(1<<32)-1,1<<32,(1<<32)+1,1<<63,MASK]+[rng.getrandbits(64) for _ in range(128)]
        for mode in range(23):
            for v in vals:
                want=(b'' if v==1 else b's') if mode==22 else pairs[mode//2][0 if bool(v)^bool(mode&1) else 1]
                for c in refs:assert c(mode,v)==want;ccalls+=1
                for cap in range(len(want)+4):
                    x=WriteGuard(b'X'*cap,bool((v+cap)&1))
                    try:
                        rc=f(x.pointer if cap else x.base,cap,mode,v)
                        if cap>len(want):assert rc==len(want);out=want+b'\0'+x.data[len(want)+1:];x.check(out);n+=1
                        else:assert rc==INVALID;x.check(x.data);out=x.data;short+=1
                        digest.update(struct.pack('<QQQQ',mode,v,cap,rc)+out)
                    finally:x.close()
        for mode,cap in [(23,9),(MASK,9),(0,4097)]:
            x=WriteGuard(b'X'*cap,True)
            try:assert f(x.pointer,cap,mode,1)==INVALID;x.check(x.data)
            finally:x.close()
        wrong,mg=hbuild(a.compiler,d/'m',True);x=WriteGuard(b'X'*8,True)
        try:assert wrong(x.pointer,8,0,1)==INVALID;x.check(x.data)
        finally:x.close()
        x=WriteGuard(b'X'*10,True)
        try:assert wrong(x.pointer,10,0,1)==8;x.check(b'deassert\0X')
        finally:x.close()
        lib=d/'h'/'ordinary-lib.so'
        assert sha(Path(stack.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
        stack.NAMES={'native_linux_string_choices_literal_v1'};static=stack.analyze(lib,len(re.findall(rb'^fn ',SRC.read_bytes(),re.M)));assert static['engineering_pass']==1
        exe=d/'guard';stack.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe)
        proc=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(exe),str(lib)],capture_output=True,timeout=10);assert proc.returncode==0,proc.stderr
        guard=json.loads(proc.stdout);assert guard=={'status':'PASS','actual_calls':138,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2}
        used=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert used<1<<20
    r=dict(status='PASS',scope='Original 11 inline bool choices and 11 reversed aliases plus size_t str_plural; one ordinary selector and anonymous u64 value, LP64 host original size_t only. Output complete NUL literal or no-write refusal for short/invalid output. No actual state, system logging, permission, device, or kernel.',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_whole_header_sha256=HSHA,original_whole_header_git_blob=HBLOB,original_form_names=forms,original_inline_count=12,original_inverse_macro_count=11,original_C_TU_sha256=tu,actual_original_C_calls=ccalls,valid_native_output_calls=n,short_native_no_write=short,invalid_adapter_no_write=3,compiled_wrong_inverse=mg['linked_sha256'],graph=g,result_stream_sha256=digest.hexdigest(),actual_guard=guard,static_stack=static,guard_source_sha256=sha(HOST.read_bytes()),temporary_allocated_bytes=used,production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(n,short,ccalls,static['entries'],guard,used)
if __name__=='__main__':main()
