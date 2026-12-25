#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two original fixed initializer macros as one anonymous numerical field arrangement."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
from linux_sized_strscpy_native_v1 import locked
import linux_uuid_parse_native_v1 as uuid
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,re,struct,tempfile,random,shutil,os,subprocess
from pathlib import Path
SRC=ROOT/'src/linux_uuid_init_fields_values_v1.hepta';HOST=ROOT/'tests/fixtures/linux_uuid_init_fields_v1/guard.c'
S='aae1d7f8db49dd69c2d6eea014b09cf2b287ce8381920791d7750b27c33fdcde';O='063ebff6a6d0ddca99cb096c2b68346534887591e5fe91e6e8569f3baba4bb41'
def cbuild(d):
    h=locked(uuid.HEADER,uuid.HEADER_SHA,uuid.HEADER_BLOB)
    a=h.index('#define GUID_INIT(');b=h.index('/*',a);macros=h[a:b]
    assert '#define UUID_INIT(' in macros
    shim=d/'linux';shim.mkdir();(shim/'string.h').write_text('#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <string.h>\ntypedef uint8_t __u8;typedef uint8_t u8;\n#define __must_check\n')
    p=d/'original.c';p.write_text('''#include <linux/uuid.h>
/* Explicit anonymous numeric little-endian fixture fields, portable expressions. */
uint64_t original_fields(unsigned char*out,const unsigned char*in,uint64_t mode){
 uint32_t a=(uint32_t)in[0]|(uint32_t)in[1]<<8|(uint32_t)in[2]<<16|(uint32_t)in[3]<<24;
 uint16_t b=(uint16_t)in[4]|(uint16_t)in[5]<<8,c=(uint16_t)in[6]|(uint16_t)in[7]<<8;
 if(mode==0){guid_t t=GUID_INIT(a,b,c,in[8],in[9],in[10],in[11],in[12],in[13],in[14],in[15]);memcpy(out,t.b,16);}
 else if(mode==1){uuid_t t=UUID_INIT(a,b,c,in[8],in[9],in[10],in[11],in[12],in[13],in[14],in[15]);memcpy(out,t.b,16);}
 else __builtin_trap();return 0;
}
''')
    fs=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('c'+str(len(fs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(uuid.HEADER.parents[1]),str(p),'-o',str(so))
        lib=C.CDLL(str(so));f=lib.original_fields;f.argtypes=[P,P,U];f.restype=U;fs.append(f)
    return fs,sha(p.read_bytes()),sha(macros.encode())
def hbuild(comp,d,wrong=False):
    raw=SRC.read_bytes();assert sha(raw)==S and sha(native(comp,raw))==O
    needle=b'flip0:u64 = select(first,three_m,one_m)';assert raw.count(needle)==1
    f,g=build_graph(comp,[dict(module=SRC.stem,source=raw,source_sha256=S,object_sha256=O)],d,1,0,{SRC.stem:raw.replace(needle,b'flip0:u64 = select(first,one_m,three_m)')} if wrong else None)
    return f['native_linux_uuid_init_fields_values_v1'],g
def expected(raw,mode):
    return raw[:16] if mode==0 else raw[:4][::-1]+raw[4:6][::-1]+raw[6:8][::-1]+raw[8:16]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    rng=random.Random(20261224);rows=[bytes(16),b'\xff'*16,bytes(range(16))]
    for i in range(16):
        for b in range(256):
            raw=bytearray(16);raw[i]=b;rows.append(bytes(raw))
    for i in range(1024):rows.append(rng.randbytes(16)+rng.randbytes(i%7))
    stream=hashlib.sha256();calls=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for n in ('c','h','m'):(d/n).mkdir()
        refs,tu,macro=cbuild(d/'c');f,g=hbuild(a.compiler,d/'h')
        for i,raw in enumerate(rows):
            q=Guard(raw,bool(i&1))
            try:
                for mode in (0,1):
                    old=b'X'*16+b'Y'*(i%5);want=expected(raw,mode)+old[16:];x=WriteGuard(old,not bool(i&1))
                    try:assert f(x.pointer,len(old),q.pointer,len(raw),mode)==0;x.check(want);calls+=1
                    finally:x.close()
                    for c in refs:
                        z=WriteGuard(old,bool(i&1))
                        try:assert c(z.pointer,q.pointer,mode)==0;z.check(want)
                        finally:z.close()
                    stream.update(struct.pack('<QQ',len(raw),mode)+raw+want)
            finally:q.close()
        invalid=0
        for ni,no,m in [(0,16,0),(15,16,0),(16,0,0),(16,15,1),(16,16,2),(16,16,MASK),(65537,16,0),(16,65537,0)]:
            q=Guard(b'Q'*ni,True);x=WriteGuard(b'X'*no,True)
            try:assert f(x.pointer if no else x.base,no,q.pointer if ni else q.base,ni,m)==INVALID;x.check(x.data);invalid+=1
            finally:q.close();x.close()
        mf,mg=hbuild(a.compiler,d/'m',True);q=Guard(bytes(range(16)),True);x=WriteGuard(b'X'*16,True)
        try:
            assert mf(x.pointer,16,q.pointer,16,1)==0
            wrong=bytes((1,0,3,2,7,6,5,4,8,9,10,11,12,13,14,15));x.check(wrong);assert wrong!=expected(q.data,1)
        finally:q.close();x.close()
        assert sha(Path(stack.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
        stack.NAMES={'native_linux_uuid_init_fields_values_v1'};lib=d/'h'/'ordinary-lib.so';static=stack.analyze(lib,1);assert static['engineering_pass']==1
        exe=d/'guard';stack.run('cc','-O2','-std=gnu11','-pthread',HOST,'-ldl','-o',exe)
        proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(lib)],capture_output=True,timeout=10);assert proc.returncode==0,proc.stderr;guard=json.loads(proc.stdout);assert guard=={'status':'PASS','actual_calls':5,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2}
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<1<<20
    r=dict(status='PASS',scope='Two existing original fixed GUID_INIT/UUID_INIT macros, single anonymous supplied 32/16/16 plus eight byte positions represented in copied little-endian fixture. Output exactly first16 bytes, trailing bytes preserved. Mode0 first fields in LE, mode1 BE; host original C actual, no actual identity/identifier generation, device, security, random, compression, real system or kernel.',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_whole_header_sha256=uuid.HEADER_SHA,original_whole_header_blob=uuid.HEADER_BLOB,original_two_exact_macros_sha256=macro,original_C_TU_sha256=tu,actual_rows=len(rows),actual_native_calls=calls,actual_original_C_calls=3*calls,all_single_byte_values_positions=4096,invalid_adapter_no_write=invalid,compiled_wrong_field_order=mg['linked_sha256'],graph=g,static_stack=static,actual_guard=guard,guard_source_sha256=sha(HOST.read_bytes()),result_stream_sha256=stream.hexdigest(),temporary_allocated_bytes=peak,production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(len(rows),calls,3*calls,invalid,static['entries'],guard,peak)
if __name__=='__main__':main()
