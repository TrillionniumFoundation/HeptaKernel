#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ten original UUID/GUID inline forms in three anonymous 16-byte copy/equal/zero behaviors."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,ROOT,COMPILER_SHA,sha,run,extract,ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_uuid_parse_native_v1 as uuid
import argparse,hashlib,json,re,struct,tempfile,random,shutil,os
from pathlib import Path
SRC=ROOT/'src/linux_uuid_opaque16_values_v1.hepta';S='b24b29ff46bc5150a5d0b0f165cac7969a80488863699d9aa91cacb8dd454db4';O='f908658cfd5b2de75a8d0afd865e2fae4441521e2898542bf1f43a97ac986025';INV=ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v23.json'
FORMS=['guid_equal','uuid_equal','guid_copy','import_guid','export_guid','uuid_copy','import_uuid','export_uuid','guid_is_null','uuid_is_null']
def cbuild(d):
    h=locked(uuid.HEADER,uuid.HEADER_SHA,uuid.HEADER_BLOB);u=locked(uuid.ORIGINAL,uuid.ORIGINAL_SHA,uuid.ORIGINAL_BLOB);s=locked(ORIGINAL,ORIGINAL_SHA,ORIGINAL_BLOB)
    assert all(re.search(r'static inline (?:bool|void) '+n+r'\(',h) for n in FORMS)
    nulls='\n'.join(re.search(r'^const '+typ+r' '+name+r';',u,re.M).group(0) for typ,name in [('guid_t','guid_null'),('uuid_t','uuid_null')])
    shim=d/'linux';shim.mkdir();(shim/'string.h').write_text('''#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t __u8;typedef uint8_t u8;
#define __must_check
#define __visible
int original_memcmp(const void*,const void*,size_t);
void *original_memcpy(void*,const void*,size_t);
#define memcmp original_memcmp
#define memcpy original_memcpy
''')
    defs=[extract(s,n) for n in ('memcmp','memcpy')]
    p=d/'original.c';p.write_text('#include <linux/uuid.h>\n'+''.join(defs)+nulls+'''
uint64_t ref_equal(const unsigned char*a,const unsigned char*b,uint64_t mode){
 return mode?uuid_equal((const uuid_t*)a,(const uuid_t*)b):guid_equal((const guid_t*)a,(const guid_t*)b);
}
uint64_t ref_copy(unsigned char*dst,const unsigned char*src,uint64_t mode){
 switch(mode){
 case 0:guid_copy((guid_t*)dst,(const guid_t*)src);break;
 case 1:import_guid((guid_t*)dst,src);break;
 case 2:export_guid(dst,(const guid_t*)src);break;
 case 3:uuid_copy((uuid_t*)dst,(const uuid_t*)src);break;
 case 4:import_uuid((uuid_t*)dst,src);break;
 case 5:export_uuid(dst,(const uuid_t*)src);break;
 default:__builtin_trap();
 }return 0;
}
uint64_t ref_null(const unsigned char*q,uint64_t mode){return mode?uuid_is_null((const uuid_t*)q):guid_is_null((const guid_t*)q);}
''')
    refs=[]
    for opt,sign,ub in [('-O0',True,False),('-O2',False,False),('-O2',True,True)]:
        so=d/('c'+str(len(refs))+'.so');args=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
        run('cc','-shared','-fPIC','-fno-builtin',opt,'-fsigned-char' if sign else '-funsigned-char',*args,'-I'+str(d),'-I'+str(uuid.HEADER.parents[1]),str(p),'-Wl,-Bsymbolic','-o',str(so))
        lib=C.CDLL(str(so));f=lib.ref_equal;g=lib.ref_copy;h0=lib.ref_null;f.argtypes=g.argtypes=[P,P,U];h0.argtypes=[P,U];f.restype=g.restype=h0.restype=U;refs.append((f,g,h0))
    return refs,sha(p.read_bytes()),[sha(x.encode()) for x in defs],sha(nulls.encode())
def hbuild(comp,d,wrong=False):
    pins={r['module']:r for r in json.loads(INV.read_text())['selected_modules']};rows=[dict(pins[n],source=(ROOT/'src'/(n+'.hepta')).read_bytes()) for n in ('linux_string_v1','linux_string_write_v1')]
    src=SRC.read_bytes();assert sha(src)==S and sha(native(comp,src))==O
    rows.append(dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O))
    needle=b'same:bool = compare.eq(rv,z)';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,12,2,{SRC.stem:src.replace(needle,b'same:bool = compare.ne(rv,z)')} if wrong else None)
    return [f['native_linux_uuid_opaque16_'+name+'_v1'] for name in ('equal','copy','is_null')],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    rng=random.Random(20261224);rows=[(bytes(16),bytes(16))]
    for n in range(16):
        for v in (1,0x80,0xff):
            a0=bytearray(16);a0[n]=v;rows.extend(((bytes(a0),bytes(16)),(bytes(16),bytes(a0)),(bytes(a0),bytes(a0))))
    for i in range(2048):
        x=rng.randbytes(16);y=x if i%3==0 else rng.randbytes(16)
        rows.append((x+rng.randbytes(i%7),y+rng.randbytes(i%11)))
    digest=hashlib.sha256();nativecalls=originalcalls=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for n in ('c','h','m'):(d/n).mkdir()
        refs,tu,defs,zeros=cbuild(d/'c');(eq,cp,nul),graph=hbuild(a.compiler,d/'h')
        per={n:0 for n in FORMS}
        for i,(x,y) in enumerate(rows):
            q=Guard(x,bool(i&1));t=Guard(y,not bool(i&1));old=b'X'*16+b'Y'*(i%5);dst=WriteGuard(old,bool(i&1))
            try:
                we=int(x[:16]==y[:16]);wn=int(x[:16]==bytes(16));out=x[:16]+old[16:]
                assert eq(q.pointer,len(x),t.pointer,len(y))==we and nul(q.pointer,len(x))==wn
                assert cp(dst.pointer,len(old),q.pointer,len(x))==0;dst.check(out);nativecalls+=3
                for ef,cf,nf in refs:
                    for k in (0,1):
                        assert ef(q.pointer,t.pointer,k)==we and nf(q.pointer,k)==wn;per[FORMS[k]]+=1;per[FORMS[8+k]]+=1;originalcalls+=2
                    for k in range(6):
                        z=WriteGuard(old,bool(i&1))
                        try:assert cf(z.pointer,q.pointer,k)==0;z.check(out);per[FORMS[2+k]]+=1;originalcalls+=1
                        finally:z.close()
                digest.update(x+y+struct.pack('<QQ',we,wn)+out)
            finally:q.close();t.close();dst.close()
        invalid=0
        for size in (0,1,15,65537):
            q=Guard(b'Q'*size,True);t=Guard(b'Y'*16,True);z=WriteGuard(b'Z'*16,True);w=WriteGuard(b'W'*size,True)
            try:
                a0=q.pointer if size else q.base;b0=w.pointer if size else w.base
                assert eq(a0,size,t.pointer,16)==eq(t.pointer,16,a0,size)==nul(a0,size)==cp(z.pointer,16,a0,size)==cp(b0,size,t.pointer,16)==INVALID
                z.check(z.data);w.check(w.data);invalid+=5
            finally:q.close();t.close();z.close();w.close()
        (me,_,_),mg=hbuild(a.compiler,d/'m',True);q=Guard(bytes(range(16)),True)
        try:assert me(q.pointer,16,q.pointer,16)==0 and eq(q.pointer,16,q.pointer,16)==1
        finally:q.close()
        peak=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert peak<2<<20
    r=dict(status='PASS',scope='Anonymous ordinary opaque16 value only: equal (first 16 bytes), copy/import/export same byte projection, zero check (first 16), explicit checked local view 16..65536, no overlapping copy. Ten original inline forms actual C and three HIA exports; no actual UUID identity, random generation, parsing, real device, security, or kernel/production. Equality not claimed constant-time.',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_whole_header_git_blob=uuid.HEADER_BLOB,original_whole_header_sha256=uuid.HEADER_SHA,original_whole_lib_blob=uuid.ORIGINAL_BLOB,original_zero_declarations_sha256=zeros,original_exact_memcmp_memcpy_sha256=defs,original_C_TU_sha256=tu,initial_C_build_failure="Original memcmp uses __visible annotation; added no-op ordinary host annotation shim, original body unchanged.",original_C_calls_by_inline=per,valid_rows=len(rows),actual_native_calls=nativecalls,actual_original_C_calls=originalcalls,invalid_adapter_no_write_or_access=invalid,compiled_wrong_equal=mg['linked_sha256'],graph=graph,result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=peak,production_symbols_replaced=0,full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(len(rows),nativecalls,originalcalls,invalid,peak)
if __name__=='__main__':main()
