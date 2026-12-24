#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied variable-width number only; no disk or partition access."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-ldm-number-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_ldm_number_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
MAX=(1<<64)-1
ERR=(1<<64)-22
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    f=lock['fixture'];data=(ROOT/f['path']).read_bytes();assert ident(data)=={k:v for k,v in f.items() if k!='path'}
    items={}
    for name,want in lock['upstream'].items():
        raw=(original/lock.get('source_basenames',{}).get(name,Path(name).name)).read_bytes()
        assert ident(raw)==want;items[name]=raw
    parts=[]
    for name,start,end,include in lock['extraction_rules']:
        b=items[name];i=b.index(start.encode());j=b.index(end.encode(),i);parts.append(b[i:j+len(end.encode()) if include else j])
    assert b'\n\n'.join(parts)+b'\n'==data
    return data
def oracle(build,functions,flags,label):
    code=b"""
#include <stdint.h>
#include <stdlib.h>
typedef uint64_t u64;
typedef uint8_t u8;
static unsigned int diagnostics;
#define BUG_ON(x) do { if(x) abort(); } while(0)
#define ldm_error(...) do { diagnostics++; } while(0)
"""+functions+b"""
void original(const unsigned char *bytes,u64 *out) {
  diagnostics=0;out[0]=ldm_get_vnum(bytes);out[1]=diagnostics;
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    b=(C.c_ubyte*len(row)).from_buffer_copy(row);out=(C.c_uint64*2)()
    f(b,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_ldm_number_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=None,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+row+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,len(row) if il is None else il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def model(row):
    width=row[0]
    return (0,1) if width==0 or width>8 else (int.from_bytes(row[1:width+1],'big'),0)
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    rng=random.Random(0x1D4)
    rows=[]
    for width in range(256):
        low=1+width if 1<=width<=8 else 1
        for length in range(low,10):
            for fill in (0,1,127,128,255):
                rows.append(bytes([width])+bytes([fill])*(length-1))
            rows.append(bytes([width])+rng.randbytes(length-1))
    for width in range(1,9):
        for bit in range(width*8):
            rows.append(bytes([width])+(1<<bit).to_bytes(width,'big'))
    for _ in range(16000):
        width=rng.randrange(1,9);rows.append(bytes([width])+rng.randbytes(rng.randrange(width,9)))
    d=H.sha256();stats={'illegal_marker':0,'valid_width_8':0,'valid_zero':0,'extra_tail_ignored':0,'value_above_i64':0}
    for idx,row in enumerate(rows):
        expected=model(row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<Q',len(row))+row+struct.pack('<2Q',*expected))
        width=row[0];value,diag=expected
        stats['illegal_marker']+=diag;stats['valid_width_8']+=width==8;stats['valid_zero']+=value==0 and diag==0
        stats['extra_tail_ignored']+=diag==0 and len(row)>width+1;stats['value_above_i64']+=value>=1<<63
    assert all(stats.values()),stats
    shapes=0
    for row in (bytes([8])+bytes(8),bytes([0])+bytes(8)):
        for il in (0,9,10,64):
            for ol in (0,1,15,16,17,32):
                if (il,ol)!=(9,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    shortages=[]
    for width in range(1,9):
        for length in range(1,width+1):
            row=bytes([width])+rng.randbytes(length-1);shortages.append(row)
    for idx,row in enumerate(shortages):assert call(f,row,skew=idx%8)==(ERR,None)
    mutations={
      'byte_shift':(b'const() {"value":8}',b'const() {"value":7}',bytes([2,1,2])),
      'byte_or':(b'bit.or(shifted,widened)',b'bit.and(shifted,widened)',bytes([2,1,2])),
      'width_zero':(b'compare.ne(width,z)',b'compare.eq(width,z)',bytes([1,7])),
      'too_large_marker':(b'compare.le(width,max)',b'compare.lt(width,max)',bytes([8])+bytes([2])*8),
      'illegal_diagnostic':(b'yes:u64 = const() {"value":1}',b'yes:u64 = const() {"value":0}',bytes([9]))}
    # Disambiguate the shift constant from the byte-width and output offsets.
    mutations['byte_shift']=(b'eight:u64 = const() {"value":8}',b'eight:u64 = const() {"value":7}',bytes([2,1,2]))
    detected=[]
    for name,(old,new,row) in mutations.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'synthetic copied LDM BE number only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'truncated_valid_width_refusals':len(shortages),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
