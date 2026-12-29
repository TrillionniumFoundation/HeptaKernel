#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied signed relative-offset arithmetic only; no disk or partition access."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-ldm-relative-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_ldm_relative_v1.hepta'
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
#define ldm_error(...) do { diagnostics++; } while(0)
"""+functions+b"""
void original(const unsigned char *bytes,int buflen,int base,int offset,u64 *out) {
  diagnostics=0;out[0]=(uint32_t)ldm_relative(bytes,buflen,base,offset);out[1]=diagnostics;
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_int32,C.c_int32,C.c_int32,C.POINTER(C.c_uint64)];f.restype=None;return f
def cref(f,row):
    size,base,offset,present,record=row
    b=(C.c_ubyte*size).from_buffer_copy(record[:size]);out=(C.c_uint64*2)()
    f(b if present else None,size,sgn(base),sgn(offset),out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_ldm_relative_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
U32=(1<<32)-1
I32MIN=-(1<<31)
I32MAX=(1<<31)-1
def sgn(raw):return raw if raw<=I32MAX else raw-(1<<32)
def call(f,row,il=96,ol=16,skew=0):
    size,base,offbits,present,record=row;off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<4Q',size,base,offbits,present)+record+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def model(size,base,offset,present,record):
    base,offset=sgn(base),sgn(offset)
    base+=offset
    if not I32MIN<=base<=I32MAX:return None,'initial_signed_overflow'
    diagnostics=int(not present)+int(offset<0)+int(base>size)
    if diagnostics:return (U32,diagnostics),'early_error'
    if base<0:return None,'negative_index'
    if base==size:return None,'one_past_index'
    marker=record[base]
    if base+marker>=size:return (U32,1),'marker_extent_error'
    result=marker+offset+1
    if result>I32MAX:return None,'result_signed_overflow'
    return (result,0),'success'
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    rng=random.Random(0x1D4A)
    edges=(I32MIN,I32MIN+1,-I32MAX,-I32MAX+1,-65,-64,-1,0,1,2,31,32,63,64,65,I32MAX-1,I32MAX)
    rows=[]
    for size in (0,1,2,31,32,63,64):
        for base in edges:
            for off in edges:
                for present in (0,1):
                    for marker in (0,1,31,63,255):
                        rows.append((size,base&U32,off&U32,present,bytes([marker])*64))
    for _ in range(16000):
        rows.append((rng.randrange(65),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(2),rng.randbytes(64)))
        rows.append((rng.randrange(65),rng.randrange(-64,65)&U32,rng.randrange(-64,65)&U32,rng.randrange(2),rng.randbytes(64)))
    d=H.sha256();stats={k:0 for k in ('initial_signed_overflow','negative_index','one_past_index','result_signed_overflow','early_error','marker_extent_error','success','multiple_diagnostics','triple_diagnostics')}
    defined=0
    for idx,row in enumerate(rows):
        expected,kind=model(*row);stats[kind]+=1
        if expected is None:
            assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(ERR,None),row
            continue
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<4Q',*row[:4])+row[4]+struct.pack('<2Q',*expected))
        defined+=1;stats['multiple_diagnostics']+=expected[1]>1;stats['triple_diagnostics']+=expected[1]==3
    assert all(stats.values()),stats
    base=(64,0,0,1,bytes(64));shapes=0
    for row in (base,(0,U32,U32,0,bytes(64))):
        for il in (0,1,95,96,97,128):
            for ol in (0,1,15,16,17,32):
                if (il,ol)!=(96,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j,values in ((0,(65,1<<32,MAX)),(1,(1<<32,MAX)),(2,(1<<32,MAX)),(3,(2,MAX))):
        for value in values:
            row=list(base);row[j]=value;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    mutations={
      'missed_overflow_gate':(b'bool.and(same,diff)',b'bool.or(same,diff)',base),
      'missing_early_diagnostic':(b'int.add.wrap(diag1,bd)',b'int.add.wrap(diag1,od)',(0,1,0,0,bytes(64))),
      'extent_off_by_one':(b'compare.lt(end,ml)',b'compare.le(end,ml)',(1,0,0,1,bytes([1])*64)),
      'relative_off_by_one':(b'int.add.wrap(sum1,rone)',b'int.add.wrap(sum1,rm)',base),
      'signed_result_strict_limit':(b'compare.le(total,signedmax)',b'compare.lt(total,signedmax)',(1,(-I32MAX+1)&U32,I32MAX-1,1,bytes(64)))}
    detected=[]
    for name,(old,new,row) in mutations.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        result,kind=model(*row);assert result is not None,kind
        assert call(mut,row)!=(0,result),name;detected.append(name)
    receipt={'status':'PASS','scope':'synthetic copied LDM signed relative offset only','comparison_rows':defined,**stats,
      'shape_refusals':shapes,'shape_field_domain_refusals':len(invalid),'undefined_source_domain_refusals':len(rows)-defined,'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
