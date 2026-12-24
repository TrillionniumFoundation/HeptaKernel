#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied code units only, original seven-bit conversion."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-utfseven-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_utfseven_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
GET='native_linux_get_unaligned_le16_v1';PRINT='native_linux_isprint_v1'
PROVIDERS=[
 ('e92c01b757c0419a53a4604a61487a661a639cce','85a3b3626d227464a255cff9bcd17dd820f42f06','5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d','541961b4ed684442a8836cc193dbcb508c99aabef9c0ae9cc51873a62bdc835b'),
 ('cd704daf195dc8a7933b5205c0e522e3b42752fa','9edff484ec422d34166cf933514ea461086f884d','28ace1400a8368ceab07b4546f97afedafb250c0d5c0877a9002318d88cd6d84','76a8c632f5953ff506470e08af1b2096e4085a1118c34dd5baa9591f6186be8c')]
ERR=(1<<64)-22
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    parts=[]
    for path,start,end,include in lock['extraction_rules']:
        raw=data[path];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if include else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n';assert ident(ret)=={k:v for k,v in f.items() if k!='path'}
    return ret
def oracle(b,src,flags,label):
    code=b"""
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t __le16;
_Static_assert(__BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"LE host");
#define le16_to_cpu(x) (x)
"""+src+b"""
void original(const u8 *input, unsigned int count, u8 *out) {
  __le16 words[64];
  memcpy(words,input,count*2);
  utf16_le_to_7bit(words,count,out);
}
"""
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared','-Wl,-Bsymbolic',c,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_uint32,C.c_void_p];f.restype=None;return f
def cref(f,row):
    inp=C.create_string_buffer(row);out=C.create_string_buffer(b'\xaa'*(len(row)//2+1));f(inp,len(row)//2,out);return bytes(out)[:len(row)//2+1]
def model(row):
    values=[row[i]&127 for i in range(0,len(row),2)]
    return bytes(c if c==0 or 32<=c<127 else 33 for c in values)+b'\0'
def call(f,row,il=None,ol=None,skew=0):
    off=24+skew;need=len(row)//2+1
    inp=C.create_string_buffer(b'\x81'*off+row+b'\x61'*200);out=C.create_string_buffer(b'\xaa'*(off+200))
    bi,bo=bytes(inp),bytes(out);rc=f(C.addressof(inp)+off,len(row) if il is None else il,C.addressof(out)+off,need if ol is None else ol);now=bytes(out)
    assert bytes(inp)==bi and now[:off]==bo[:off] and now[off+need:]==bo[off+need:]
    if rc:assert now==bo;return rc,None
    return rc,now[off:off+need]
def compile_obj(b,comp,src,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));return obj
def link(b,label,objects):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objects]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_utfseven_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','build','get-provider','print-provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;a.build.mkdir(parents=True,exist_ok=True)
    source=SRC.read_bytes();ps=[a.get_provider.read_bytes(),a.print_provider.read_bytes()]
    for raw,(_,blob,src,_) in zip(ps,PROVIDERS):assert sha(raw)==src and ident(raw)['git_blob_sha1']==blob
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);ref=validate(a.original);cs=[oracle(b,ref,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        sets=[[compile_obj(b,comp,raw,label+str(i)) for i,raw in enumerate([source,*ps])] for label in ('cold-a','cold-b')]
        assert all(x.read_bytes()==y.read_bytes() for x,y in zip(*sets));x,y=sets
        for obj,pin in zip(x[1:],PROVIDERS):assert sha(obj.read_bytes())==pin[3] and not run(['nm','-u',obj]).strip()
        rel=run(['readelf','-Wr',x[0]]).decode();assert rel.count('R_X86_64_PLT32')==2 and rel.count(GET)==rel.count(PRINT)==1
        f,g=link(b,'forward',x),link(b,'reverse',y[::-1])
        rows=[struct.pack('<H',i) for i in range(65536)]
        rng=random.Random(0x7E7);rows.extend(rng.randbytes(2*(i%65)) for i in range(8192))
        d=H.sha256();unit_count=0;zero=0;nonprint=0
        for k,row in enumerate(rows):
            expected=model(row);assert all(cref(c,row)==expected for c in cs)
            assert call(f,row,skew=k%8)==call(g,row,skew=k%8)==(0,expected)
            d.update(struct.pack('<I',len(row))+row+expected);unit_count+=len(row)//2
            zero+=sum(v==0 for v in expected[:-1]);nonprint+=sum((row[i]&127) not in (0,*range(32,127)) for i in range(0,len(row),2))
        refusals=0
        for row in (b'',b'\x61\0',bytes(128),bytes(130)):
            for il in sorted({0,1,2,3,len(row),max(0,len(row)-1),len(row)+1,129,130}):
                for ol in sorted({0,1,2,3,len(row)//2+1,65,66}):
                    if il<=128 and il%2==0 and ol==il//2+1:continue
                    # Actual allocated input includes sentinel padding; refused by shape before reads.
                    for fn in (f,g):
                        assert call(fn,row,il=il,ol=ol)==(ERR,None);refusals+=1
        for ix,symbol in ((1,GET),(2,PRINT)):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[o for j,o in enumerate(x) if j!=ix]],capture_output=True)
            assert r.returncode!=0 and symbol.encode() in r.stderr
        # Compiled wrong same-symbol provider witnesses.
        for i,(sym,needle,repl,witness) in enumerate(((GET,b'{"value":false}',b'{"value":true}',b'A\0'),(PRINT,b'mask:u64 = const() {"value":151}',b'mask:u64 = const() {"value":0}',b'A\0'))):
            raw=ps[i];start=raw.index(b'fn '+sym.encode()+b'(');end=raw.index(b'\nend\n',start);target=raw[start:end];assert target.count(needle)==1
            bad=compile_obj(b,comp,raw[:start]+target.replace(needle,repl)+raw[end:],'bad'+str(i));objs=x[:];objs[i+1]=bad;mut=link(b,'mut'+str(i),objs)
            assert call(mut,witness)!=(0,model(witness)) and call(mut,b'')==(0,b'\0')
            if i==1:assert call(mut,b'\0\x80')==(0,b'\0\0')
        badtype=source.replace(b'(readbuf,u64) -> (u64)',b'(readbuf,u64) -> (u32)',1);r=S.run([str(comp)],input=badtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'synthetic copied code-unit seven-bit mapping only','comparison_rows':len(rows),'single_code_unit_rows':65536,'actual_units_per_link':unit_count,'embedded_zero_units':zero,'nonprintable_substitutions':nonprint,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x[0].read_bytes()),'get_provider_repository_commit':PROVIDERS[0][0],'get_provider_git_blob':PROVIDERS[0][1],'get_provider_source_sha256':PROVIDERS[0][2],'get_provider_object_sha256':PROVIDERS[0][3],'print_provider_repository_commit':PROVIDERS[1][0],'print_provider_git_blob':PROVIDERS[1][1],'print_provider_source_sha256':PROVIDERS[1][2],'print_provider_object_sha256':PROVIDERS[1][3],'source_lock_sha256':sha(LOCK.read_bytes()),'actual_objects':3,'caller_relocations':2,'direct_relocations':2,'cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'shape_no_write_refusals':refusals,'missing_provider_link_refusals':2,'wrong_same_symbol_providers_detected':2,'zero_length_bypass':True,'zero_unit_print_bypass':True,'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
