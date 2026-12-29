#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two original copied statistic display numeric groups, not actual stats."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-diskstat-units-v1-source-lock.json';SRC=ROOT/'src/linux_blk_diskstat_units_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U32,U64=(1<<32)-1,(1<<64)-1
HEAD='ef8a05240f1408792324d1036584e69fb1ed2fb1';BLOB='b7726b81864d67696159e8697beb1f95e26a1c63';PSHA='726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3';POBJ='a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b';SYM='native_linux_div_u64_scalar_v1'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    lock=json.loads(LOCK.read_text());commit=lock['linux_commit'];assert commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    lines=run(['git','-C',git,'ls-tree',commit,'--',*data]).decode().splitlines();assert {l.split('\t')[1]:l.split('\t')[0].split()[2] for l in lines}=={p:ident(raw)['git_blob_sha1'] for p,raw in data.items()}
    parts=[]
    for p,start,end,inc in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return parts
def oracle(b,parts,flags,label):
    code=b'#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n'+b'\n'.join(parts[:4])+b'\nstruct copied{'+parts[4]+b'};\n'
    for n,i in enumerate((5,10)):
        code+=f'void original_{n}(u64 a,u64 b,u64 c,u64 d,u32 *out) {{ struct copied stat={{.nsecs={{a,b,c,d}}}};\n'.encode()
        for index,value in enumerate(parts[i:i+5]):code+=f'out[{index}]='.encode()+value+b';\n'
        code+=b'}\n'
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);lib=C.CDLL(str(so));f,g=lib.original_0,lib.original_1
    for fn in (f,g):fn.argtypes=[C.c_uint64]*4+[C.POINTER(C.c_uint32)];fn.restype=None
    return f,g
def native(b,comp,src,provider,label,reverse=False):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));assert run(['nm','-u',obj]).decode().split()==['U',SYM]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(SYM)==2
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f,g=lib.native_linux_blk_diskstat_single_ms_value_v1,lib.native_linux_blk_diskstat_total_ms_value_v1;f.argtypes=[C.c_uint64];f.restype=C.c_uint32;g.argtypes=[C.c_uint64]*4;g.restype=C.c_uint32;return f,g,obj
def model(row):
    return (*(v//1000000&U32 for v in row),((sum(row)&U64)//1000000)&U32)
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','original','linux-git','provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;src=SRC.read_bytes();pr=a.provider.read_bytes();assert sha(pr)==PSHA and ident(pr)['git_blob_sha1']==BLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);parts=validate(a.original,a.linux_git);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        ps=[b/'provider-a.o',b/'provider-b.o']
        for q in ps:q.write_bytes(run([comp],input=pr,env={'PATH':''}));assert sha(q.read_bytes())==POBJ and not run(['nm','-u',q]).strip()
        f,g,x=native(b,comp,src,ps[0],'a');f2,g2,y=native(b,comp,src,ps[1],'b',True);assert x.read_bytes()==y.read_bytes()
        edges=(0,1,999999,1000000,1000001,(1<<32)*1000000-1,(1<<32)*1000000,(1<<32)*1000000+1,U64-1,U64)
        rows=[(a,b,c,d) for a in edges for b in edges for c in edges for d in edges];rng=random.Random(0xD157)
        rows.extend(tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(22000))
        d=H.sha256();stats={'single_narrow_wrap':0,'total_sum_wrap':0,'total_narrow_wrap':0,'sum_after_division_mismatch':0}
        for row in rows:
            expected=model(row)
            for pair in cs:
                for fn in pair:
                    out=(C.c_uint32*5)();fn(*row,out);assert tuple(out)==expected
            assert (*(f(v) for v in row),g(*row))==(*(f2(v) for v in row),g2(*row))==expected
            stats['single_narrow_wrap']+=sum(v//1000000>U32 for v in row);stats['total_sum_wrap']+=sum(row)>U64;stats['total_narrow_wrap']+=((sum(row)&U64)//1000000)>U32;stats['sum_after_division_mismatch']+=(sum(expected[:4])&U32)!=expected[4]
            d.update(struct.pack('<9Q',*row,*expected))
        assert all(stats.values())
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x],capture_output=True);assert missing.returncode!=0 and SYM.encode() in missing.stderr
        needle=b'q:u64 = int.div.checked(dividend,d)';assert needle in pr;bad=b/'provider-mut.o';bad.write_bytes(run([comp],input=pr.replace(needle,b'q:u64 = int.add.wrap(dividend,d)',1),env={'PATH':''}));m1,m2,_=native(b,comp,src,bad,'wrong');w=(999999,999999,0,0);assert (*(m1(v) for v in w),m2(*w))!=model(w)
        needle=b'sum:u64 = int.add.wrap(abc,d)';assert src.count(needle)==1;old,new,_=native(b,comp,src.replace(needle,b'sum:u64 = int.add.wrap(abc,abc)'),ps[0],'sum-mut');w=(0,0,0,1000000);assert tuple(old(v) for v in w)==model(w)[:4] and new(*w)!=model(w)[4]
        wrongtype=src.replace(b'(u64,u32) -> (u64)',b'(u64,u32) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'copied display count unit arithmetic only','four_input_rows':len(rows),'single_conversion_rows':4*len(rows),'total_conversion_rows':len(rows),**stats,'two_original_expression_groups':True,'compiler_sha256':PIN,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':5,'provider_repository_commit':HEAD,'provider_git_blob':BLOB,'provider_source_sha256':PSHA,'provider_object_sha256':POBJ,'actual_objects':2,'caller_relocations':2,'direct_relocations':2,'cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'missing_provider_link_refused':True,'wrong_same_symbol_provider_detected':True,'compiled_sum_mutation_detected':True,'sum_mutation_independent_single_unchanged':True,'typed_mismatch_refused':True,'real_display_or_logs':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
