#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Optional shift-equivalent scalar page count; never allocates or accesses devices."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile,statistics as T
from pathlib import Path
import test_linux_blk_sector_page_values_v1_native as old
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/linux_blk_sector_page_shift_values_v1.hepta'
SYM='native_linux_blk_sector_page_count_value_v1';OLDOBJ='f796838da8db0f31ed825ab91ea2716f444b9525a2af28b664cff4b94be2973f';OLDHASH='459f2048c9caaf23acebdc83727dd6846d7d4ded2d8e56e4a1a363285a1fd5ce';DIG='6da45dfe7beb5f427c35851af3fb399b0aaf5c034ae04cf2c4fa48b931074996'
sha,run=old.sha,old.run
def optional(b,comp,src,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));assert not run(['nm','-u',obj]).strip()
    assert run(['nm','-g','--defined-only',obj]).decode().split()[-1]==SYM
    assert 'R_X86_64_PLT32' not in run(['readelf','-Wr',obj]).decode()
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_sector_page_count_value_v1;f.argtypes=[C.c_uint64,C.c_uint32];f.restype=C.c_uint32
    return f,obj
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build','provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==old.PIN
    raw=old.validate(a.original,a.linux_git);src=SRC.read_bytes();hist=old.SRC.read_bytes();pr=a.provider.read_bytes()
    assert sha(hist)==OLDHASH and sha(pr)==old.PSHA and old.ident(pr)['git_blob_sha1']==old.BLOB
    expected=hist.replace(b'import native_linux_div64_u64_scalar_v1(u64,u64) -> (u64) effects(trap)\n',b'').replace(b'count:u64 = call(rounded,divisor) {"function":"native_linux_div64_u64_scalar_v1"}',b'count:u64 = int.shr.checked(rounded,shift)')
    assert expected==src
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);provider=b/'provider.o';provider.write_bytes(run([comp],input=pr,env={'PATH':''}));assert sha(provider.read_bytes())==old.POBJ
        f,x=old.native(b,comp,hist,provider,'historical');assert sha(x.read_bytes())==OLDOBJ
        g,y=optional(b,comp,src,'shift_a');h,z=optional(b,comp,src,'shift_b');assert y.read_bytes()==z.read_bytes() and y.with_suffix('.so').read_bytes()==z.with_suffix('.so').read_bytes()
        cs={p:[old.oracle(b,raw,fl,label,p) for fl,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))] for p in old.PROFILES}
        rng=random.Random(0x5ECB);d=H.sha256();nrows=wrap=near=0
        for p in old.PROFILES:
            unit=2**(p-9);vals=[*range(0,unit*258+1),*[old.U64-j for j in range(unit*2+2)],*[rng.randrange(1<<64) for _ in range(16000)]]
            for n in vals:
                expected=old.model(n,p);assert f(n,p)==g(n,p)==h(n,p)==expected and all(c(n)==expected for c in cs[p])
                nrows+=1;wrap+=n+unit-1>old.U64;near+=n!=0 and expected==0;d.update(struct.pack('<3Q',n,p,expected))
        assert d.hexdigest()==DIG and nrows==91689 and wrap==near==165
        invalid=[*range(12),13,15,17,31,63,old.U32]
        for p in invalid:
            for n in (0,1,old.U64):assert f(n,p)==g(n,p)==h(n,p)==old.U32
        for i,(needle,repl,row) in enumerate(((b'int.shr.checked(rounded,shift)',b'int.shr.checked(cs,shift)',(1,12)),(b'int.sub.wrap(sum,one)',b'int.sub.wrap(cs,one)',(1,12)),(b'max:u64 = const() {"value":256}',b'max:u64 = const() {"value":255}',(2048,12)))):
            assert src.count(needle)==1;bad,_=optional(b,comp,src.replace(needle,repl),'mut'+str(i));assert bad(*row)!=old.model(*row) and all(bad(1,p)==old.U32 for p in invalid)
        double=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'both.so',x,provider,y],capture_output=True);assert double.returncode!=0 and b'multiple definition' in double.stderr and SYM.encode() in double.stderr
        harness=ROOT/'tests/linux_blk_sector_page_shift_host_v1.c';exe=b/'bench';run(['gcc','-O2','-Wall','-Wextra','-Werror',harness,'-ldl','-o',exe])
        timing=[];checksum=None;calls=4096*32
        for index,order in enumerate(('ABBABAABABBABAAB','BAABABBABAABABBA')):
            r=S.run([str(exe),str(x.with_suffix('.so')),str(y.with_suffix('.so')),order],capture_output=True,check=True,timeout=30);assert not r.stderr
            lines=[(k,int(ns),dig) for k,ns,dig in (l.split(',') for l in r.stdout.decode().splitlines())];assert ''.join(k for k,_,_ in lines)==order
            checks={dig for _,_,dig in lines};assert len(checks)==1
            if checksum is None:checksum=checks.pop()
            else:assert checks=={checksum}
            med={v:T.median(ns for k,ns,_ in lines if k==v)/calls for v in 'AB'}
            ratios=[]
            for j in range(0,16,4):
                q=lines[j:j+4];ratios.append(T.mean(ns for k,ns,_ in q if k=='B')/T.mean(ns for k,ns,_ in q if k=='A'))
            timing.append({'process':index+1,'order':order,'median_ns_per_entry':med,'shift_over_historical':med['B']/med['A'],'paired_block_ratios':ratios,'stdout_sha256':sha(r.stdout)})
            (a.build/f'host_stdout_{index+1}.txt').write_bytes(r.stdout)
        receipt={'status':'PASS','scope':'copied integer power-of-two division identity only; no allocation','original_comparison_rows':nrows,'wrap_rows':wrap,'near_wrap_zero':near,'invalid_profile_refusals_per_native':len(invalid)*3,'historical_transcript_sha256':DIG,'historical_original_profiles':['O0','O2','O2-UBSan'],'historical_source_sha256':OLDHASH,'historical_object_sha256':OLDOBJ,'historical_provider_sha256':old.POBJ,'historical_commit':'1fb3ef6b22e3cd6545cb6c55337a1da869bb5724','optional_source_sha256':sha(src),'optional_object_sha256':sha(y.read_bytes()),'optional_elf_sha256':sha(y.with_suffix('.so').read_bytes()),'optional_native_imports':0,'optional_direct_relocations':0,'compiler_sha256':old.PIN,'both_optional_cold_outputs_equal':True,'compiled_optional_mutants_detected':3,'old_and_optional_duplicate_symbol_refused':True,'host_harness_sha256':sha(harness.read_bytes()),'host_rows':4096,'host_calls_per_timed_round':calls,'host_total_timed_calls':calls*32,'host_checksum':checksum,'host_processes':timing,'host_performance_only':True,'actual_allocations':0,'live_block_devices_accessed':0,'production_integration':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
