#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous numeric byte permutations; strict-first and frozen complete reference corpus."""
import argparse,hashlib,json,subprocess,tempfile,sys,itertools,random
from pathlib import Path
import linux_scalar_byte_swap_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_scalar_byte_swap_values_v1'
LOCK=R/'compatibility/native-linux-scalar-byte-swap-values-v1-source-lock.json'
BASE=R/'docs/evidence/native-linux-scalar-byte-swap-values-v1.json'
OLD=('linux_scalar_byte_swap_values_v1','094717a205171bb28def01aeefe402616a781fe4dd00b96e69c2eea5b8624779','75f9384d2283ad29056ec07b41976cd7fa34f213cae29fef46492b61b4986b14')
NEW=('linux_scalar_byte_swap_half_mask_v2','b0833be23d7cdc83f38b85e3963bc711a11567d509caad11f9ccc17d9348b172','d5405a8859eb7895653237850f21b0c9d56568a460eba3b2f054051ae84a3b44')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def mathematical():
    # Single-mask identity and width-limited full-half unmasked right shift.
    checks=0;halves=0
    for width,stages in [(16,(8,)),(32,(8,16)),(64,(8,16,32)),(32,(16,)),(32,(8,))]:
        for k in stages:
            lo=sum(((1<<k)-1)<<i for i in range(0,width,2*k));hi=lo<<k
            for bit in range(width):
                x=1<<bit
                assert ((x&hi)>>k)==((x>>k)&lo);checks+=1
                if 2*k==width:assert (x>>k)==((x&hi)>>k);halves+=1
    return dict(independent_position_basis_checks=checks,full_half_right_shift_checks=halves)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--upstream-dir',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    raw=BASE.read_bytes();assert sha(raw)=='1f8b0b207db64ec56e5ec5b5f1a3d856dcf9cefe977a1af5aec1e7c4256e5d42';prior=json.loads(raw)
    rawlock=LOCK.read_bytes();assert sha(rawlock)==prior['source_lock']['sha256'];lock=json.loads(rawlock);up={}
    for path,r in lock['source_files'].items():
        b=(a.upstream_dir/r.get('local_name',Path(path).name)).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==r['git_blob'];up[path]=b
    for name,r in lock['exact_excerpts'].items():
        b=(FIX/name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and any(b in q for q in up.values())
    run(sys.executable,R/'tools/author_linux_scalar_byte_swap_half_mask_v2.py','--check')
    old=(R/'src'/(OLD[0]+'.hepta')).read_bytes();new=(R/'src'/(NEW[0]+'.hepta')).read_bytes()
    assert sha(old)==OLD[1] and sha(new)==NEW[1] 
    proof=mathematical()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);stack.NAMES=set(compare.NAMES)
        def compile_static(tag,b,pin=None):
            raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and (not pin or sha(raw)==pin)
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,5);assert st['engineering_pass']==5
            ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
            return so,raw,st,ab.read_bytes()
        parts={'old':compile_static('old',old,OLD[2]),'new':compile_static('new',new,NEW[2])}
        assert parts['old'][3]==parts['new'][3]
        refs={}
        for tag,opts in [('generic',[]),('builtin',['-D__HAVE_BUILTIN_BSWAP16__','-D__HAVE_BUILTIN_BSWAP32__','-D__HAVE_BUILTIN_BSWAP64__']),('split',['-D__SWAB_64_THRU_32__'])]:
            so=d/(tag+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*opts,FIX/'oracle.c','-o',so);refs[tag]=so
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_scalar_byte_swap_values_v1_stack.c','-o',exe,'-ldl')
        results={}
        for tag,(so,raw,st,ab) in parts.items():
            output=d/(tag+'.json');corpus=d/(tag+'.bin');args=[]
            for key,ref in refs.items():args.extend(['--original-'+key,ref])
            run(sys.executable,'-I','-S','-B',Path(compare.__file__),'--native',so,*args,'--output',output,'--corpus',corpus)
            cmp=json.loads(output.read_bytes());assert cmp==prior['comparison']
            guard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus));assert guard==prior['actual_protected_thread']
            results[tag]=dict(object_sha256=sha(raw),static_stack=st,comparison=cmp,actual_guard=guard)
        assert (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()
        muts=[('wrong-16-mask',0,b'{"value":65535}',b'{"value":255}'),('wrong-16-shift',0,b'int.shl.checked(low0,sh0)',b'int.shr.checked(low0,sh0)'),('wrong-32-byte',1,b'{"value":16711935}',b'{"value":16711934}'),('wrong-32-half',1,b'bit.or(left1,right1)',b'bit.xor(left1,left1)'),('wrong-64-width',2,b'{"value":18446744073709551615}',b'{"value":4294967295}'),('wrong-64-final',2,b'int.shl.checked(low2,sh2)',b'int.shr.checked(low2,sh2)'),('wrong-swahw-half',3,b'{"value":16}',b'{"value":8}'),('wrong-swahb-byte',4,b'{"value":8}',b'{"value":16}')]
        good=compare.native(parts['new'][0]);originals=[compare.oracle(x) for x in refs.values()];bad={}
        for tag,mode,a0,b0 in muts:
            i=new.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=new.index(b'\nend\n',i)+5;s=new[i:j];assert s.count(a0)==1
            so,obj,st,abi=compile_static(tag,new[:i]+s.replace(a0,b0)+new[j:]);f=compare.native(so)
            for m,x in compare.cases():
                want=compare.model(m,x);got=f[m](x)
                if got!=want:
                    assert m==mode and want==good[m](x) and all(z['constant'][m](x)==want for z in originals)
                    bad[tag]=dict(mode=m,value=x,expected=want,observed=got,object_sha256=sha(obj),strict_pass=st['engineering_pass']);break
            else:raise AssertionError(tag)
        out=dict(status='PASS_ORDINARY_BYTE_SWAP_HALF_MASK',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,original_receipt_sha256=sha(raw),source_lock_sha256=sha(rawlock),exact_abi_sha256=sha(parts['new'][3]),mathematical=proof,comparison=results,actual_compiled_controls=bad,scope='Only exact original anonymous numerical byte permutations. Original width masks unchanged; shared masks and full-half right shift mathematically equivalent. Prior typed object gate controls / separate actual i386 C proof remain pinned historical, not claimed rerun. No actual device/data export/real system/kernel.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],rows=prior['comparison']['actual_native_calls'],proof=proof,controls=len(bad))))
if __name__=='__main__':main()
