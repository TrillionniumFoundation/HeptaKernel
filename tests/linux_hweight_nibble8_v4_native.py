#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Packed nibble table for isolated anonymous unsigned 8-bit values; strict-first original full corpus."""
import argparse,hashlib,json,subprocess,tempfile,sys,itertools,random
from pathlib import Path
import linux_hweight_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_hweight_values_v1'
LOCK=R/'compatibility/native-linux-hweight-values-v1-source-lock.json'
BASE=R/'docs/evidence/native-linux-hweight-values-v1.json'
OLD=('linux_hweight_values_v1','90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc')
MID=('linux_hweight_sum_product_v2','b770fb4fa9a9cc6bf5dcbf8694e3ec30ede3d9dfb69126f1aee9265177512506','4a1d4c18040f44e3c290d5f9e20805ec10343a9c3217beb579ccb7756db11eb4')
NEW=('linux_hweight_nibble8_v4','a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed','c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def mathematical():
    table=sum(i.bit_count()<<(4*i) for i in range(16))
    for i in range(16):assert ((table>>(4*i))&15)==i.bit_count() and ((table>>(4*i))&7)==i.bit_count()
    total={}
    for w in (8,):
        mask=(1<<w)-1;count=0
        for value in range(mask+1):
            for x in (value,value|(0xffffffffffffffff^mask)):
                parts=[(table>>(4*((x>>(4*i))&15)))&7 for i in range(w//4)]
                assert all(0<=k<=4 for k in parts) and sum(parts)==value.bit_count();count+=1
        total[str(w)]=count
    return dict(table=table,exhaustive_width_with_high_zero_and_one=total,maximum_table_shift=60,maximum_result=8)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--upstream-dir',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    raw=BASE.read_bytes();assert sha(raw)=='52b3ec277b947eb05a39056bb88ad34eddd001325c4e33b0fc3eb4bc8145afab';prior=json.loads(raw)
    rawlock=LOCK.read_bytes();assert sha(rawlock)==prior['source_lock']['sha256'];lock=json.loads(rawlock);up={}
    for path,r in lock['source_files'].items():
        b=(a.upstream_dir/Path(path).name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==r['git_blob'];up[path]=b
    for name,r in lock['exact_excerpts'].items():
        b=(FIX/name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and any(b in q for q in up.values())
    run(sys.executable,R/'tools/author_linux_hweight_nibble8_v4.py','--check')
    old=(R/'src'/(OLD[0]+'.hepta')).read_bytes();mid=(R/'src'/(MID[0]+'.hepta')).read_bytes();new=(R/'src'/(NEW[0]+'.hepta')).read_bytes()
    assert sha(old)==OLD[1] and sha(mid)==MID[1] and sha(new)==NEW[1] and mid.split(b'fn native_linux_hweight16_value_v1(')[1]==new.split(b'fn native_linux_hweight16_value_v1(')[1]
    proof=mathematical()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);stack.NAMES=set(compare.NAMES)
        def compile_static(tag,b,pin=None):
            raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and (not pin or sha(raw)==pin)
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,4);assert st['engineering_pass']==4
            ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
            return so,raw,st,ab.read_bytes()
        parts={'old':compile_static('old',old,OLD[2]),'mid':compile_static('mid',mid,MID[2]),'new':compile_static('new',new,NEW[2])}
        assert parts['old'][3]==parts['mid'][3]==parts['new'][3]
        for n in compare.NAMES[1:]:assert parts['mid'][2]['entries'][n]['native_SP_excursion_bound']==parts['new'][2]['entries'][n]['native_SP_excursion_bound']
        refs={}
        for bits in (32,64):
            for fast in (0,1):
                tag=f'{bits}-{fast}';so=d/(tag+'.so');opts=['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'] if fast else []
                run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DBITS_PER_LONG={bits}',*opts,FIX/'oracle.c','-o',so);refs[tag]=so
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_hweight_values_v1_stack.c','-o',exe,'-ldl')
        results={}
        for tag,(so,raw,st,ab) in parts.items():
            output=d/(tag+'.json');corpus=d/(tag+'.bin');args=[]
            for key,ref in refs.items():args.extend(['--original-'+key,ref])
            run(sys.executable,'-I','-S','-B',Path(compare.__file__),'--native',so,*args,'--output',output,'--corpus',corpus)
            cmp=json.loads(output.read_bytes());assert cmp==prior['comparison']
            guard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus));assert guard==prior['actual_protected_thread']
            results[tag]=dict(object_sha256=sha(raw),static_stack=st,comparison=cmp,actual_guard=guard)
        assert (d/'old.bin').read_bytes()==(d/'mid.bin').read_bytes()==(d/'new.bin').read_bytes()
        muts=[('wrong-8-table',0,b'{"value":4841987667533046032}',b'{"value":4841987667533046033}'),('wrong-8-nibble',0,b'  nibble:u64 = const() {"value":15}',b'  nibble:u64 = const() {"value":14}'),('wrong-16-input',1,b'  mask:u64 = const() {"value":65535}',b'  mask:u64 = const() {"value":255}'),('wrong-16-nibble',1,b'int.add.wrap(counts4,sh4)',b'int.sub.wrap(counts4,sh4)'),('wrong-32-aggregation',2,b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)'),('wrong-32-mask',2,b'  m33:u64 = const() {"value":858993459}',b'  m33:u64 = const() {"value":858993458}'),('wrong-64-upper',3,b'  byte_sum_factor:u64 = const() {"value":72340172838076673}',b'  byte_sum_factor:u64 = const() {"value":72340172838076672}'),('wrong-64-result',3,b'bit.and(sum_shifted,lowbyte)',b'bit.xor(sum_shifted,sum_shifted)')]
        good=compare.native(parts['new'][0]);originals=[compare.oracle(x) for x in refs.values()];bad={}
        for tag,mode,a0,b0 in muts:
            i=new.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=new.index(b'\nend\n',i)+5;s=new[i:j];assert s.count(a0)==1
            so,obj,st,abi=compile_static(tag,new[:i]+s.replace(a0,b0)+new[j:]);f=compare.native(so)
            for m,x in compare.cases():
                want=compare.model(m,x);got=f[m](x)
                if got!=want:
                    assert m==mode and want==good[m](x) and all(z['const'][m](x)==want for z in originals)
                    bad[tag]=dict(mode=m,value=x,expected=want,observed=got,object_sha256=sha(obj),strict_pass=st['engineering_pass']);break
            else:raise AssertionError(tag)
        out=dict(status='PASS_ORDINARY_HWEIGHT_NIBBLE8_ONLY',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,mid=MID,new=NEW,original_receipt_sha256=sha(raw),source_lock_sha256=sha(rawlock),exact_abi_sha256=sha(parts['new'][3]),mathematical=proof,comparison=results,actual_compiled_controls=bad,scope='Only the exact original anonymous numerical hamming weights of width 8/16/32/64. Only 8-bit packed nibble table; 16-bit original and 32/64 prior sum-product bodies retained unchanged. Original baseline and preceding candidate both independently rerun. Prior original typed object gate controls and separate actual i386 C proof remain pinned historical, not claimed rerun. C BITS_PER_LONG configurations here are exact original host profiles, not actual i386. No actual bitmap/device/data export/system/kernel.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],rows=prior['comparison']['actual_native_calls'],proof=proof,controls=len(bad))))
if __name__=='__main__':main()
