#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first fixed golden-ratio integer low-product identity; no pointer, table or security use."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_integer_hash_copied_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1];FIX=R/'tests/fixtures/linux_integer_hash_copied_values_v1';BASE=R/'docs/evidence/native-linux-integer-hash-copied-values-v1.json';LOCK=R/'compatibility/native-linux-integer-hash-copied-values-v1-source-lock.json'
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';PINS={'old':('linux_integer_hash_copied_values_v1','f9a35564b64a1833a767f4e1d2a1ba3e90e785146b0740d59ecebad5c70647ef','35d5bc2a376d24b482115477e4f4b529bf31a7a9596f3ae7a3d57d453c77516e'),'new':('linux_integer_low_product_v2','954a75b3d49c721ccf0b91a8e625b8ed1c803ae4f04b499cafe43ab35681ccbf','578a49d8a838bb1c8382d456ff58dd8581755adba5c7e64c30c90b5b33f5c5a0')}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),capture_output=True,check=True,timeout=180,**kw).stdout
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--upstream-dir',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    raw=BASE.read_bytes();assert sha(raw)=='0565f4460556b66a8d755de1a3e9510f5326647470e7782cc0d1fa3f646ed111';prior=json.loads(raw);l=LOCK.read_bytes();assert sha(l)==prior['source_lock']['sha256'];lk=json.loads(l);up=[]
    for path,r in lk['source_files'].items():
        b=(a.upstream_dir/Path(path).name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and git(b)==r['git_blob'];up.append(b)
    for n,r in lk['exact_excerpts'].items():
        b=(FIX/n).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and any(b in x for x in up)
    sources={k:(R/'src'/(r[0]+'.hepta')).read_bytes() for k,r in PINS.items()};assert all(sha(v)==PINS[k][1] for k,v in sources.items());run(sys.executable,R/'tools/author_linux_integer_low_product_v2.py','--check');split=b'fn native_linux_hash32_slice_value_v1(';assert sources['old'].split(split)[1]==sources['new'].split(split)[1]
    basis=0
    for v in [0,(1<<64)-1]+[1<<i for i in range(64)]+[((1<<64)-1)^(1<<i) for i in range(64)]+list(range(65536)):
        x=((v*cmp.G32)&cmp.MASK)&cmp.M32;assert x==((v&cmp.M32)*cmp.G32)&cmp.M32;basis+=1
    stack.NAMES=set(cmp.NAMES)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)
        def build(tag,raw,pin=None):
            b=run(c,input=raw,env={'PATH':''});assert b==run(c,input=raw,env={'PATH':''}) and (pin is None or sha(b)==pin);o=d/(tag+'.o');o.write_bytes(b);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();st=stack.analyze(so,4);assert st['engineering_pass']==4;ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),o,d/(tag+'-copy.o'));assert o.read_bytes()==b;return so,st,ab.read_bytes(),sha(b)
        parts={k:build(k,b,PINS[k][2]) for k,b in sources.items()};assert parts['old'][2]==parts['new'][2];refs={};ubs=[]
        for bits in (32,64):
            so=d/(str(bits)+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DBITS_PER_LONG={bits}',FIX/'oracle.c','-o',so);refs[bits]=so
            ub=d/('ub'+str(bits));run('gcc','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DBITS_PER_LONG={bits}','-DUB_CONTROL',FIX/'oracle.c','-o',ub)
            for w,b in ((32,0),(32,33),(64,0),(64,bits+1)):
                z=subprocess.run([str(ub),str(w),str(b)],capture_output=True,timeout=10);assert z.returncode!=0 and b'shift exponent' in z.stderr;ubs.append(dict(profile=bits,width=w,bits=b,exit=z.returncode,diagnostic='shift exponent out of range'))
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_integer_hash_copied_values_v1_stack.c','-o',exe,'-ldl');res={}
        for tag,(so,st,abi,ob) in parts.items():
            out=d/(tag+'.json');corpus=d/(tag+'.bin');run(sys.executable,'-I','-S','-B',Path(cmp.__file__),'--native',so,'--original-32',refs[32],'--original-64',refs[64],'--output',out,'--corpus',corpus);j=json.loads(out.read_bytes());assert j==prior['comparison'];g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus));assert g==prior['actual_protected_thread'];res[tag]=dict(object_sha256=ob,static_stack=st,comparison=j,guard=g)
        assert (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()
        muts=[('wrong-golden32',0,b'{"value":1640531527}',b'{"value":1640531526}'),('wrong-hash32-bound',1,b'compare.le(bits,max)',b'compare.lt(bits,max)'),('wrong-hash32-shift',1,b'int.shr.checked(raw,shift)',b'int.shl.checked(raw,shift)'),('wrong-golden64',2,b'{"value":7046029254386353131}',b'{"value":7046029254386353130}'),('wrong-hash64-bound',2,b'compare.le(bits,max)',b'compare.lt(bits,max)'),('wrong-hash64-truncation',2,b'bit.and(raw,mask)',b'bit.or(raw,mask)'),('wrong-32math-xor',3,b'bit.xor(low,highhash)',b'bit.or(low,highhash)'),('wrong-32math-bound',3,b'compare.le(bits,max)',b'compare.lt(bits,max)')];good=cmp.native(parts['new'][0]);cs={k:cmp.oracle(v) for k,v in refs.items()};neg={}
        for label,m,aa,bb in muts:
            new=sources['new'];i=new.index(b'fn '+cmp.NAMES[m].encode()+b'(');j=new.index(b'\nend\n',i)+5;r=new[i:j];assert r.count(aa)==1;so,st,_,h=build(label,new[:i]+r.replace(aa,bb)+new[j:]);bad=cmp.native(so)
            for mode,v,bits in cmp.cases():
                valid,want=cmp.model(mode,v,bits);got=cmp.invoke(bad,mode,v,bits)
                if got!=want:
                    assert cmp.invoke(good,mode,v,bits)==want
                    if valid:
                        if mode==0:assert all(x[0](v)==want for x in cs.values())
                        elif mode==1:assert all(x[1](v,bits)==want for x in cs.values())
                        else:assert cs[64 if mode==2 else 32][2](v,bits)==want
                    neg[label]=dict(mode=mode,value=v,bits=bits,expected=want,observed=got,strict_pass=st['engineering_pass'],object_sha256=h);break
            else:raise AssertionError(label)
        out=dict(status='PASS_ORDINARY_INTEGER_LOW_PRODUCT',compiler_sha256=C,decoder_sha256=DEC,pins=PINS,original_receipt_sha256=sha(raw),original_lock_sha256=sha(l),exact_abi_sha256=sha(parts['old'][2]),proof_basis_values=basis,results=res,original_C_UB_controls=ubs,actual_source_controls=neg,scope='Fixed copied ordinary mathematical integer product. No change to any output or original bit-width validity checks, no pointer/table/actual hash table or security use. Three other original bodies unchanged. Complete original four-export strict graph before each native call. Original C BITS_PER_LONG host profiles are the original host configurations, not actual i386. Historical typed/raw controls not rerun. No production/kernel.',full_linux='HOLD')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],proof=basis,controls=len(neg))))
if __name__=='__main__':main()
