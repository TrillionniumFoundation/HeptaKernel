#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first ordinary bit-value reversal with the full frozen original numeric corpus."""
import argparse,hashlib,json,subprocess,tempfile,sys,struct
from pathlib import Path
import linux_bit_reverse_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_bit_reverse_values_v1'
LOCK=R/'compatibility/native-linux-bit-reverse-values-v1-source-lock.json'
BASE=R/'docs/evidence/native-linux-bit-reverse-values-v1.json'
OLD=('linux_bit_reverse_values_v1','cc9efecb64597b84284d5cbae7c1a427b0390b6937dbe49533f54f1e3c97d71d','deca0aa369db34b323c3b2c838109e946f8c4324875c807e0c4c7956da93acb6')
NEW=('linux_bit_reverse_single_mask_v2','3b87b7aaa34d160c102b0beb4992fbdaa05767c30a15c75a5f7f2f274d57336e','f655d1c7a1add47a2806d87f7a955e2fa6c1fffd44f4cce4def976092937f9ce')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):return subprocess.run([str(a) for a in args],capture_output=True,check=True,**kw).stdout
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--upstream-dir',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    prior_raw=BASE.read_bytes();prior=json.loads(prior_raw);assert prior['status']=='PASS' and prior['source_object']['source']['sha256']==OLD[1]
    rawlock=LOCK.read_bytes();assert sha(rawlock)==prior['source_lock']['sha256'];lock=json.loads(rawlock);original={}
    for path,r in lock['source_files'].items():
        b=(a.upstream_dir/r.get('local_name',Path(path).name)).read_bytes()
        assert len(b)==r['bytes'] and sha(b)==r['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==r['git_blob']
        original[path]=b
    for name,r in lock['exact_excerpts'].items():
        b=(FIX/name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and any(b in v for v in original.values())
    run(sys.executable,R/'tools/author_linux_bit_reverse_single_mask_v2.py','--check')
    stack.NAMES=set(compare.NAMES)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);parts={}
        def compile_static(tag,b,pin=None):
            raw=run(c,input=b,env={'PATH':''});assert raw and raw==run(c,input=b,env={'PATH':''})
            if pin:assert sha(raw)==pin
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so')
            run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
            assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
            st=stack.analyze(so,4);assert st['engineering_pass']==4
            dest=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(dest),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
            return so,raw,st,dest.read_bytes()
        for tag,ref in [('old',OLD),('new',NEW)]:
            name,s,o=ref;b=(R/'src'/(name+'.hepta')).read_bytes();assert sha(b)==s;parts[tag]=compile_static(tag,b,o)
        assert parts['old'][3]==parts['new'][3]
        # No target invocation until both exact ordinary objects passed the original-size static gate.
        refs={}
        for label,extra in [('strict',[]),('wrap',['-fwrapv'])]:
            so=d/(label+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',*extra,FIX/'oracle.c','-o',so);refs[label]=so
        ub=d/'strict-ub';run('gcc','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined','-DUB_CONTROL',FIX/'oracle.c','-o',ub)
        ctr=[]
        for mode,x in [(2,1),(3,1<<24)]:
            z=subprocess.run([str(ub),str(mode),str(x)],capture_output=True);assert z.returncode!=0 and b'left shift' in z.stderr and b'cannot be represented' in z.stderr
            ctr.append(dict(mode=mode,value=x,exit=z.returncode,diagnostic="signed-promoted left shift cannot be represented"))
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_bit_reverse_values_v1_stack.c','-o',exe,'-ldl')
        replay={}
        for tag in ('old','new'):
            so,raw,st,ab=parts[tag];out=d/(tag+'.json');corpus=d/(tag+'.bin')
            run(sys.executable,'-I','-S','-B',Path(compare.__file__),'--native',so,'--strict',refs['strict'],'--wrap',refs['wrap'],'--output',out,'--corpus',corpus)
            cmp=json.loads(out.read_bytes());assert cmp==prior['comparison']
            g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus))
            assert g==prior['actual_protected_thread']
            replay[tag]=dict(object_sha256=sha(raw),shared_sha256=sha(so.read_bytes()),static_stack=st,comparison=cmp,actual_guard=g)
        assert (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()
        # Each stage is a permutation of bit positions: the shift pulls the high group
        # onto precisely the original low mask. Test basis vectors plus all width 8/16 inputs.
        basis=0
        for width,stages in [(8,(4,2,1)),(16,(8,4,2,1)),(32,(16,8,4,2,1)),(32,(4,2,1))]:
            for k in stages:
                lo=sum(((1<<k)-1)<<i for i in range(0,width,2*k));hi=lo<<k
                for bit in range(width):
                    x=1<<bit
                    assert ((x&hi)>>k)==((x>>k)&lo);basis+=1
        # Original eight mutations, preserving exact operation/witness class. Low-mask
        # mutations now affect the shared mask, so report new actual witnesses, not old identity.
        muts=[('wrong-8-left-mask',0,b'{"value":15}',b'{"value":14}'),('wrong-8-swap',0,b'int.shl.checked(left0,sh0)',b'int.shr.checked(left0,sh0)'),('wrong-16-byte-shift',1,b'  sh0:u64 = const() {"value":8}',b'  sh0:u64 = const() {"value":7}'),('wrong-16-input-mask',1,b'  mask:u64 = const() {"value":65535}',b'  mask:u64 = const() {"value":255}'),('wrong-32-half-mask',2,b'  lo0:u64 = const() {"value":65535}',b'  lo0:u64 = const() {"value":65534}'),('wrong-32-last',2,b'bit.or(l4,r4)',b'bit.xor(l4,l4)'),('wrong-8x4-byte-order-mask',3,b'  lo0:u64 = const() {"value":252645135}',b'  lo0:u64 = const() {"value":252645134}'),('wrong-8x4-final',3,b'bit.or(l2,r2)',b'bit.xor(l2,l2)')]
        candidate=(R/'src'/(NEW[0]+'.hepta')).read_bytes();correct=compare.native(parts['new'][0]);oracles=compare.oracle(refs['strict']);wrap=compare.oracle(refs['wrap']);mutants={}
        for tag,mode,old,new in muts:
            i=candidate.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=candidate.index(b'\nend\n',i)+5;sub=candidate[i:j];assert sub.count(old)==1
            so,raw,st,ab=compile_static(tag,candidate[:i]+sub.replace(old,new)+candidate[j:])
            f=compare.native(so)
            for m,x in compare.cases():
                want=compare.model(m,x);got=f[m](x)
                if got!=want:
                    assert m==mode and want==correct[m](x)==oracles['const'][m](x)==wrap['generic'][m](x)
                    mutants[tag]=dict(mode=m,value=x,expected=want,observed=got,object_sha256=sha(raw),strict_pass=st['engineering_pass']);break
            else:raise AssertionError(tag)
        out=dict(status='PASS_ORDINARY_SINGLE_MASK_REVERSAL',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,prior_original_report_sha256=sha(prior_raw),source_lock_sha256=sha(rawlock),exact_abi_sha256=sha(parts['new'][3]),basis_identity_checks=basis,original_signed_ub_controls=ctr,comparison=replay,actual_eight_mutants=mutants,scope='Exact ordinary anonymous numeric bit permutations. All original finite cases and strict/wrap C-defined distinctions preserved; actual ordinary host linked scope only. Prior original typed admission gate controls retained separately, not rerun or claimed for the new object. No new raw-byte generation, original data export, system or kernel execution.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
        print(json.dumps({'status':out['status'],'basis':basis,'rows':prior['comparison']['actual_native_calls'],'mutants':len(mutants)}))
if __name__=='__main__':main()
