#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first anonymous first-bit onehot and existing fixed highest bit, original C differential."""
import argparse,hashlib,json,subprocess,tempfile,sys,struct,ctypes
from pathlib import Path
import linux_bit_scan_v1_cases as cases
import linux_bit_scan_v1_reference as ref
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
BASE=R/'validation/native-linux-bit-scan-v1-20261224/summary.json'
LOCK=R/'compatibility/native-linux-bit-scan-v1-linux-source-lock.json'
OLD=('linux_fls_fixed_stages_v2','a5e6d46c72aa1e5b1ffd88afd40f93acb812c29175a4d19ce7e320989244a956','241f67b089242ee0d25b04c83b43e5c28604f3acb0da51b4e382b6940474e514')
NEW=('linux_ffs_onehot_stages_v3','ce0204948abb04e97f0d1b60a010e866e691002dcb6aa6fd735a6d2c87f9a145','3912e1ade3762949cf4039b4eb778e24ec493e31173b0fd8003cff9eed3871bd')
V4=('linux_ffs_projection_elided_v4','f7c00583fc387ce13d1900d3a77567de21c32a1ced9c1dc57ad0ad31a0d0a0e6','3ca1f8b4ce14a5f32b0286a2efb593ebcfdfb5eb304228385a8424eb7ef4d20b')
V5=('linux_ffs_const_reuse_v5','692a320c60ec2e5eb6b4930e78e3745ce7669ebbcaf54fe46c736b25544372f8','c9d51ec4e815b9682334a738a597cab97ece4143c54e192ac4fc00372e60305b')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def source(p):
    n,s,o=p;b=(R/'src'/(n+'.hepta')).read_bytes();assert sha(b)==s;return b
def bind(so):
    lib=ctypes.CDLL(str(so));out={}
    for name in ref.EXPORTS:
        f=getattr(lib,name);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64;out[name]=f
    return out
def proof():
    count=0;isolations=0
    for case in cases.selected_cases():
        name=case['entry'];low=name in (ref.EXPORTS[2],ref.EXPORTS[4]);small=name in (ref.EXPORTS[0],ref.EXPORTS[2])
        w=case['args'][0] & (0xffffffff if small else (1<<64)-1)
        if not w:continue
        if low:
            isolated=w&((-w)&((1<<64)-1))
            assert isolated and not (isolated&(isolated-1)) and (w&(isolated-1))==0
            w=isolated;isolations+=1
        idx=0 if name in (ref.EXPORTS[3],ref.EXPORTS[4]) else 1
        orig=w.bit_length()-1 if idx==0 else w.bit_length()
        for k in ((16,8,4,2,1) if small else (32,16,8,4,2,1)):
            assert 0<w<1<<(2*k)
            x=w>>k
            if x:w=x;idx+=k
            assert 0<w<1<<k and idx+w.bit_length()-1==orig;count+=1
        assert w==1 and idx==ref.evaluate(name,case['args'][0])
    return {'stages':count,'onehot_identities':isolations}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    raw=BASE.read_bytes();assert sha(raw)=='206a07e0e7d48359fb4457fe081492b85c47a0e66f9a6b02655264d923f58c7b';prior=json.loads(raw)
    rawlock=LOCK.read_bytes();assert sha(rawlock)=='d760de1b73f4b9c17f1822bb699ba4aa4945f9253a8d50c34f6ea85cedabd5dc';lock=json.loads(rawlock)
    for x in lock['files']:
        b=(R/x['local_path']).read_bytes();assert len(b)==x['bytes'] and sha(b)==x['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==x['git_blob']
    oracle=R/'tests/linux_bit_scan_v1_linux_oracle.c';shim=R/'tests/fixtures/linux_bit_scan_v1_oracle/asm/types.h'
    assert sha(oracle.read_bytes())==prior['original_differential']['original_oracle_source']['sha256'] and sha(shim.read_bytes())==prior['original_differential']['original_type_shim']['sha256']
    old,new,v4,v5=map(source,(OLD,NEW,V4,V5));run(sys.executable,R/'tools/author_linux_ffs_onehot_stages_v3.py','--check')
    for n in (ref.EXPORTS[0],ref.EXPORTS[1],ref.EXPORTS[3]):
        def body(s):
            i=s.index(b'fn '+n.encode()+b'(');j=s.index(b'\nend\n',i)+5;return s[i:j]
        assert body(old)==body(new)
    checks=proof()
    import importlib.util
    spec=importlib.util.spec_from_file_location('v4author',R/'tools/author_linux_ffs_projection_elided_v4.py');au=importlib.util.module_from_spec(spec);spec.loader.exec_module(au);derived,dataflow=au.derive(new);assert derived==v4
    spec=importlib.util.spec_from_file_location('v5author',R/'tools/author_linux_ffs_const_reuse_v5.py');a5=importlib.util.module_from_spec(spec);spec.loader.exec_module(a5);derived5,proof5=a5.derive(v4);assert derived5==v5
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);stack.NAMES=set(ref.EXPORTS)
        def compile_static(tag,b,pin=None):
            raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and (not pin or sha(raw)==pin)
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,5);assert st['engineering_pass']==5
            ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
            return so,raw,st,ab.read_bytes()
        parts={'old':compile_static('old',old,OLD[2]),'new':compile_static('new',new,NEW[2]),'v4':compile_static('v4',v4,V4[2]),'v5':compile_static('v5',v5,V5[2])};assert parts['old'][3]==parts['new'][3]==parts['v4'][3]==parts['v5'][3]
        for n in (ref.EXPORTS[0],ref.EXPORTS[1],ref.EXPORTS[3]):assert parts['old'][2]['entries'][n]['native_SP_excursion_bound']==parts['new'][2]['entries'][n]['native_SP_excursion_bound']
        so=d/'original.so';run('gcc','-std=gnu11','-O2','-fPIC','-shared','-Wall','-Wextra','-Werror','-I',R,'-I',shim.parents[1],oracle,'-o',so)
        orig=bind(so);exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_fls_fixed_stages_v2_stack.c','-o',exe,'-ldl')
        results={}
        for tag,(lib,ob,st,ab) in parts.items():
            f=bind(lib);h=hashlib.sha256();stream=[];counts={}
            for case in cases.selected_cases():
                name=case['entry'];x=case['args'][0];want=ref.evaluate(name,x);got=f[name](x);original=orig[name](x);assert want==got==original
                line=json.dumps(dict(id=case['id'],entry=name,word=x,linux_original=original,hia_native=got,python_reference=want),sort_keys=True,separators=(',',':'))+'\n'
                h.update(line.encode());stream.append(struct.pack('<3Q',ref.EXPORTS.index(name),x,want));counts[name]=counts.get(name,0)+1
            assert h.hexdigest()==prior['original_differential']['comparison_rows']['sha256'] and counts==prior['original_differential']['counts_by_export']
            corpus=d/(tag+'.bin');corpus.write_bytes(b''.join(stream));g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,lib,corpus))
            assert g==dict(status='PASS',actual_native_calls=10295,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
            results[tag]=dict(static_stack=st,original_C_calls=sum(counts.values()),counts=counts,exact_original_comparison_digest=h.hexdigest(),actual_guard=g)
        assert (d/'old.bin').read_bytes()==(d/'new.bin').read_bytes()==(d/'v4.bin').read_bytes()==(d/'v5.bin').read_bytes();muts={}
        for label,active in (('new',new),('v4',v4),('v5',v5)):
            good=bind(parts[label][0])
            for tag,name,a0,b0 in [('wrong-fls32-stage',ref.EXPORTS[0],b'delta4:u64 = select(take4,delta_const4,z0)',b'delta4:u64 = select(take4,z0,z0)'),('wrong-fls64-zero',ref.EXPORTS[1],b'absent_result:u64 = const() {"value":0}',b'absent_result:u64 = const() {"value":1}'),('wrong-nonzero-index',ref.EXPORTS[3],b'initial_index:u64 = const() {"value":0}',b'initial_index:u64 = const() {"value":1}'),('wrong-ffs32-isolation',ref.EXPORTS[2],b'bit.and(initial_word,neg)',b'bit.or(initial_word,neg)'),('wrong-ffs64-index',ref.EXPORTS[4],b'initial_index:u64 = const() {"value":0}',b'initial_index:u64 = const() {"value":1}')]:
                i=active.index(b'fn '+name.encode()+b'(');j=active.index(b'\nend\n',i)+5;s=active[i:j]
                if label=='v5' and tag=='wrong-fls32-stage':a0,b0=b'delta4:u64 = select(take4,initial_index,z0)',b'delta4:u64 = select(take4,z0,z0)'
                if label=='v5' and tag in ('wrong-nonzero-index','wrong-ffs64-index'):
                    # Mutation-only reintroduce the old independent zero constant so the index mutant changes only index, not shared comparison zero.
                    vi=v4.index(b'fn '+name.encode()+b'(');vj=v4.index(b'\nend\n',vi)+5;s=v4[vi:vj]
                assert s.count(a0)==1
                lib,ob,st,ab=compile_static(label+tag,active[:i]+s.replace(a0,b0)+active[j:]);f=bind(lib)
                for case in cases.selected_cases():
                    n=case['entry'];x=case['args'][0];want=ref.evaluate(n,x);got=f[n](x)
                    if got!=want:
                        assert n==name and good[n](x)==orig[n](x)==want
                        historic=json.loads((R/'validation/native-linux-ffs-onehot-stages-v3-20261225/report.json').read_bytes())['new_compiled_controls'][tag];assert (historic['entry'],historic['word'],historic['expected'],historic['observed'])==(n,x,want,got)
                        muts[label+tag]=dict(entry=n,word=x,expected=want,observed=got,object_sha256=sha(ob),strict_pass=st['engineering_pass']);break
                else:raise AssertionError(tag)
        out=dict(status='PASS_ORDINARY_FFS_CONST_REUSE_V5',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,v4=V4,v5=V5,source_dataflow=dataflow,constant_reuse_dataflow=proof5,original_report_sha256=sha(raw),source_lock_sha256=sha(rawlock),exact_abi_sha256=sha(parts['new'][3]),mathematical_stage_checks=checks,comparison=results,new_compiled_controls=muts,prior_fls_v2_report_sha256=sha((R/'validation/native-linux-fls-fixed-stages-v2-20261225/report.json').read_bytes()),scope='Only original anonymous numeric bit-length / bit-index inputs; original v2/v3/v4 and v5 complete alternatives; all original zero sentinels. The prior saved-observer controls remain pinned, not regenerated, and the separate new protected usermode test is at 16KiB. No actual bitmap, system, kernel, data exports or production change.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],rows=10295,stage_checks=checks,mutants=len(muts))))
if __name__=='__main__':main()
