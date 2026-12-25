#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original anonymous signed day number arithmetic; bounded constant division replacement."""
import argparse,hashlib,json,subprocess,tempfile,sys,re,struct
from pathlib import Path
import linux_calendar_day_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_calendar_day_values_v1'
LOCK=R/'compatibility/native-linux-calendar-day-values-v1-source-lock.json'
BASE=R/'docs/evidence/native-linux-calendar-day-values-v1-20261224.json'
OLD=('linux_calendar_day_values_v1','e6b765b3b7965113c9294939d0c228bbaccb6d58ab99a1c882f1b3acc1a1bc2e','654652d9ccbc8e1ce4a21c135be89fd0ad8d7b303462c0abbd5a037e6e8dedf9')
NEW=('linux_calendar_day_low_div_magic_v2','c6421814aa8138d85a1d5208f80b23e638a5e6ae0baed4e6a74549844f46d43f','4a71e9fe9b6341ca27d85d70fa2da202595b777b0ca23ef764a4a83a217b759e')
PROVIDER=('linux_math64_div_scalar_v1','7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103','2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f')
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
NAMES={compare.NAME,'native_linux_div64_u64_scalar_v1','native_linux_div64_u64_remainder_scalar_v1','native_linux_div_s64_scalar_v1','native_linux_div_s64_remainder_scalar_v1','native_linux_div64_s64_scalar_v1','native_linux_div64_s64_remainder_scalar_v1'}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def source(p):
    n,s,o=p;b=(R/'src'/(n+'.hepta')).read_bytes();assert sha(b)==s;return b
def mathematical():
    results=[]
    for d,m,s,bits in [(2939745,1531969483,52,32),(2141,31345,26,16)]:
        hi=(1<<bits)-1;delta=m*d-(1<<s)
        # For x=qd+r with r<d, xm/2^s=x/d+x delta/(d*2^s).
        # The nonnegative extra term is strictly smaller than 1/d.
        assert 0<=delta<d and hi*delta<(1<<s) and hi*m<(1<<64)
        checks=0
        for q in range(hi//d+1):
            lo=q*d;last=min(hi,(q+1)*d-1)
            # Monotonic integer multiply/shift and quotient: endpoints prove each interval.
            for x in (lo,last):
                assert (x*m)>>s==x//d==q;checks+=1
        results.append(dict(divisor=d,multiplier=m,shift=s,domain_bits=bits,delta=delta,max_product=hi*m,max_error_numerator=hi*delta,quotient_interval_endpoint_checks=checks))
    return results
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--upstream-dir',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    raw=BASE.read_bytes();assert sha(raw)=='5da897ffc15ea0b4da550958fd0a599531d7fd2712748acc494c84a22b2d8885';prior=json.loads(raw)
    rawlock=LOCK.read_bytes();assert sha(rawlock)==prior['source_lock']['sha256'];lock=json.loads(rawlock);orig=[]
    for r in lock['source_files'].values():
        b=(a.upstream_dir/r['local_name']).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==r['git_blob'];orig.append(b)
    for name,r in lock['exact_excerpts'].items():
        b=(FIX/name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and any(b in v for v in orig)
    old,new,pr=map(source,(OLD,NEW,PROVIDER));assert hashlib.sha1(b'blob '+str(len(pr)).encode()+b'\0'+pr).hexdigest()==lock['existing_provider']['git_blob']
    run(sys.executable,R/'tools/author_linux_calendar_day_low_div_magic_v2.py','--check')
    proof=mathematical()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);stack.NAMES=NAMES
        def comp(tag,b,pin=None):
            raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and (not pin or sha(raw)==pin)
            obj=d/(tag+'.o');obj.write_bytes(raw);ab=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==raw
            return obj,raw,ab.read_bytes()
        provider=comp('provider',pr,PROVIDER[2]);p0=comp('old',old,OLD[2]);p1=comp('new',new,NEW[2]);assert len(p0[2])==len(p1[2])==672
        assert struct.unpack_from('<Q',p0[2],656)[0]==3 and struct.unpack_from('<Q',p1[2],656)[0]==1
        assert p0[2][:656]==p1[2][:656] and p0[2][664:]==p1[2][664:] and prior['typed_abi'][-1][1]['calls']==3
        for p,k in [(p0,3),(p1,1)]:
            rel=run('readelf','-Wr',p[0]);assert rel.count(b'R_X86_64_PLT32')==k and b'native_linux_div64_u64_scalar_v1' in rel
        expected_functions=sum(len(re.findall(rb'^fn ',b,re.M)) for b in (pr,old));assert expected_functions==7
        def link(tag,oo):
            so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*oo,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,expected_functions);assert st['engineering_pass']==7
            return so,st
        graphs={}
        for tag,p in [('old',p0),('new',p1)]:
            for order,oo in [('forward',[provider[0],p[0]]),('reverse',[p[0],provider[0]])]:graphs[tag+'_'+order]=link(tag+'_'+order,oo)
        for order in ('forward','reverse'):
            oldentries=graphs['old_'+order][1]['entries'];fresh=graphs['new_'+order][1]['entries']
            for n,x in oldentries.items():
                if n!=compare.NAME:assert x['native_SP_excursion_bound']==fresh[n]['native_SP_excursion_bound']
        # All original and candidate entries passed the static gate before actual execution.
        for tag,oo in [('missing',[p1[0]]),('duplicate',[provider[0],provider[0],p1[0]])]:
            z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,oo),'-o',str(d/(tag+'.so'))],capture_output=True);assert z.returncode!=0
        so=d/'original.so';run('gcc','-O2','-fPIC','-shared','-fsanitize=undefined','-fno-sanitize-recover=all','-Wall','-Wextra','-Werror',FIX/'oracle.c','-o',so)
        guardexe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_calendar_day_values_v1_stack.c','-o',guardexe,'-ldl')
        replay={}
        for tag,(lib,st) in graphs.items():
            r=d/(tag+'.json');corpus=d/(tag+'.bin');run(sys.executable,'-I','-S','-B',Path(compare.__file__),'--native',lib,'--original',so,'--output',r,'--corpus',corpus)
            got=json.loads(r.read_bytes());assert got==prior['comparison']
            guard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guardexe,lib,corpus));assert guard==prior['actual_protected_thread']
            replay[tag]=dict(static_stack=st,comparison=got,actual_guard=guard,linked_sha256=sha(lib.read_bytes()))
        muts=[('wrong-epoch',b'yearbias:u64 = const() {"value":6313183731941900}',b'yearbias:u64 = const() {"value":6313183731941901}'),('wrong-leap',b'flag:u64 = bit.and(ml,mone)',b'flag:u64 = bit.or(ml,mone)'),('wrong-month',b'month:u64 = int.sub.wrap(jm,twelve)',b'month:u64 = int.add.wrap(jm,twelve)'),('wrong-year-day',b'yday:u64 = int.sub.wrap(jdy,jbias)',b'yday:u64 = int.add.wrap(jdy,jbias)'),('wrong-small-q-shift',b'q_shift:u64 = const() {"value":52}',b'q_shift:u64 = const() {"value":51}'),('wrong-small-md-shift',b'md_shift:u64 = const() {"value":26}',b'md_shift:u64 = const() {"value":25}')]
        good=compare.native(graphs['new_forward'][0]);bad={}
        def detect(tag,pa,pb):
            lib,st=link(tag+'-link',[pa[0],pb[0]]);f=compare.native(lib)
            for row in compare.cases():
                want=compare.model(*row);got=f(*row)
                if got!=want:
                    assert good(*row)==want;bad[tag]=dict(row=row,expected=want,observed=got,caller_object_sha256=sha(pb[1]),provider_object_sha256=sha(pa[1]),strict_pass=st['engineering_pass']);return
            raise AssertionError(tag)
        for tag,a0,b0 in muts:
            assert new.count(a0)==1;detect(tag,provider,comp(tag,new.replace(a0,b0)))
        a0=b'  q:u64 = int.div.checked(n,d)\n  ret(q)';assert pr.count(a0)==1
        detect('wrong-div-provider',comp('wrong-provider',pr.replace(a0,b'  q:u64 = int.add.wrap(n,d)\n  ret(q)')),p1)
        out=dict(status='PASS_ORDINARY_CALENDAR_DAY_LOW_DIV',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,unchanged_provider=PROVIDER,original_receipt_sha256=sha(raw),source_lock_sha256=sha(rawlock),caller_abi_old_sha256=sha(p0[2]),caller_abi_new_sha256=sha(p1[2]),abi_exact_except_import_call_count=dict(byte_offset=656,old=3,new=1),caller_relocations_old=3,caller_relocations_new=1,mathematical=proof,actual_missing_duplicate_link_refusals=2,replay=replay,actual_compiled_controls=bad,scope='Original fixed signed anonymous day ordinal and mode scalar only, unchanged validity checks. Exact original LP64 C and independent civil model. The original distinct full route graph remains HOLD and was not built/executed here. Prior original typed-gate controls are pinned, not claimed rerun. No actual clock, device, system, kernel, state, data export or production path.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],rows=prior['comparison']['actual_native_calls'],controls=len(bad),proof=proof)))
if __name__=='__main__':main()
