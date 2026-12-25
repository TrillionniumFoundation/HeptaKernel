#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first original two-object anonymous numeric parallel prefix selection validation."""
import argparse,hashlib,json,subprocess,tempfile,sys,random,itertools
from pathlib import Path
import linux_scalar_parity_fns_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
FIX=R/'tests/fixtures/linux_scalar_parity_fns_values_v1'
LOCK=R/'compatibility/native-linux-scalar-parity-fns-values-v1-source-lock.json'
BASE=R/'docs/evidence/native-linux-scalar-parity-fns-values-v1.json'
OLD=('linux_scalar_parity_fns_values_v1','dfe0ae79ae77f9e17fc1814b6457eaa1580096bbf9563e4b287c230ea1b01f96','0d8c24b94c883eb938eb8b406d20a8236b0d822800566e3f1d21b1f7ad138434')
MID=('linux_fns64_byte_prefix_v2','ae3225be6ba949320e29be3cb9172b00eb6f72da19d1b5963ad1da3be6c08e95','129932e5d1ee1e3ec810b38c3b0fdf8cff3e614735f2a9bb504e5e015a7e75fe')
NEW=('linux_fns64_parallel_rank_v4','c117a2755ecb90142f58b1f1992672463567184b815e7998bdbaf89a5360ff04','9d9ff104acb3149baff645c9197912201e32c79e9f695335ab4fbe80167f48f9')
PARITY=('linux_parity8_table_projection_v3','f281b97fb1a9a7476fc2c66a4ad36b947e849acd73bc487d4a53f4d7dc33139e','c68baca65c46be04bf150e6c734df6203fd6bb97c1f7bfd3c42609277f3eabc2')
COMBINED=('linux_parity8_projection_fns64_parallel_v5','456110383b247a20caaa84cc0d6c2040b1d2b2ba39f72360ae30985e2869ad0e','eb9126668bdca5fdf87a6f28e9110d9d44cf61911ef1180b6da319073c663838')
PRIOR_SHIFT=('linux_parity8_projection_fns64_prior_shift_v6','e56020fa33a7180901b3e84b9848bc342137a2517eb95bb674105f2e1b9a7f0b','c30d8f68143855a62c995762048ac0fb65ccfb5d0a60b5f6fa04d4a021fb9051')
PROVIDER=('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a')
V4=('linux_ffs_projection_elided_v4','f7c00583fc387ce13d1900d3a77567de21c32a1ced9c1dc57ad0ad31a0d0a0e6','3ca1f8b4ce14a5f32b0286a2efb593ebcfdfb5eb304228385a8424eb7ef4d20b')
V5=('linux_ffs_const_reuse_v5','692a320c60ec2e5eb6b4930e78e3745ce7669ebbcaf54fe46c736b25544372f8','c9d51ec4e815b9682334a738a597cab97ece4143c54e192ac4fc00372e60305b')
HIST=R/'validation/native-linux-parity-fns-prior-shift-v6-20261225/report.json'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DECODE='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
NAMES={'native_linux_parity8_value_v1','native_linux_fns64_value_v1','native_linux_fls32_v1','native_linux_fls64_v1','native_linux_ffs32_v1','native_linux_fls64_nonzero_v1','native_linux_ffs64_nonzero_v1'}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],capture_output=True,check=True,**kw).stdout
def source(pin):
    n,s,o=pin;b=(R/'src'/(n+'.hepta')).read_bytes();assert sha(b)==s;return b
def prefix(word):
    v=word-((word>>1)&0x5555555555555555)
    v=(v&0x3333333333333333)+((v>>2)&0x3333333333333333)
    v=(v+(v>>4))&0x0f0f0f0f0f0f0f0f
    return (v*0x0101010101010101)&((1<<64)-1)
def selection(counts,n):
    M=(1<<64)-1;factor=0x0101010101010101;marker=0x8080808080808080
    sums=[sum(counts[:j+1]) for j in range(8)];assert 0<=n<sums[-1]<=64
    packed=sum(s<<(8*i) for i,s in enumerate(sums));ranks=(n+1)*factor;difference=(packed|marker)-ranks;assert 0<=difference<=M
    for j,p in enumerate(sums):assert ((difference>>(8*j))&255)==128+p-(n+1)
    units=(difference&marker)>>7;hits=((units*factor)&M)>>56;assert hits==sum(x>n for x in sums) and 1<=hits<=8
    ord=8-hits;assert ord==next(i for i,x in enumerate(sums) if x>n)
    prev=0 if ord==0 else sums[ord-1];assert 0<=n-prev<counts[ord]<=8
    return ord,prev

def mathematical():
    # Every individual byte representation and eight possible byte shifts.
    checks=0
    for i in range(8):
        for b in range(256):
            w=b<<(8*i);p=prefix(w)
            for j in range(8):assert (p>>(8*j))&255==(b.bit_count() if j>=i else 0);checks+=1
    # No carries: every byte count <=8, every cumulative sum <=64.
    # All cumulative values and rank selection on the exact fixed word corpus.
    how={'bounded_low_rank_clear':0,'prefix_absent':0,'prefix_present':0}
    for m,w,n in compare.cases():
        p=prefix(w)
        for j in range(8):assert ((p>>(8*j))&255)==(w&((1<<(8*(j+1)))-1)).bit_count()
        if not m:continue
        n&=0xffffffff
        if n<8:how['bounded_low_rank_clear']+=1;continue
        if n>=p>>56:assert compare.model(1,w,n)==64;how['prefix_absent']+=1;continue
        counts=[((w>>(8*i))&255).bit_count() for i in range(8)]
        j,prev=selection(counts,n)
        local=n-prev;assert 0<=local<8
        wanted=compare.model(1,(w>>(8*j))&255,local)+8*j
        assert wanted==compare.model(1,w,n);how['prefix_present']+=1
    cases=0
    for c0 in itertools.product(range(9),repeat=4):
        for counts in (list(c0)+[0]*4,[0]*4+list(c0)):
            for n in range(sum(counts)):selection(counts,n);cases+=1
    for counts in itertools.product((0,8),repeat=8):
        for n in range(sum(counts)):selection(counts,n);cases+=1
    rng=random.Random(20261225)
    for _ in range(2048):
        counts=[rng.randrange(9) for _ in range(8)]
        for n in range(sum(counts)):selection(counts,n);cases+=1
    return dict(independent_byte_basis_checks=checks,exact_original_fns_routes=how,packed_no_borrow_and_monotone_selection_cases=cases)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--upstream-dir',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    raw=BASE.read_bytes();assert sha(raw)=='c1e01e5e49af706333d5f166970da7c351a9e17bc2af0162d43789b88d740ab8';prior=json.loads(raw)
    rawlock=LOCK.read_bytes();assert sha(rawlock)==prior['source_lock']['sha256'];lock=json.loads(rawlock);up={}
    for path,r in lock['source_files'].items():
        b=(a.upstream_dir/Path(path).name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==r['git_blob'];up[path]=b
    for name,r in lock['exact_excerpts'].items():
        b=(FIX/name).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and any(b in v for v in up.values())
    old,mid,new,provider,parity,combined,shifted,v4,v5=map(source,(OLD,MID,NEW,PROVIDER,PARITY,COMBINED,PRIOR_SHIFT,V4,V5));assert hashlib.sha1(b'blob '+str(len(provider)).encode()+b'\0'+provider).hexdigest()==lock['existing_provider']['git_blob']
    assert old.split(b'fn native_linux_fns64_value_v1(')[0]==new.split(b'fn native_linux_fns64_value_v1(')[0]
    run(sys.executable,R/'tools/author_linux_fns64_parallel_rank_v4.py','--check')
    proof=mathematical()
    m=b'fn native_linux_fns64_value_v1('
    assert combined.split(m)[0]==parity.split(m)[0] and combined.split(m)[1]==new.split(m)[1]
    for x in [0]+[1<<i for i in range(64)]:
        low=x&255;assert ((low^(low>>4))&15)==((x^(x>>4))&15)
    proof['parity_mask_projection_basis']=65
    old_block=b'''  firstp:bool = compare.eq(basep,zerop)
  branch firstp known(selected,an,basep,zerop) prior_byte(selected,an,basep,asums)
block prior_byte(bw:u64,bn:u64,bb:u64,bs:u64)
  eightb:u64 = const() {"value":8}
  byte_maskb:u64 = const() {"value":255}
  before_shift:u64 = int.sub.wrap(bb,eightb)
  prevshifted:u64 = int.shr.checked(bs,before_shift)
  previous:u64 = bit.and(prevshifted,byte_maskb)
  jump known(bw,bn,bb,previous)
'''
    new_block=b'''  prior_sums:u64 = int.shl.checked(asums,eightp)
  prevshifted:u64 = int.shr.checked(prior_sums,basep)
  previous:u64 = bit.and(prevshifted,byte_maskp)
  jump known(selected,an,basep,previous)
'''
    zero=b'  zerop:u64 = const() {"value":0}\n'
    assert combined.count(old_block)==1 and combined.count(zero)==1 and shifted==combined.replace(zero,b'').replace(old_block,new_block)
    # For ordinal j, left shift by one byte inserts zero at j=0;
    # for j>0 byte j is original cumulative byte j-1. Last original byte is never needed.
    M=(1<<64)-1;checks=0
    for b in [0,M]+[1<<k for k in range(64)]+[M^(1<<k) for k in range(64)]:
        for j in range(8):
            prev=0 if j==0 else (b>>(8*(j-1)))&255
            assert ((((b<<8)&M)>>(8*j))&255)==prev;checks+=1
    for mode,w,n in compare.cases():
        if mode!=1 or (n&0xffffffff)<8 or (n&0xffffffff)>=w.bit_count():continue
        o,p=selection([((w>>(8*i))&255).bit_count() for i in range(8)],n&0xffffffff);assert o>=1 and ((((prefix(w)<<8)&M)>>(8*o))&255)==p
    proof['prior_shift_basis_and_complements']=checks

    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);stack.NAMES=NAMES
        def comp(tag,b,pin=None):
            o=run(c,input=b,env={'PATH':''});assert o==run(c,input=b,env={'PATH':''}) and (not pin or sha(o)==pin)
            obj=d/(tag+'.o');obj.write_bytes(o)
            dst=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(dst),obj,d/(tag+'-copy.o'));assert obj.read_bytes()==o
            return obj,o,dst.read_bytes()
        hist=HIST.read_bytes();assert sha(hist)=='41a5fb0e8ad7c794316ea54386607a4cbf21a827b78d0a62f206ff0368840937';history=json.loads(hist)
        providers={'canonical':comp('canonical',provider,PROVIDER[2]),'v4':comp('v4',v4,V4[2]),'v5':comp('provider_v5',v5,V5[2])}
        callers={'v5':comp('v5',combined,COMBINED[2]),'v6':comp('v6',shifted,PRIOR_SHIFT[2])}
        assert providers['canonical'][2]==providers['v4'][2]==providers['v5'][2] and callers['v5'][2]==callers['v6'][2]
        for o in callers.values():
            rel=run('readelf','-Wr',o[0]);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_ffs64_nonzero_v1' in rel
        for p in providers.values():assert b'There are no relocations' in run('readelf','-Wr',p[0])
        def link(tag,objs):
            so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*objs,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,7);assert st['engineering_pass']==7 and st['engineering_hold']==0
            return so,st
        links={}
        for pn,p in providers.items():
            for cn,v in callers.items():
                for order,objs in [('forward',[p[0],v[0]]),('reverse',[v[0],p[0]])]:
                    tag=cn+'_'+pn+'_'+order;links[tag]=link(tag,objs)
        # All twelve complete original seven-export linked graphs are strict before any call.
        refusals=[]
        for pn,p in providers.items():
            for cn,v in callers.items():
                for label,objs,w in [('missing',[v[0]],b'undefined reference'),('duplicate',[p[0],p[0],v[0]],b'multiple definition')]:
                    z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,objs),'-o',str(d/(cn+pn+label+'.so'))],capture_output=True);assert z.returncode and w in z.stderr;refusals.append(dict(caller=cn,provider=pn,kind=label,exit=z.returncode))
        refs={}
        for tag,opt in [('o0','-O0'),('o2','-O2')]:
            p=d/(tag+'.so');run('gcc','-shared','-fPIC',opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',FIX/'oracle.c','-o',p);refs[tag]=p
        exe=d/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_scalar_parity_fns_values_v1_stack.c','-o',exe,'-ldl')
        replay={}
        for tag,(so,st) in links.items():
            out=d/(tag+'.json');corpus=d/(tag+'.bin')
            run(sys.executable,'-I','-S','-B',Path(compare.__file__),'--native',so,'--original-o0',refs['o0'],'--original-o2',refs['o2'],'--output',out,'--corpus',corpus)
            cmp=json.loads(out.read_bytes());assert cmp==prior['comparison']
            guard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',exe,so,corpus));assert guard==prior['actual_protected_thread']
            replay[tag]=dict(static_stack=st,comparison=cmp,actual_guard=guard,linked_sha256=sha(so.read_bytes()))
        muts=[('wrong-parity-fold',0,b'bit.xor(byte,upper)',b'bit.or(byte,upper)'),('wrong-parity-table',0,b'{"value":27030}',b'{"value":27031}'),('wrong-parity-mask',0,b'{"value":255}',b'{"value":127}'),('wrong-fns-narrow',1,b'{"value":4294967295}',b'{"value":65535}'),('wrong-fns-absent',1,b'{"value":64}',b'{"value":63}'),('wrong-fns-clear',1,b'bit.and(sw,prev)',b'bit.and(sw,one1)'),('wrong-fns-n',1,b'nextn:u64 = int.sub.wrap(sn,one1)',b'nextn:u64 = int.sub.wrap(sn,sn)'),('wrong-prefix-local-n',1,b'local_n:u64 = int.sub.wrap(sn0,sprev)',b'local_n:u64 = int.add.wrap(sn0,sprev)'),('wrong-parallel-rank-plus',1,b'rank1:u64 = int.add.wrap(an,onep)',b'rank1:u64 = int.sub.wrap(an,onep)'),('wrong-parallel-prior',1,b'int.sub.wrap(bb,eightb)',b'int.sub.wrap(bb,bb)')]
        rc=[compare.oracle(refs['o0']),compare.oracle(refs['o2'])];results={}
        def detect(tag,o,p,g,expected_key):
            so,st=link(tag+'-linked',[p[0],o[0]]);f=compare.native(so)
            for m,w,n in compare.cases():
                want=compare.model(m,w,n);observed=compare.invoke(f,m,w,n)
                if observed!=want:
                    assert compare.invoke(g,m,w,n)==want and all(compare.invoke(x,m,w,n)==want for x in rc)
                    obs=dict(mode=m,word=w,n=n,expected=want,observed=observed)
                    old=history['actual_compiled_controls'][expected_key];assert all(obs[k]==old[k] for k in obs)
                    results[tag]=dict(**obs,object_sha256=sha(o[1]),provider_object_sha256=sha(p[1]),strict_pass=st['engineering_pass'],original_witness_key=expected_key);return
            raise AssertionError(tag)
        for cn,active in [('v5',combined),('v6',shifted)]:
            for pn,p in providers.items():
                good=compare.native(links[cn+'_'+pn+'_forward'][0])
                for tag,mode,a0,b0 in muts:
                    if tag=='wrong-parity-fold':a0,b0=b'bit.xor(value,upper)',b'bit.or(value,upper)'
                    if tag=='wrong-parity-mask':
                        a0=b'  upper:u64 = int.shr.checked(value,four)\n  folded:u64 = bit.xor(value,upper)'
                        b0=b'  mask:u64 = const() {"value":127}\n  byte:u64 = bit.and(value,mask)\n  upper:u64 = int.shr.checked(byte,four)\n  folded:u64 = bit.xor(byte,upper)'
                    if tag=='wrong-parallel-prior' and cn=='v6':a0,b0=b'int.shr.checked(prior_sums,basep)',b'int.shr.checked(asums,basep)'
                    i=active.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=active.index(b'\nend\n',i)+5;region=active[i:j];assert region.count(a0)==1
                    name=cn+'_'+pn+'_'+tag
                    detect(name,comp(name,active[:i]+region.replace(a0,b0)+active[j:]),p,good,('combined-' if cn=='v5' else 'shift-')+tag)
                original={'canonical':provider,'v4':v4,'v5':v5}[pn]
                i=original.index(b'fn native_linux_ffs64_nonzero_v1(');j=original.index(b'\nend\n',i)+5;region=original[i:j]
                if pn=='v5':
                    # Mutation-only restore independent prior zero so index fault does not alter reused zero operands.
                    vi=v4.index(b'fn native_linux_ffs64_nonzero_v1(');vj=v4.index(b'\nend\n',vi)+5;region=v4[vi:vj]
                a0=b'initial_index:u64 = const() {"value":0}';assert region.count(a0)==1
                name=cn+'_'+pn+'_wrong-provider'
                badpr=comp(name,original[:i]+region.replace(a0,b'initial_index:u64 = const() {"value":1}')+original[j:])
                detect(name,callers[cn],badpr,good,('combined-' if cn=='v5' else 'shift-')+'wrong-ffs-provider')
        out=dict(status='PASS_ORDINARY_PARITY_FNS_V5_V6_PROVIDER_V5_JOINT',compiler_sha256=COMP,decoder_sha256=DECODE,canonical_provider=PROVIDER,v4_provider=V4,v5_provider=V5,v5_caller=COMBINED,v6_caller=PRIOR_SHIFT,original_report_sha256=sha(raw),source_lock_sha256=sha(rawlock),previous_v6_receipt_sha256=sha(hist),exact_caller_abi_sha256=sha(callers['v5'][2]),exact_provider_abi_sha256=sha(providers['v4'][2]),caller_relocations=1,actual_reachable_provider=['native_linux_ffs64_nonzero_v1'],actual_missing_duplicate_link_refusals=refusals,mathematical_proof=proof,replay=replay,actual_compiled_controls=results,scope='Only original anonymous supplied numeric words and narrowed rank; no actual bitmap, resource, permission, device, kernel or system. All six complete 7-export graphs both orders strict before any invocation. Prior original typed gate controls not rerun. No costs repeated, no claim for uncalled provider exports.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],rows=prior['comparison']['actual_native_calls'],proof=proof,controls=len(results))))
if __name__=='__main__':main()
