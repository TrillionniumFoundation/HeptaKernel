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
PRIOR_SHIFT=('linux_parity8_projection_fns64_prior_shift_v6','e56020fa33a7180901b3e84b9848bc342137a2517eb95bb674105f2e1b9a7f0b',None)
PROVIDER=('linux_bit_scan_v1','e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844','940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a')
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
    old,mid,new,provider,parity,combined,shifted=map(source,(OLD,MID,NEW,PROVIDER,PARITY,COMBINED,PRIOR_SHIFT));assert hashlib.sha1(b'blob '+str(len(provider)).encode()+b'\0'+provider).hexdigest()==lock['existing_provider']['git_blob']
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
        pr=comp('provider',provider,PROVIDER[2]);o0=comp('old',old,OLD[2]);om=comp('mid',mid,MID[2]);o1=comp('new',new,NEW[2]);o2=comp('combined',combined,COMBINED[2]);o3=comp('prior_shift',shifted,PRIOR_SHIFT[2]);assert o0[2]==om[2]==o1[2]==o2[2]==o3[2]
        for o in (o0,om,o1,o2,o3):
            rel=run('readelf','-Wr',o[0]);assert rel.count(b'R_X86_64_PLT32')==1 and b'native_linux_ffs64_nonzero_v1' in rel
        def link(tag,objs):
            so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*objs,'-o',so)
            assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
            st=stack.analyze(so,7);assert st['engineering_pass']==7
            return so,st
        links={}
        for tag,v in [('old',o0),('mid',om),('new',o1),('combined',o2),('prior_shift',o3)]:
            for order,objs in [('forward',[pr[0],v[0]]),('reverse',[v[0],pr[0]])]:links[tag+'_'+order]=link(tag+'_'+order,objs)
        # Both original and candidate graph orders are now strict before any execution.
        for order in ('forward','reverse'):
            b=links['old_'+order][1]['entries'];n=links['new_'+order][1]['entries']
            for name,x in b.items():
                if name!='native_linux_fns64_value_v1':assert x['native_SP_excursion_bound']==n[name]['native_SP_excursion_bound']
            combined_entries=links['combined_'+order][1]['entries'];assert all(combined_entries[name]['native_SP_excursion_bound']==n[name]['native_SP_excursion_bound'] for name in n if name!='native_linux_parity8_value_v1')
        for label,objs in [('missing',[o1[0]]),('duplicate',[pr[0],pr[0],o1[0]]),('combined-missing',[o2[0]]),('combined-duplicate',[pr[0],pr[0],o2[0]]),('shift-missing',[o3[0]]),('shift-duplicate',[pr[0],pr[0],o3[0]])]:
            z=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*map(str,objs),'-o',str(d/(label+'.so'))],capture_output=True);assert z.returncode!=0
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
        good=compare.native(links['new_forward'][0]);cg=compare.native(links['combined_forward'][0]);sg=compare.native(links['prior_shift_forward'][0]);rc=[compare.oracle(refs['o0']),compare.oracle(refs['o2'])];results={}
        def detect(tag,o,p):
            so,st=link(tag+'-linked',[p[0],o[0]]);f=compare.native(so)
            for m,w,n in compare.cases():
                want=compare.model(m,w,n);observed=compare.invoke(f,m,w,n)
                if observed!=want:
                    assert compare.invoke(good,m,w,n)==want==compare.invoke(cg,m,w,n)==compare.invoke(sg,m,w,n) and all(compare.invoke(x,m,w,n)==want for x in rc)
                    results[tag]=dict(mode=m,word=w,n=n,expected=want,observed=observed,object_sha256=sha(o[1]),provider_object_sha256=sha(p[1]),strict_pass=st['engineering_pass']);return
            raise AssertionError(tag)
        for tag,mode,a0,b0 in muts:
            i=new.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=new.index(b'\nend\n',i)+5;s=new[i:j];assert s.count(a0)==1
            detect(tag,comp(tag,new[:i]+s.replace(a0,b0)+new[j:]),pr)
        combined_muts=[]
        for tag,mode,a0,b0 in muts:
            if tag=='wrong-parity-fold':a0,b0=b'bit.xor(value,upper)',b'bit.or(value,upper)'
            if tag=='wrong-parity-mask':
                a0=b'  upper:u64 = int.shr.checked(value,four)\n  folded:u64 = bit.xor(value,upper)'
                b0=b'  mask:u64 = const() {"value":127}\n  byte:u64 = bit.and(value,mask)\n  upper:u64 = int.shr.checked(byte,four)\n  folded:u64 = bit.xor(byte,upper)'
            i=combined.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=combined.index(b'\nend\n',i)+5;reg=combined[i:j];assert reg.count(a0)==1
            detect('combined-'+tag,comp('combined-'+tag,combined[:i]+reg.replace(a0,b0)+combined[j:]),pr)
            assert all(results[tag][key]==results['combined-'+tag][key] for key in ('mode','word','n','expected','observed'))
        for tag,mode,a0,b0 in muts:
            if tag=='wrong-parity-fold':a0,b0=b'bit.xor(value,upper)',b'bit.or(value,upper)'
            if tag=='wrong-parity-mask':
                a0=b'  upper:u64 = int.shr.checked(value,four)\n  folded:u64 = bit.xor(value,upper)'
                b0=b'  mask:u64 = const() {"value":127}\n  byte:u64 = bit.and(value,mask)\n  upper:u64 = int.shr.checked(byte,four)\n  folded:u64 = bit.xor(byte,upper)'
            if tag=='wrong-parallel-prior':
                a0,b0=b'int.shr.checked(prior_sums,basep)',b'int.shr.checked(asums,basep)'
            i=shifted.index(b'fn '+compare.NAMES[mode].encode()+b'(');j=shifted.index(b'\nend\n',i)+5;reg=shifted[i:j];assert reg.count(a0)==1
            detect('shift-'+tag,comp('shift-'+tag,shifted[:i]+reg.replace(a0,b0)+shifted[j:]),pr)
            if tag!='wrong-parallel-prior':assert all(results[tag][key]==results['shift-'+tag][key] for key in ('mode','word','n','expected','observed'))
        i=provider.index(b'fn native_linux_ffs64_nonzero_v1(');j=provider.index(b'\nend\n',i)+5;s=provider[i:j];a0=b'initial_index:u64 = const() {"value":0}';assert s.count(a0)==1
        badpr=comp('wrong-provider',provider[:i]+s.replace(a0,b'initial_index:u64 = const() {"value":1}')+provider[j:]);detect('wrong-ffs-provider',o1,badpr);detect('combined-wrong-ffs-provider',o2,badpr);detect('shift-wrong-ffs-provider',o3,badpr)
        assert all(results['wrong-ffs-provider'][key]==results['combined-wrong-ffs-provider'][key] for key in ('mode','word','n','expected','observed'))
        out=dict(status='PASS_ORDINARY_PARITY_FNS_PREVIOUS_BYTE_SHIFT',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,mid=MID,new=NEW,parity=PARITY,combined=COMBINED,combined_object_sha256=sha(o2[1]),prior_shift=PRIOR_SHIFT,prior_shift_object_sha256=sha(o3[1]),unchanged_provider=PROVIDER,original_report_sha256=sha(raw),source_lock_sha256=sha(rawlock),exact_caller_abi_sha256=sha(o1[2]),caller_relocations=1,actual_missing_duplicate_link_refusals=6,mathematical_proof=proof,replay=replay,actual_compiled_controls=results,scope='Only original anonymous supplied numeric words and narrowed rank; no actual bitmap, resource, permission, device, kernel or system. Same full ordinary two-object linked graph; prior original typed gate controls pinned but not rerun or claimed for new object. No new backend or actual original data export.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],rows=prior['comparison']['actual_native_calls'],proof=proof,controls=len(results))))
if __name__=='__main__':main()
