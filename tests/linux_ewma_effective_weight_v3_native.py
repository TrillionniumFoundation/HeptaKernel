#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original conditional arithmetic for caller-supplied numbers; strict-first LP64 and ILP32 replay."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
import linux_ewma_copied_values_v1_compare as lp
import linux_ewma_ilp32_copied_values_v1_compare as ilp
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
C='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
PINS={'lp-old':('linux_ewma_copied_values_v1','e1900805c732363cbd99184fdf8c2016df98db49950934d4700a510765c39421','1ced1128fbfa2c78241d9bf7eeab3e2d753e3384d94301ef674412c0d3fa8962'),'lp-new':('linux_ewma_first_branch_v2','ffb16f936259ec5207b8d9f68ee286af88d5a2afba2750a08ee0cd66dc2a142e','79f9214dfee52f44a80fc79291cfb0af4620969262232dabd7a1d1cfa0e1b8bf'),'ilp-old':('linux_ewma_ilp32_copied_values_v1','10813b3f1f5766e5b1ba87b1a2a9094337d20454f2fac389cad74ffbdd0aad1f','745110e9652aa4ed9b085fcb1a08017649caad8c8168723cdd54cd4684e07946'),'ilp-new':('linux_ewma_ilp32_first_branch_v2','513ba462c1c0280fe4818d69065549f2d347ca6629e12b7e512005a9fd41b720','b28f1a3cbb474a5fe764de9654a47d80098e10c07ffc3b8dcfde2da8f10e542f'),'lp-effective':('linux_ewma_effective_weight_v3','f996fdab6bac627e96c97f7fee93a50241c285793b72170a84cadd202743616f','fb1d33e9b36fb0d92ac7d14530cf55a94a1a80de01efa4bf8f77d7f7a38f58cc'),'ilp-effective':('linux_ewma_ilp32_effective_weight_v3','69d22d87915c1b3664e2657f8456f03a0eab3bc7a043cc693505c1d4bca901ed','79190b1d45d72c8fcd6017f8d896d9b79b508274cbf2a27d0ba2f660de06c103')}
RECEIPTS={'lp':'60e1a9718b7b4cea02f22a9fcb76ff4c5ee22eadb6b20c0ac5f0bbc897782cb8','ilp':'c4bf60d5f3c6385b8b8556a3bb35efc9f0d01a2a01a780111a4aa358092a1a9a'}
STEM={'lp':'linux_ewma_copied_values_v1','ilp':'linux_ewma_ilp32_copied_values_v1'}
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),capture_output=True,timeout=180,check=True,**kw).stdout
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--upstream-dir',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();q=a.qemu_i386.resolve();assert sha(c.read_bytes())==C and sha(q.read_bytes())==Q and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    prior={};locks={};fix={}
    for kind,stem in STEM.items():
        fix[kind]=R/'tests/fixtures'/stem;raw=(R/'docs/evidence'/('native-'+stem.replace('_','-')+'.json')).read_bytes();assert sha(raw)==RECEIPTS[kind];prior[kind]=json.loads(raw);l=(R/'compatibility'/('native-'+stem.replace('_','-')+'-source-lock.json')).read_bytes();assert sha(l)==prior[kind]['source_lock']['sha256'];locks[kind]=json.loads(l)
    for kind,lk in locks.items():
        up=[]
        for file,row in lk['source_files'].items():
            b=(a.upstream_dir/row.get('local_name',Path(file).name)).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and git(b)==row['git_blob'];up.append(b)
        for name,row in lk['exact_excerpts'].items():
            b=(fix['lp']/name).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and any(b in x for x in up)
    sources={k:(R/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items()};assert all(sha(b)==PINS[k][1] for k,b in sources.items());run(sys.executable,R/'tools/author_linux_ewma_first_branch_v2.py','--check');run(sys.executable,R/'tools/author_linux_ewma_effective_weight_v3.py','--check')
    proof={}
    for kind,m,width in [('lp',lp,64),('ilp',ilp,32)]:
        mod=1<<width;first=0
        for w in range(width):
            for p0 in range(31):
                for x in (0,1,mod-1,mod//2):
                    # First branch returns the exact unsigned scaled supplied integer. For nonzero, original recurrence and guards unchanged.
                    assert (x<<p0)%mod==m.value(0,(0,x,p0,w))[1];first+=1
        proof[kind]=first
        # With reduced i=0, effective=0, ((0<<0)-0+scaled) mod word width >>0 == scaled. Else effective original w. Check all original supplied rows including narrow-to-zero.
        n=0
        for mode,row in m.cases():
            valid,want=m.value(mode,row)
            if mode!=0 or not valid:continue
            i,v,p0,w=row;i%=mod;v%=mod;scaled=(v<<p0)%mod;effective=0 if i==0 else w
            assert ((((i<<effective)-i+scaled)%mod)>>effective)==want;n+=1
        proof[kind+'-effective-all-original-valid-add']=n
    with tempfile.TemporaryDirectory() as t:
        d=Path(t)
        def build(tag,b,kind,pin=None):
            ob=run(c,input=b,env={'PATH':''});assert ob==run(c,input=b,env={'PATH':''}) and (pin is None or sha(ob)==pin);o=d/(tag+'.o');o.write_bytes(ob);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();m=lp if kind=='lp' else ilp;stack.NAMES={m.ADD,m.READ,m.VALID};st=stack.analyze(so,3);assert st['engineering_pass']==3 and st['engineering_hold']==0;abi=d/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),o,d/(tag+'-copy.o'));assert o.read_bytes()==ob;return so,st,abi.read_bytes(),sha(ob)
        parts={k:build(k,b,k.split('-')[0],PINS[k][2]) for k,b in sources.items()};assert parts['lp-old'][2]==parts['lp-new'][2]==parts['lp-effective'][2] and parts['ilp-old'][2]==parts['ilp-new'][2]==parts['ilp-effective'][2]
        # Original exact macro profiles, in distinct output directories, pin generated literal identity.
        for kind,width in [('lp',64),('ilp',32)]:
            o=d/kind;o.mkdir();rows=[]
            for p0 in range(31):
                for w in range(width):
                    n=f'p{p0}w{w}';rows.append(f'DECLARE_EWMA({n},{p0},(1UL<<{w}))');typ='uint64_t' if kind=='lp' else 'unsigned long';rows.append(f'static {typ} f_{n}({typ} i,{typ} v,unsigned mode) {{ struct ewma_{n} e; ewma_{n}_init(&e); e.internal=i; if(mode==0) {{ ewma_{n}_add(&e,v); return e.internal; }} return ewma_{n}_read(&e); }}')
            rows.append('static profile_fn const profiles[] = {'+','.join(f'f_p{p0}w{w}' for p0 in range(31) for w in range(width))+'};');g=o/'profiles.inc';g.write_text('\n'.join(rows)+'\n');assert sha(g.read_bytes())==prior[kind]['generated_profile_instantiations']['sha256']
        original=d/'lp'/'original.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',d/'lp',fix['lp']/'oracle.c','-o',original)
        guard={}
        for k in ('lp','ilp'):
            exe=d/(k+'-guard');run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests'/(STEM[k]+'_stack.c'),'-o',exe,'-ldl');guard[k]=exe
        results={}
        for tag,(so,st,abi,ob) in parts.items():
            k=tag.split('-')[0];out=d/(tag+'.json');corpus=d/(tag+'.bin');module=lp if k=='lp' else ilp;args=['--original',original] if k=='lp' else ['--baseline',parts['lp-old'][0],'--rows',d/(tag+'-rows.inc')];run(sys.executable,'-I','-S','-B',Path(module.__file__),'--native',so,*args,'--output',out,'--corpus',corpus);res=json.loads(out.read_bytes());assert res==prior[k]['comparison'];g=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard[k],so,corpus));assert g==prior[k]['actual_protected_thread'];results[tag]=dict(static_stack=st,comparison=res,guard=g)
        for k in ('lp','ilp'):assert (d/(k+'-old.bin')).read_bytes()==(d/(k+'-new.bin')).read_bytes()==(d/(k+'-effective.bin')).read_bytes()
        rows=(d/'ilp-old-rows.inc').read_bytes();assert rows==(d/'ilp-new-rows.inc').read_bytes()==(d/'ilp-effective-rows.inc').read_bytes() and sha(rows)==prior['ilp']['i386_rows_source']['sha256'];(d/'ilp'/'rows.inc').write_bytes(rows);ic={}
        for name,opt,bad in [('o0','-O0',False),('o2','-O2',False),('wrong','-O2',True)]:
            exe=d/'ilp'/(name+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror']+(['-DWRONG_EXPECT'] if bad else []);run('gcc',*flags,'-I',d/'ilp',fix['ilp']/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr;z=subprocess.run([str(q),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr;ic[name]=dict(elf_sha256=sha(exe.read_bytes()),exit=z.returncode,rows=0 if bad else prior['ilp']['comparison']['original_rows_per_successful_i386_build'])
        cbad={}
        for k in ('lp','ilp'):
            for name in ('BAD_PRECISION','BAD_WEIGHT'):
                args=['gcc']+(['-m32','-ffreestanding'] if k=='ilp' else [])+['-fsyntax-only','-Wall','-Wextra','-Werror','-D'+name,str(fix[k]/'oracle.c')];z=subprocess.run(args,capture_output=True,timeout=20);assert z.returncode!=0 and b'static assertion failed' in z.stderr;cbad[k+'-'+name]=dict(exit=z.returncode,diagnostic='static assertion failed')
        controls={};ref=lp.oracle(original)
        for kind,m in [('lp',lp),('ilp',ilp)]:
            good=m.native(parts[kind+'-new'][0]);old=sources[kind+'-old'];new=sources[kind+'-new'];i=b'i' if kind=='lp' else b'ii';v=b'v' if kind=='lp' else b'vv';i2=i+b'2'
            oldcontrols=[('wrong-first-branch',b'compare.eq('+i+b',z)',b'compare.ne('+i+b',z)'),('wrong-add-scale',b'int.shl.checked('+v+b',p)',b'int.shr.checked('+v+b',p)'),('wrong-weight',b'int.shl.checked('+i+b',w)',b'int.shl.checked('+i+b',p)'),('wrong-decay',b'int.sub.wrap(shifted,'+i+b')',b'int.add.wrap(shifted,'+i+b')'),('wrong-numerator',b'int.add.wrap(decay,scaled)',b'int.sub.wrap(decay,scaled)'),('wrong-read',b'int.shr.checked('+i+b',p)',b'int.shl.checked('+i+b',p)'),('wrong-profile-status',b'select(both,one,z)',b'select(both,z,one)')]
            if kind=='lp':oldcontrols.append(('wrong-mix-shift',b'int.shr.checked(numerator,w)',b'int.shr.checked(numerator,p)'))
            else:oldcontrols.append(('wrong-wrap',b'bit.and(raw_num,mask)',b'bit.or(raw_num,mask)'))
            def mutate(tag,s,l,r):assert s.count(l)==1;return s.replace(l,r)
            def detect(tag,data):
                so,st,_,h=build(tag,data,kind);f=m.native(so)
                for mode,row in m.cases():
                    valid,want=m.value(mode,row);got=m.invoke(f,mode,row)
                    if got!=want:
                        assert m.invoke(good,mode,row)==want
                        if kind=='lp' and valid and mode<2:assert ref(*row,mode)==want
                        controls[tag]=dict(row=row,mode=mode,expected=want,observed=got,strict_pass=st['engineering_pass'],object_sha256=h);return
                raise AssertionError(tag)
            for tag,l,r in oldcontrols:detect(kind+'-old-'+tag,mutate(tag,old,l,r))
            newcontrols=[('wrong-first-branch',b'compare.eq('+i+b',z)',b'compare.ne('+i+b',z)'),('wrong-add-scale',b'int.shl.checked('+v+b',p)',b'int.shr.checked('+v+b',p)'),('wrong-decay',b'int.sub.wrap(shifted,'+i2+b')',b'int.add.wrap(shifted,'+i2+b')'),('wrong-numerator',b'int.add.wrap(decay,scaled2)',b'int.sub.wrap(decay,scaled2)'),('wrong-read',b'int.shr.checked('+i+b',p)',b'int.shl.checked('+i+b',p)'),('wrong-profile-status',b'select(both,one,z)',b'select(both,z,one)')]
            if kind=='ilp':newcontrols.append(('wrong-wrap',b'bit.and(raw_num,mask2)',b'bit.or(raw_num,mask2)'))
            for tag,l,r in newcontrols:detect(kind+'-new-'+tag,mutate(tag,new,l,r))
            # Retain the original wrong shift by precision semantics via an explicit mutant-only parameter, not in the real candidate.
            if kind=='lp':base=mutate('pass-p',new,b'update(i,scaled,w)',b'update(i,scaled,w,p)');base=mutate('param-p',base,b'block update(i2:u64,scaled2:u64,w2:u64)',b'block update(i2:u64,scaled2:u64,w2:u64,p2:u64)')
            else:base=mutate('pass-p',new,b'update(ii,scaled,w,mask)',b'update(ii,scaled,w,mask,p)');base=mutate('param-p',base,b'block update(ii2:u64,scaled2:u64,w2:u64,mask2:u64)',b'block update(ii2:u64,scaled2:u64,w2:u64,mask2:u64,p2:u64)')
            detect(kind+'-new-wrong-weight',mutate('wrong-weight',base,b'int.shl.checked('+i2+b',w2)',b'int.shl.checked('+i2+b',p2)'))
            if kind=='lp':detect(kind+'-new-wrong-mix-shift',mutate('wrong-mix-shift',base,b'int.shr.checked(numerator,w2)',b'int.shr.checked(numerator,p2)'))
            effective=sources[kind+'-effective'];good=m.native(parts[kind+'-effective'][0])
            analogues=[
                ('wrong-first-branch',b'compare.eq('+i+b',z)',b'compare.ne('+i+b',z)'),
                ('wrong-add-scale',b'int.shl.checked('+v+b',p)',b'int.shr.checked('+v+b',p)'),
                ('wrong-weight',b'int.shl.checked('+i+b',effective)',b'int.shl.checked('+i+b',p)'),
                ('wrong-decay',b'int.sub.wrap(shifted,'+i+b')',b'int.add.wrap(shifted,'+i+b')'),
                ('wrong-numerator',b'int.add.wrap(decay,scaled)',b'int.sub.wrap(decay,scaled)'),
                ('wrong-read',b'int.shr.checked('+i+b',p)',b'int.shl.checked('+i+b',p)'),
                ('wrong-profile-status',b'select(both,one,z)',b'select(both,z,one)')]
            if kind=='lp':analogues.append(('wrong-mix-shift',b'  mix:u64 = int.shr.checked(numerator,effective)',b'  bad_effective:u64 = select(first,z,p)\n  mix:u64 = int.shr.checked(numerator,bad_effective)'))
            else:analogues.append(('wrong-wrap',b'bit.and(raw_num,mask)',b'bit.or(raw_num,mask)'))
            for tag,l,r in analogues:
                data=mutate(tag,effective,l,r)
                # Mutation-only restoration of old first-result bypass maintains exact original negative meaning.
                if tag in ('wrong-numerator','wrong-wrap'):data=mutate(tag+'-first-preserve',data,b'  ret(mix)',b'  checked:u64 = select(first,scaled,mix)\n  ret(checked)')
                detect(kind+'-effective-'+tag,data)
                historic=json.loads((R/'validation/native-linux-ewma-first-branch-v2-20261225/report.json').read_bytes())['actual_old_and_candidate_source_controls'][kind+'-old-'+tag]
                witness=controls[kind+'-effective-'+tag];assert all(json.loads(json.dumps(witness[k]))==historic[k] for k in ('row','mode','expected','observed'))
        out=dict(status='PASS_ORDINARY_EWMA_EFFECTIVE_WEIGHT_V3',compiler_sha256=C,decoder_sha256=DEC,qemu_sha256=Q,pins=PINS,prior_receipts=RECEIPTS,proof_first_branch=proof,results=results,actual_i386_original_C=ic,actual_original_C_bad_compile_controls=cbad,actual_old_and_candidate_source_controls=controls,full_linux='HOLD',scope='Only original anonymous supplied EWMA integer arithmetic, no actual memory or scheduler state. Effective zero weight when supplied internal is zero gives exactly original scaled first result; otherwise original recurrence weight retained. All original validity/narrowing, scaled value, and nonzero math preserved; six independently complete three-export graphs strict before actual invocation. Original i386 C runs through original old LP64 comparison baseline. All source controls strict; old raw typed history not rerun. No adoption or actual system.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status=out['status'],proof=proof,controls=len(controls))))
if __name__=='__main__':main()
