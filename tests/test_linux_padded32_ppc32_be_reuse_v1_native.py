#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual PPC32 BE original copied values reuse the same qualified padded32 BE HIA."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as raw
import test_linux_sparc32_time_be_values_v1_native as padded
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_sparc32_time_be_values_v1 as author
LOCK=ROOT/'compatibility/linux-padded32-ppc32-be-reuse-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
def guard(build,qemu):
    stat=os.statvfs(build)
    if stat.f_bavail*stat.f_frsize<5.3*1024**3 or stat.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in build.rglob('*') if p.is_file())+qemu.stat().st_size>15*1024**2:raise ValueError('small target replay budget')
def main():
    p=argparse.ArgumentParser()
    for x in ('linux-root','headers','build','ppc-root','qemu-ppc','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);q=a.qemu_ppc.resolve();guard(d,q)
    l=json.loads(LOCK.read_text());root=a.ppc_root.resolve();gcc=root/'usr/bin/powerpc64le-linux-gnu-gcc'
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['exported_headers'].items()) and iv(gcc.resolve())==l['ppc_gcc'] and iv(q)==l['qemu']
    libs=[C.CDLL(str(f.resolve())) for f in (a.joint_a,a.joint_b)]
    assert iv(a.joint_a)==iv(a.joint_b)==l['joint_provider']
    funcs=[]
    for lib in libs:
        fs={}
        for _,p in author.SELECTED:
            n=author.symbol(p);f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs[n]=f
        funcs.append(fs)
    rng=random.Random(0xbe3216);edges=(0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1);rows=[];guards=0;pairs=0;sha=H.sha256()
    for mode,p in author.SELECTED:
        _,aw,bw,t,n,*_=p;ai,bo=author.strides(p);alen=ai*n;blen=bo*n
        vectors=[[v if i==j else 0 for i in range(2*n)] for j in range(2*n) for v in edges]+[[rng.getrandbits(8*w) for w in aw*n] for _ in range(96)]
        corpus=[padded.pack_input(p,x,[bytes(4)]*n) for x in vectors]
        if not p[0].startswith('get'):
            for x in vectors[:32]:
                b=padded.pack_input(p,x,[bytes(4)]*n);z=padded.pack_input(p,x,[b'\xff'*4]*n);assert padded.model(p,b)==padded.model(p,z);corpus.extend((b,z));pairs+=1
        for i,b in enumerate(corpus):
            want=padded.model(p,b);sha.update(b+want)
            for fs in funcs:assert raw.invoke(fs[author.symbol(p)],b,blen,off=13+i%8)==(0,want)
            rows.append((mode,p,b))
        for fs in funcs:
            for il,ol in ((0,blen),(alen-1,blen),(alen+1,blen),(alen,0),(alen,blen-1),(alen,blen+1)):
                assert raw.invoke(fs[author.symbol(p)],corpus[0],blen,il,ol)[0]==(1<<64)-22;guards+=1
    assert sha.hexdigest()==l['prior_sparc_transcript_sha256']
    c=padded.original(a.linux_root).replace('actual SPARC32','actual PPC32 BE')
    # The only executable wrapper change is ordinary process termination; original
    # copied-value C bodies and deterministic rows remain intact.
    def gen(negative):
        prog=padded.cprog(c,rows,negative)
        return re.sub(r'void _start\(void\)\{[^\n]+\}', 'void _start(void){int result=evaluate();register int r0 __asm__("r0")=1;register int r3 __asm__("r3")=result;__asm__ volatile("sc"::"r"(r0),"r"(r3):"memory");__builtin_unreachable();}',prog)
    pos=d/'original.c';neg=d/'negative.c';pos.write_text(gen(False));neg.write_text(gen(True))
    env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
    flags=['-m32','-mbig-endian','-mcpu=440','-mno-vsx','-mno-altivec','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
    refs={}
    for opt,bad,pad in [('O0',False,False),('O2',False,False),('O2',True,False),('O0',False,True),('O2',False,True)]:
        label=opt+('_negative' if bad else '_padding_observation' if pad else '');source=neg if bad else pos;exe=d/label
        core.run([gcc,'-'+opt,*flags,*(['-DOBSERVE_PADDING'] if pad else []),source,'-o',exe],env=env)
        hdr=core.run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'PowerPC' in hdr and b'big endian' in hdr
        rc=S.run([str(q),'-cpu','440',str(exe)]).returncode
        if pad:assert rc in (0,4),rc
        else:assert rc==(2 if bad else 0),rc
        refs[label]={'source':iv(source),'elf':iv(exe),'rc':rc}
        guard(d,q)
    r={'status':'PASS','target_cpu_profile':'PPC440 explicit target GCC/QEMU','new_hia_exports':0,'reused_existing_padded32_exports':8,'source_lock':iv(LOCK),'joint_provider':l['joint_provider'],'actual_linked_provider_indices':[0,1],
       'cases_per_provider':len(rows),'guards':guards,'padding_pairs':pairs,'transcript_sha256':sha.hexdigest(),'prior_sparc_exact_transcript':True,'actual_ppc32_be_originals':refs,
       'canonical_padding_policy':'HIA zero output pad; C named fields only, separate sentinel observation','scope':'supplied copied values only; no actual clock, timer, user address, dispatcher or physical target HIA'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q)
    print(json.dumps({'cases':len(rows),'guards':guards,'padding_pairs':pairs,'originals':{k:v['rc'] for k,v in refs.items()}}))
if __name__=='__main__':main()
