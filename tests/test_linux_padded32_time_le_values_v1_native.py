#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generic padded ILP32 LE copied-time ABI, actual MIPS O32 original C."""
import argparse,hashlib as H,json,os,pathlib as P,random,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_time_abi_values_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_padded_time_le_v1 as author
import author_linux_sparc32_time_be_values_v1 as sparc
import author_linux_compact_time_be_v1 as m68k
LOCK=ROOT/'compatibility/linux-padded32-time-le-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes());ERR=(1<<64)-22
def unpack(p,b):
    _,aw,_,_,n,*_=p;ai,_=author.strides(p);vals=[]
    for i in range(n):vals.extend(raw.words(b[ai*i:ai*i+sum(aw)],aw,'little'))
    return vals
def pack_input(p,values,padding):
    _,aw,_,_,n,*_=p;ai,_=author.strides(p)
    return b''.join(raw.pack(values[2*i:2*i+2],aw,'little')+padding[i][:ai-sum(aw)] for i in range(n))
def pack_output(p,values):
    _,_,bw,_,n,*_=p;_,bo=author.strides(p)
    return b''.join(raw.pack(values[2*i:2*i+2],bw,'little')+bytes(bo-sum(bw)) for i in range(n))
def model(p,b):
    _,aw,bw,trans,n,*_=p;vals=unpack(p,b)
    return pack_output(p,[x-(1<<32) if t=='sign32' and x&(1<<31) else x for x,t in zip(vals,trans*n)])
def original(linux):
    c=old.original_code(linux);c=c[:c.index('union value {')]
    c=c.replace('sizeof(struct timespec64)==(__SIZEOF_LONG__==8?16:12)','sizeof(struct timespec64)==16').replace('sizeof(struct itimerspec64)==(__SIZEOF_LONG__==8?32:24)','sizeof(struct itimerspec64)==32')
    c=c.replace('typedef signed long long __kernel_time64_t;','#include <asm/posix_types.h>')
    c+='''
_Static_assert(sizeof(long)==4 && sizeof(void*)==4 && __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"actual MIPS O32");
_Static_assert(sizeof(struct timespec64)==16 && __alignof__(struct timespec64)==8 && __builtin_offsetof(struct timespec64,tv_nsec)==8,"actual padded native stride");
_Static_assert(sizeof(struct itimerspec64)==32 && __builtin_offsetof(struct itimerspec64,it_value)==16,"actual padded pair stride");
union value {struct timespec64 t;struct itimerspec64 it;struct __kernel_timespec k;struct __kernel_itimerspec ik;struct old_timespec32 o;struct old_itimerspec32 io;};
int original(unsigned int mode,const void *raw,void *out){union value src,dst;int rc;for(unsigned j=0;j<sizeof(dst);j++)((unsigned char*)&dst)[j]=0x5a;
 use_compat=0;old_x32=0;switch(mode){
'''
    for mode,p in author.SELECTED:
        name,aw,bw,trans,n,*_=p;ai,bo=author.strides(p);get=name.startswith('get');oldfmt='old' in name;pair=n==2
        native='it' if pair else 't';wire=('io' if oldfmt and pair else 'ik' if pair else 'o' if oldfmt else 'k')
        fn=('get' if get else 'put')+('_old_itimerspec32' if oldfmt and pair else '_itimerspec64' if pair else '_old_timespec32' if oldfmt else '_timespec64')
        inp=wire if get else native;outp=native if get else wire
        args=f'&dst.{native}, &src.{wire}' if get else f'&src.{native}, &dst.{wire}'
        c+=f'case {mode}: copied_value(&src,raw,{ai*n});rc={fn}({args});if(!rc)copied_value(out,&dst,{bo*n});return rc;\n'
    return c+'default:__builtin_trap();}}\n'
def cprog(c,rows,negative):
    lines=[]
    for i,(mode,p,b) in enumerate(rows):
        out=bytearray(model(p,b))
        if negative and i==0:out[0]^=1
        lines.append('{%d,%d,%d,{%s},{%s}},'%(mode,len(out),int(p[0].startswith('get')),','.join(map(str,b)),','.join(map(str,out))))
    return c+'''
struct row{unsigned mode,n,padded;unsigned char input[32],expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];for(unsigned j=0;j<56;j++)out[j]=0xa7;if(original(r->mode,r->input,out+12))return 1;for(unsigned j=0;j<56;j++){if(j>=12&&j<12+r->n&&r->padded&&(j-12)%16>=12){
#ifdef OBSERVE_PADDING
if(out[j]!=0x5a)return 4;
#endif
continue;}if(out[j]!=(j<12||j>=12+r->n?0xa7:r->expected[j-12]))return 2;}}return 0;}
void _start(void){int result=evaluate();register int v0 __asm__("$2")=4001;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}
'''
def main():
    p=argparse.ArgumentParser()
    for x in ('linux-root','headers','build','compiler','mips-root','qemu-mipsel'):p.add_argument('--'+x,type=P.Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.mips_root.resolve();qemu=a.qemu_mipsel.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc';l=json.loads(LOCK.read_text())
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['exported_headers'].items()) and iv(gcc.resolve())==l['mips_gcc'] and iv(qemu)==l['qemu']
    core.tool(c,l['compiler_sha256'])
    assert author.author_for(sparc.symbol,sparc.strides,'big')==sparc.author() and author.author_for(m68k.symbol,m68k.strides,'big')==m68k.author()
    src=(ROOT/'src/linux_padded32_time_le_values_v1.hepta').read_bytes();assert src==author.author().encode()
    oldsrc=(ROOT/'src/linux_time_abi_values_v1.hepta').read_bytes();ns=[author.symbol(p) for _,p in author.SELECTED];on=['native_linux_time_abi_'+p[0]+'_v1' for _,p in author.SELECTED]
    pairs=[raw.native(d/('cold_'+n),c,src,ns) for n in ('a','b')]
    priors=[raw.native(d/('prior_'+n),c,oldsrc,on,l['prior_object']) for n in ('a','b')]
    assert pairs[0][1:3]==pairs[1][1:3] and priors[0][1:3]==priors[1][1:3]
    rng=random.Random(0x0a3216);edges=(0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1);rows=[];cases={};guards=0;sha=H.sha256();padding_pairs=0
    for k,(mode,p) in enumerate(author.SELECTED):
        _,aw,bw,t,n,*_=p;ai,bo=author.strides(p);alen=ai*n;blen=bo*n;name=ns[k]
        vectors=[[v if i==j else 0 for i in range(2*n)] for j in range(2*n) for v in edges]+[[rng.getrandbits(8*w) for w in aw*n] for _ in range(64)]
        corpus=[pack_input(p,x,[bytes(4)]*n) for x in vectors]
        if not p[0].startswith('get'):
            for x in vectors[:16]:
                b=pack_input(p,x,[bytes(4)]*n);z=pack_input(p,x,[b'\xff'*4]*n);assert model(p,b)==model(p,z);corpus.extend((b,z));padding_pairs+=1
        for i,b in enumerate(corpus):
            want=model(p,b);compact=raw.pack(unpack(p,b),aw*n,'little');sha.update(b+want)
            for pair,prior in zip(pairs,priors):
                rc,v=raw.invoke(prior[0][on[k]],compact,sum(bw)*n);assert rc==0 and pack_output(p,raw.words(v,bw*n,'little'))==want
                assert raw.invoke(pair[0][name],b,blen,off=13+i%8)==(0,want)
            rows.append((mode,p,b))
        for fs,*_ in pairs:
            for il,ol in ((0,blen),(alen-1,blen),(alen+1,blen),(alen,0),(alen,blen-1),(alen,blen+1)):
                assert raw.invoke(fs[name],corpus[0],blen,il,ol)[0]==ERR;guards+=1
        cases[name]=len(corpus)
    code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
    flags=['-march=mips32r2','-mabi=32','-EL','-mno-abicalls','-G0','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
    for opt,neg,pad in [('O0',False,False),('O2',False,False),('O2',True,False),('O0',False,True),('O2',False,True)]:
        label=opt+('_negative' if neg else '_padding_observation' if pad else '');p=d/(label+'.c');exe=d/label;p.write_text(cprog(code,rows,neg));core.run([gcc,'-'+opt,*flags,*(['-DOBSERVE_PADDING'] if pad else []),p,'-o',exe],env=env)
        hdr=core.run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'MIPS' in hdr and b'little endian' in hdr and b'o32' in hdr
        rc=S.run([str(qemu),str(exe)]).returncode
        if pad:assert rc in (0,4),rc
        else:assert rc==(2 if neg else 0),rc
        refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
    muts={};specs=[('wrong_canonical_pad','get64_ilp32','z:u8 = const() {"value":0}','z:u8 = const() {"value":1}'),('wrong_pair_stride','put_pair64_ilp32','ip16:usize = const() {"value":16}','ip16:usize = const() {"value":12}'),('wrong_sign_fill','get_old32_ilp32','fullbyte0:u64 = const() {"value":255}','fullbyte0:u64 = const() {"value":254}')]
    for label,profile,x,y in specs:
        _,p=next((i,p) for i,p in author.SELECTED if p[0]==profile);sym=author.symbol(p);a0=src.index(('fn '+sym+'(').encode());b0=src.index(b'\nend\n',a0);part=src[a0:b0];assert x.encode() in part;mut=src[:a0]+part.replace(x.encode(),y.encode(),1)+src[b0:]
        fs,o,*_=raw.native(d/label,c,mut,ns);ai,bo=author.strides(p)
        b=bytearray(range(ai*p[4]));b[3]=0x81
        assert raw.invoke(fs[sym],bytes(b),bo*p[4])!=(0,model(p,bytes(b)));muts[label]=o
    r={'status':'PASS','new_hia_exports':8,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_compact_i386_object':priors[0][1],'cases_per_provider':len(rows),'per_export':cases,'guards':guards,'input_padding_pairs':padding_pairs,'mutants':muts,'originals':refs,'transcript_sha256':sha.hexdigest(),'historical_BE_generator_exact_reproduction':['SPARC32','M68K'],'canonical_padding_policy':'HIA get output padding zero; original C compares only named fields. Separate actual padding observation rc0 means sentinel remains, rc4 differs; not a target-general promise. Put ignores input padding.','scope':'supplied copied time structure values only; no actual clock, timer, APIs or user memory','physical_mips_o32_hia':'HOLD; actual MIPS O32 LE original C under QEMU-user, HIA x64'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'padding_pairs':padding_pairs,'originals':{k:v['rc'] for k,v in refs.items()}}))
if __name__=='__main__':main()
