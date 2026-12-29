#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite anonymous indexed rank union and actual sequential copied find results."""
import argparse,ctypes as C,itertools,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,ERR
from test_linux_sched_supplied_uf_find_v1_native import ROOT,LOCK,UA_LOCK,UA,N as FIND,IMP as FIND_IMP,cases as find_cases,valid,model as find_model,ex
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
N='linux_sched_supplied_uf_union_v1'
IMP={'native_linux_sched_supplied_uf_find_v1':2,'native_linux_get_unaligned_le16_v1':6,'native_linux_get_unaligned_le32_v1':3,'native_linux_put_unaligned_le16_v1':1,'native_linux_put_unaligned_le32_v1':1}
M32=(1<<32)-1
def model(p,r,i,j):
    root1,p1=find_model(p,i);root2,p2=find_model(p1,j);pp=list(p2);rr=list(r)
    if root1!=root2:
        if r[root1]<r[root2]:pp[root1]=root2
        elif r[root1]>r[root2]:pp[root2]=root1
        else:pp[root2]=root1;rr[root1]=(rr[root1]+1)&M32
    return (root1,tuple(p1)),(root2,tuple(pp),tuple(rr))
def cases():
    good,bad=find_cases();rs=[];rng=random.Random(0x55464e)
    for k,(p,i) in enumerate(good):
        n=len(p);j=(i*3+n//2+k)%n
        mode=k%5;r=tuple(0 if mode==0 else M32 if mode==1 else q if mode==2 else n-q if mode==3 else rng.getrandbits(32) for q in range(n))
        rs.append((p,r,i,j))
    for n in range(1,4):
        for p in itertools.product(range(n),repeat=n):
            if valid(p):
                for i in range(n):
                    for j in range(n):rs.append((p,tuple((k*7+i+j)%3 for k in range(n)),i,j))
    for a,b in itertools.product((0,1,M32),repeat=2):
        for i,j in ((0,1),(1,0),(0,0)):rs.append(((0,1),(a,b),i,j))
    rs += [((0,0,1,2,3),(M32,1,2,3,4),4,0),((0,0,1,2,3),(0,1,2,3,4),4,3)]
    invalid=[(p,tuple(0 for _ in p),i,min(1,len(p)-1)) for p,i in bad]
    return rs,invalid
def ccode(root,rs):
    h=(root/'include/linux/union_find.h').read_text();s=(root/'lib/union_find.c').read_text();base=ex(h,'struct uf_node {','\n};')+'\n'+ex(s,'struct uf_node *uf_find(','\n}')+'\n'+ex(s,'void uf_union(','\n}')+'\n'
    rows=[];parents=[];ranks=[];out_len=0
    for p,r,i,j in rs:
        rows.append((len(p),i,j,len(parents)));parents.extend(p);ranks.extend(r);out_len+=2+3*len(p)
    return '''
typedef unsigned short u16; typedef unsigned int u32;
_Static_assert(sizeof(u32)==4,"rank width");
'''+base+'''
struct row{unsigned n,i,j,offset;};
static const struct row rows[]={'''+','.join('{%d,%d,%d,%d}'%x for x in rows)+'''};
static const u16 parents[]={'''+','.join(map(str,parents))+'''};
static const u32 ranks[]={'''+','.join(str(v)+'U' for v in ranks)+'''};
static u32 result['''+str(out_len)+'''];
static struct uf_node nodes[64],shadow[64];
static void compute(void){
 unsigned offset=0;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];
  for(unsigned k=0;k<r.n;k++){
   nodes[k].parent=&nodes[parents[r.offset+k]];nodes[k].rank=ranks[r.offset+k];
   shadow[k].parent=&shadow[parents[r.offset+k]];shadow[k].rank=ranks[r.offset+k];
  }
  uf_union(&nodes[r.i],&nodes[r.j]);
  struct uf_node *root1=uf_find(&shadow[r.i]);
  result[offset++]=(unsigned)(root1-shadow);
  for(unsigned k=0;k<r.n;k++)result[offset++]=(unsigned)(shadow[k].parent-shadow);
  struct uf_node *root2=uf_find(&shadow[r.j]);
  result[offset++]=(unsigned)(root2-shadow);
  for(unsigned k=0;k<r.n;k++)result[offset++]=(unsigned)(nodes[k].parent-nodes);
  for(unsigned k=0;k<r.n;k++)result[offset++]=nodes[k].rank;
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){
 compute();const unsigned char *p=(const unsigned char*)result;unsigned n=sizeof(result);
 while(n){int k=write_out(p,n);if(k<=0)break;p+=k;n-=k;}
 __asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();
}
#else
extern unsigned long fwrite(const void *,unsigned long,unsigned long,void *);
extern void *stdout;
int main(void){compute();return fwrite(result,1,sizeof(result),stdout)!=sizeof(result);}
#endif
'''
def native(lib):
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,p,r,i,j,skew=0):
    n=len(p);d=struct.pack('<4H'+'H'*n+'I'*n,n,i,j,0,*p,*r);sl=2+2*n;ol=2+6*n;off=(8+skew,15-skew,9+(skew^3))
    x=C.create_string_buffer(b'\xa1'*off[0]+d+b'\xf5'*16);y=C.create_string_buffer(b'\x63'*(off[1]+sl+16));z=C.create_string_buffer(b'\x29'*(off[2]+ol+16));old=(bytes(x),bytes(y),bytes(z))
    rc=f(C.addressof(x)+off[0],len(d),C.addressof(y)+off[1],sl,C.addressof(z)+off[2],ol);after=(bytes(x),bytes(y),bytes(z));assert after[0]==old[0]
    if rc==ERR:assert after==old;return rc,None
    assert rc==0
    for old0,new0,o,l in zip(old[1:],after[1:],off[1:],(sl,ol)):assert old0[:o]==new0[:o] and old0[o+l:]==new0[o+l:]
    s=struct.unpack_from('<'+'H'*(n+1),after[1],off[1]);o=struct.unpack_from('<'+'H'*(n+1)+'I'*n,after[2],off[2])
    return 0,((s[0],tuple(s[1:])),(o[0],tuple(o[1:n+1]),tuple(o[n+1:])))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--unaligned-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());root=a.source_bundle.resolve();ur=a.unaligned_bundle.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());ul=json.loads(UA_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    prior=(ROOT/'validation/native-linux-sched-supplied-uf-find-v1-20261224/receipt.json').read_bytes();assert sha(prior)=='9a7ea96f73e384d2e07080f3812f446125b747375c2336dab86a5bc6ce527a4e';pr=json.loads(prior)
    fs0=(ROOT/'src'/(FIND+'.hepta')).read_bytes();source=(ROOT/'src'/(N+'.hepta')).read_bytes();ua=(ur/UA).read_bytes();assert sha(fs0)==pr['source_sha256'] and (sha(ua),blob(ua))==(ul['paths'][UA]['sha256'],ul['paths'][UA]['blob'])
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in [(source,'caller',IMP),(fs0,'find',FIND_IMP),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(t[0].read_bytes()) for t in pairs[1:]]==[pr['native_object_sha256'],ul['providers'][UA]['object_sha256']]
    fs=[native(linked([t[0] for t in pairs],b,'a')),native(linked([t[1] for t in pairs[::-1]],b,'b'))]
    rs,bad=cases();trans=[];classes={'same':0,'less':0,'greater':0,'equal_rank':0,'wrap_rank':0,'second_depends_on_first':0}
    for k,(p0,r0,i,j) in enumerate(rs):
        assert valid(p0);v=model(p0,r0,i,j);(r1,p1),(r2,p2,ranks)=v
        trans.extend((r1,*p1,r2,*p2,*ranks))
        if r1==r2:classes['same']+=1
        elif r0[r1]<r0[r2]:classes['less']+=1
        elif r0[r1]>r0[r2]:classes['greater']+=1
        else:
            classes['equal_rank']+=1
            if r0[r1]==M32:classes['wrap_rank']+=1
        if find_model(p1,j)!=find_model(p0,j):classes['second_depends_on_first']+=1
        assert all(call(f,p0,r0,i,j,k%8)==(0,v) for f in fs)
    for k,(p0,r0,i,j) in enumerate(bad):assert all(call(f,p0,r0,i,j,k%8)==(ERR,None) for f in fs)
    transcript=struct.pack('<'+'I'*len(trans),*trans);cp=b/'original.c';cp.write_text(ccode(root,rs));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(rs),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad_shapes=0
    for f in fs:
        scratch=C.create_string_buffer(b'\x91'*140);out=C.create_string_buffer(b'\x72'*410);old=(bytes(scratch),bytes(out))
        for l in range(8):
            assert f(None,l,C.addressof(scratch),4,C.addressof(out),8)==ERR and (bytes(scratch),bytes(out))==old;bad_shapes+=1
        for n,i,j,res,il,sl,ol in ((0,0,0,0,8,2,2),(65,0,0,0,8,2,2),(1,1,0,0,14,4,8),(1,0,1,0,14,4,8),(1,0,0,1,14,4,8),(1,0,0,0,13,4,8),(1,0,0,0,14,3,8),(1,0,0,0,14,4,7)):
            h=C.create_string_buffer(struct.pack('<4H',n,i,j,res)+b'\x00'*6);assert f(C.addressof(h),il,C.addressof(scratch),sl,C.addressof(out),ol)==ERR and (bytes(scratch),bytes(out))==old;bad_shapes+=1
    for missing in (1,2):
        neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/f'missing-{missing}.so'),*[str(t[0]) for i,t in enumerate(pairs) if i!=missing]],capture_output=True)
        assert neg.returncode and (b'native_linux_sched_supplied_uf_find_v1' if missing==1 else b'native_linux_get_unaligned_le16_v1') in neg.stderr
    mutants=[]
    for name,ms,p0,r0,i,j in [('wrong-tie-winner',source.replace(b'winner:u64 = select(less,root2,root1)',b'winner:u64 = select(less,root1,root2)'),(0,1),(0,0),0,1),('skip-equal-increment',source.replace(b'increment:bool = bool.and(merge,same_rank)',b'increment:bool = bool.and(merge,less)'),(0,1),(M32,M32),0,1),('second-uses-original',source.replace(b'two_t:usize = const() {"value":2}',b'two_t:usize = const() {"value":8}').replace(b'borrow.read_range(ts,two_t,pl_t)',b'borrow.read_range(ti,two_t,pl_t)'),(0,0,1,2,3),(0,0,0,0,0),4,0)]:
        assert ms!=source;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,pairs[1][0],pairs[2][0]],b,name));assert call(f,p0,r0,i,j)!= (0,model(p0,r0,i,j));mutants.append(name)
    rec=dict(status='PASS',scope='anonymous finite explicit parent/rank index union mathematics only; no actual pointers, kernel objects, permissions or state',valid_rows=len(rs),valid_native_calls=2*len(rs),original_C_uf_union_calls=6*len(rs),additional_original_C_find_snapshot_calls=12*len(rs),actual_sequential_find_provider_calls=4*len(rs),invalid_graph_rows=len(bad),invalid_graph_scratch_output_no_write_calls=2*len(bad),invalid_shape_scratch_output_no_write_calls=bad_shapes,rank_and_order_classes=classes,profiles=profiles,typed_direct_relocations=13,transitive_find_relocations=3,compiled_mutants=mutants,missing_provider_refusals=2,source_sha256=sha(source),native_object_sha256=sha(pairs[0][0].read_bytes()),find_object_sha256=sha(pairs[1][0].read_bytes()),unaligned_provider_object_sha256=sha(pairs[2][0].read_bytes()),transcript_sha256=sha(transcript),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
