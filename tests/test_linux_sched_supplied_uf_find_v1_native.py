#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite anonymous parent-index forest path splitting, no actual pointer state."""
import argparse,ctypes as C,itertools,json,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_crc64_values_v1_native import LOCK as UA_LOCK, UA
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
ROOT=Path(__file__).resolve().parents[1];N='linux_sched_supplied_uf_find_v1'
LOCK=ROOT/'compatibility/native-linux-sched-supplied-uf-find-v1-lock.json'
IMP={'native_linux_get_unaligned_le16_v1':1,'native_linux_put_unaligned_le16_v1':2}
def ex(s,a,b):
    i=s.index(a);return s[i:s.index(b,i)+len(b)]
def valid(p):
    if not 1<=len(p)<=64:return False
    for i in range(len(p)):
        seen=set()
        while True:
            if not 0<=i<len(p) or i in seen:return False
            if p[i]==i:break
            seen.add(i);i=p[i]
    return True
def model(p,i):
    path=[i]
    while path[-1]!=p[path[-1]]:path.append(p[path[-1]])
    out=list(p)
    for j,k in enumerate(path[:-1]):out[k]=path[min(j+2,len(path)-1)]
    return path[-1],tuple(out)
def halving(p,i):
    q=list(p)
    while q[i]!=i:q[i]=q[q[i]];i=q[i]
    return i,tuple(q)
def cases():
    good=[];bad=[]
    for n in range(1,6):
        for p in itertools.product(range(n),repeat=n):
            if valid(p):
                for i in (range(n) if n<=4 else (0,n//2,n-1)):good.append((p,i))
            else:bad.append((p,0))
    rng=random.Random(0x5546)
    for n in range(1,65):
        chain=tuple([0]+list(range(n-1)));rev=tuple(list(range(1,n))+[n-1]);star=tuple(0 for _ in range(n))
        for p in (chain,rev,star):
            for i in sorted({0,n//2,n-1}):good.append((p,i))
        for _ in range(4):
            order=list(range(n));rng.shuffle(order);p=[0]*n
            for j,i in enumerate(order):p[i]=i if j==0 or rng.randrange(3)==0 else order[rng.randrange(j)]
            good.append((tuple(p),rng.randrange(n)))
        if n>=2:
            p=list(range(n));p[-1]=n;bad.append((tuple(p),0))
        if n>=3:
            p=list(range(n));p[-1]=n-2;p[-2]=n-1;bad.append((tuple(p),0))
    for i in range(64):good.append((tuple([0]+list(range(63))),i))
    return good,bad
def ccode(root,good):
    h=(root/'include/linux/union_find.h').read_text();s=(root/'lib/union_find.c').read_text()
    base=ex(h,'struct uf_node {','\n};')+'\n'+ex(s,'struct uf_node *uf_find(','\n}')+'\n'
    rows=[];flat=[];out_len=0
    for p,i in good:
        rows.append((len(p),i,len(flat)));flat.extend(p);out_len+=len(p)+1
    return '''
typedef unsigned short u16;
'''+base+'''
struct row{unsigned n,index,offset;};
static const struct row rows[]={'''+','.join('{%d,%d,%d}'%x for x in rows)+'''};
static const u16 parents[]={'''+','.join(map(str,flat))+'''};
static u16 result['''+str(out_len)+'''];
static struct uf_node nodes[64];
static void compute(void){
 unsigned offset=0;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];
  for(unsigned k=0;k<r.n;k++){nodes[k].parent=&nodes[parents[r.offset+k]];nodes[k].rank=(0xabcdef00U+k)^j;}
  struct uf_node *root=uf_find(&nodes[r.index]);
  result[offset++]=(unsigned)(root-nodes);
  for(unsigned k=0;k<r.n;k++){
   if(nodes[k].rank!=((0xabcdef00U+k)^j))__builtin_trap();
   result[offset++]=(unsigned)(nodes[k].parent-nodes);
  }
 }
}
#if __SIZEOF_LONG__==4
static int write_out(const void *p,unsigned n){
 int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;
}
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
    f=getattr(lib,'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def call(f,p,i,skew):
    d=struct.pack('<'+'H'*len(p),*p);off=8+skew;offo=15-skew;need=len(d)+2
    x=C.create_string_buffer(b'\xa1'*off+d+b'\xf5'*16);y=C.create_string_buffer(b'\x63'*(offo+need+16));old=(bytes(x),bytes(y))
    rc=f(C.addressof(x)+off,len(d),i,C.addressof(y)+offo,need);after=bytes(y);assert bytes(x)==old[0]
    if rc==ERR:assert after==old[1];return rc,None
    assert rc==0 and after[:offo]==old[1][:offo] and after[offo+need:]==old[1][offo+need:]
    v=struct.unpack_from('<'+'H'*(len(p)+1),after,offo);return 0,(v[0],tuple(v[1:]))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--unaligned-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();ur=a.unaligned_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());ul=json.loads(UA_LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    ua=(ur/UA).read_bytes();assert (sha(ua),blob(ua))==(ul['paths'][UA]['sha256'],ul['paths'][UA]['blob'])
    source=(ROOT/'src'/(N+'.hepta')).read_bytes()
    pairs=[[compile_hia(co,x,b,tag+'-'+k,im) for k in ('a','b')] for x,tag,im in [(source,'caller',IMP),(ua,'unaligned',{})]]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and sha(pairs[1][0].read_bytes())==ul['providers'][UA]['object_sha256']
    fs=[native(linked([pairs[0][0],pairs[1][0]],b,'a')),native(linked([pairs[1][1],pairs[0][1]],b,'b'))]
    good,bad=cases();trans=[];distinct_halving=0;max_depth=0
    for j,(p0,i) in enumerate(good):
        assert valid(p0);v=model(p0,i);distinct_halving+=v!=halving(p0,i);trans.extend((v[0],*v[1]))
        q0=i;depth=0
        while p0[q0]!=q0:q0=p0[q0];depth+=1
        max_depth=max(max_depth,depth)
        assert all(call(f,p0,i,j%8)==(0,v) for f in fs)
    invalid_graph=0;disconnected=0
    for j,(p0,i) in enumerate(bad):
        assert not valid(p0)
        path=set();k=i
        while 0<=k<len(p0) and k not in path and p0[k]!=k:path.add(k);k=p0[k]
        if 0<=k<len(p0) and p0[k]==k:disconnected+=1
        assert all(call(f,p0,i,j%8)==(ERR,None) for f in fs);invalid_graph+=2
    transcript=struct.pack('<'+'H'*len(trans),*trans);cp=b/'original.c';cp.write_text(ccode(root,good));profiles={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-{w}-{label}.elf';run(['gcc',*target,'-'+opt,*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            out=run([q,elf] if w==32 else [elf]);assert out==transcript;profiles[f'{w}-{label}']={'rows':len(good),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(out)}
    bad_shapes=0
    for f in fs:
        y=C.create_string_buffer(b'\x91'*160);old=bytes(y)
        for il,ix,ol in ((0,0,2),(1,0,3),(3,0,5),(130,0,132),(2,1,4),(2,MAX,4),(2,0,3),(2,0,5),(MAX,0,0)):
            assert f(None,il,ix,C.addressof(y)+8,ol)==ERR and bytes(y)==old;bad_shapes+=1
    neg=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(pairs[0][0])],capture_output=True)
    assert neg.returncode and all(k.encode() in neg.stderr for k in IMP)
    mutants=[]
    for name,ms,p0,i,v in [('halving-instead-splitting',source.replace(b'jump loop(sp,so,sparent)',b'jump loop(sp,so,grand)'),(0,0,1,2,3),4,(0,model((0,0,1,2,3),4))),('only-first-node-preflight',source.replace(b'branch valid loop(np,nn,next) bad()',b'branch valid good() bad()'),(0,2,1),0,(ERR,None)),('no-grandparent',source.replace(b'call(so,si,grand)',b'call(so,si,sparent)'),(0,0,1),2,(0,model((0,0,1),2)))]:
        assert ms!=source;mo=compile_hia(co,ms,b,name,IMP);f=native(linked([mo,pairs[1][0]],b,name));assert call(f,p0,i,0)!=v;mutants.append(name)
    rec=dict(status='PASS',scope='anonymous finite supplied-index forest mathematical original path splitting only, no real pointer, kernel object, permission or system state',valid_rows=len(good),valid_native_calls=2*len(good),original_C_find_calls=6*len(good),original_C_rank_unchanged_checks=sum(len(p) for p,i in good)*6,invalid_graph_rows=len(bad),invalid_graph_native_no_write_calls=invalid_graph,disconnected_invalid_rows_with_valid_query_path=disconnected,invalid_shape_no_access_calls=bad_shapes,distinct_from_halving_rows=distinct_halving,max_valid_depth=max_depth,profiles=profiles,typed_relocations=3,compiled_mutants=mutants,missing_provider_refused=True,source_sha256=sha(source),native_object_sha256=sha(pairs[0][0].read_bytes()),unaligned_provider_object_sha256=sha(pairs[1][0].read_bytes()),transcript_sha256=sha(transcript),live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
