#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Hexagon v60-compiled/v66-emulated compatibility-only statfs witness."""
import argparse,ctypes as C,gzip,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as native
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))

LOCK=ROOT/'compatibility/linux-hexagon-v60-v66-statfs-reuse-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U32=(1<<32)-1;U64=(1<<64)-1;OVER=U64-74;ERR=U64-21
def guard(d,q):
    s=os.statvfs(d)
    if s.f_bavail*s.f_frsize<5.3*1024**3 or s.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size>15*1024**2:raise ValueError('small independent target budget')
def model(m,b):
    if m:return 0,b
    t,bs,bl,bf,ba,fi,ff,f0,f1,nl,fr,fl,*_=struct.unpack('<2I5Q9I4x',b)
    if bs>=2**31 or fr>=2**31 or any(x>U32 for x in (bl,bf,ba)) or any(x>U32 and x!=U64 for x in (fi,ff)):return OVER,b'\xa7'*64
    return 0,struct.pack('<12I16x',t,bs,bl,bf,ba,fi&U32,ff&U32,f0,f1,nl,fr,fl)
def original(linux):
    s=(linux/'fs/statfs.c').read_text();h=(linux/'include/linux/statfs.h').read_text()
    def rec(n):return re.search(r'^struct '+n+r' \{.*?^\};',h,re.M|re.S).group()
    def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
    return '''#include <asm/statfs.h>
typedef __u64 u64;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
_Static_assert(sizeof(long)==4 && __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"actual Hexagon ILP32");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+rec('kstatfs')+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==88&&sizeof(struct statfs)==64&&sizeof(struct statfs64)==88,"actual different target sizes");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==8&&__builtin_offsetof(struct kstatfs,f_fsid)==48&&__builtin_offsetof(struct kstatfs,f_spare)==68&&__builtin_offsetof(struct statfs64,f_spare)==68,"actual target offsets");
'''
def fixture(rows,m,negative):
    out=bytearray();changed=False
    for b in rows:
        rc,v=model(m,b);v=bytearray(v)
        if negative and rc==0 and not changed:v[0]^=1;changed=True
        out+=struct.pack('<i',-75 if rc else 0)+b+bytes(v).ljust(88,b'\0')
    assert changed==negative and len(out)==180*len(rows)
    return bytes(out)
def cprog(c,count,m):
    return c+''' 
struct row{int rc;unsigned char in[88],out[88];};
_Static_assert(sizeof(struct row)==180&&__builtin_offsetof(struct row,in)==4&&__builtin_offsetof(struct row,out)==92,"actual fixture row layout");
extern const struct row hepta_rows[];
static int evaluate(void){for(unsigned i=0;i<ROW_COUNT;i++){const struct row*r=&hepta_rows[i];struct kstatfs st;memcpy(&st,r->in,88);unsigned char out[104];for(unsigned j=0;j<104;j++)out[j]=0xa7;int rc=FN(&st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>=OUT_SIZE?0xa7:r->out[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register int r6 __asm__("r6")=93;register int r0 __asm__("r0")=result;__asm__ volatile("trap0(#1)"::"r"(r6),"r"(r0):"memory");__builtin_unreachable();}
'''.replace('FN','do_statfs64' if m else 'do_statfs_native').replace('OUT_SIZE','88' if m else '64').replace('ROW_COUNT',str(count))
def actual_rodata(raw):
    assert raw[:7]==b'\x7fELF\x01\x01\x01'
    off=struct.unpack_from('<I',raw,32)[0];ent,n,si=struct.unpack_from('<HHH',raw,46)
    rows=[struct.unpack_from('<IIIIIIIIII',raw,off+i*ent) for i in range(n)]
    st=rows[si];names=raw[st[4]:st[4]+st[5]]
    found=[]
    for row in rows:
        if names[row[0]:].split(b'\0',1)[0]==b'.rodata':found.append(raw[row[4]:row[4]+row[5]])
    assert len(found)==1
    return found[0]
def main():
    p=argparse.ArgumentParser()
    for x in ('linux-root','headers','build','llvm-root','qemu-hexagon','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    p.add_argument('--mode',type=int,choices=(0,1),required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu_hexagon.resolve();g=a.llvm_root.resolve();gcc=g/'usr/bin/clang-19';guard(d,q)
    l=json.loads(LOCK.read_text())
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['exported_headers'].items()) and iv(gcc.resolve())==l['hexagon_clang'] and iv(q)==l['qemu']
    pairs=[]
    for path in (a.joint_a,a.joint_b):
        assert iv(path)==l['joint_provider'];lib=C.CDLL(str(path.resolve()));fs=[]
        for name in l['actual_selected_exports']:
            f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
        pairs.append((fs,lib))
    rng=random.Random(321706);edges=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(88)]
    for k in range(16):
        for val in edges:
            x=[0]*16;x[k]=val if 2<=k<=6 else val&U32;xs.append(struct.pack('<2I5Q9I',*x)+rng.randbytes(4))
    for i in range(64):
        x=[rng.getrandbits(64 if 2<=k<=6 and not i%2 else 31 if i%2 and k in (1,10) else 32) for k in range(16)]
        xs.append(struct.pack('<2I5Q9I',*x)+rng.randbytes(4))
    digest=H.sha256();guards=0;over=0;raw_spare_nonzero=0
    for m in (a.mode,):
        n=(64,88)[m]
        for b in xs:
            want=model(m,b);digest.update(struct.pack('<Q',want[0])+want[1]);over+=bool(want[0])
            for pair in pairs:assert native.invoke(pair[0][m],b,n)==want
            if m:raw_spare_nonzero+=int(b[68:]!=bytes(20))
        for fs,*_ in pairs:
            for il,ol in ((0,n),(87,n),(89,n),(88,0),(88,n-1),(88,n+1)):
                assert native.invoke(fs[m],xs[0],n,il,ol)[0]==ERR;guards+=1
    assert raw_spare_nonzero>0 if a.mode else raw_spare_nonzero==0
    # Sequential per-mode evidence: exact source/object/ELF gzip readback prior
    # to releasing only our generated raw duplicate. Never relax budget.
    def archive(p):
        b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0);dest.write_bytes(z)
        assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
    code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
    assert iv(g/'usr/bin/ld.lld-19')==l['lld'];flags=['--target=hexagon','-mcpu=hexagonv60','-G0','-fuse-ld=lld','--ld-path='+str(g/'usr/bin/ld.lld-19'),'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
    fixtures={}
    for m in (a.mode,):
        cpath=d/f'm{m}_original.c';cpath.write_text(cprog(code,len(xs),m));guard(d,q)
        for bad in (False,True):
            label=f'm{m}_'+('negative' if bad else 'positive')
            data=d/(label+'.bin');asm=d/(label+'.S');data_obj=d/(label+'_data.o')
            payload=fixture(xs,m,bad);data.write_bytes(payload)
            asm.write_text('.section .rodata,"a",%progbits\n.balign 4\n.global hepta_rows\n.type hepta_rows,%object\nhepta_rows:\n.incbin "'+data.name+'"\n.size hepta_rows,.-hepta_rows\n')
            core.run([gcc,*flags,'-c',asm.name,'-o',data_obj.name],env=env,cwd=d);assert actual_rodata(data_obj.read_bytes())==payload;guard(d,q)
            fixtures[label]={'payload':iv(data),'assembly':iv(asm),'actual_target_data_object':iv(data_obj),'payload_archive':archive(data),'assembly_archive':archive(asm)}
            for opt in (('O2',) if bad else ('O0','O2')):
                name=f'm{m}_'+opt+('_negative' if bad else '');exe=d/name;obj=d/(name+'.o')
                core.run([gcc,'-'+opt,*flags,'-c',cpath.name,'-o',obj.name],env=env,cwd=d)
                core.run([gcc,*flags,obj.name,data_obj.name,'-o',exe.name],env=env,cwd=d)
                h=core.run(['readelf','-Wh',exe]);assert b'ELF32' in h and b'QUALCOMM DSP6' in h and b'little endian' in h and struct.unpack_from('<I',exe.read_bytes(),36)[0]==0x60
                rc=S.run([str(q),'-cpu','v66',str(exe)]).returncode;assert rc==(2 if bad else 0),rc;guard(d,q)
                refs[name]={'source':iv(cpath),'elf':iv(exe),'object':iv(obj),'rc':rc,'object_archive':archive(obj),'elf_archive':archive(exe),'fixture':label}
                guard(d,q)
            fixtures[label]['data_object_archive']=archive(data_obj)
        fixtures[f'm{m}_source_archive']=archive(cpath)
    r={'status':'PASS','new_hia_exports':0,'source_lock':iv(LOCK),'joint_provider':l['joint_provider'],'selected_byte_opaque_and_narrow_exports':l['actual_selected_exports'],'raw_spare_or_padding_nonzero':raw_spare_nonzero,'cases_per_provider':len(xs),'mode':a.mode,'exact_v60_cpu_execution':'HOLD','actual_emulated_cpu':'v66','compatibility_only':True,'overflow_no_write_per_provider':over,'guards':guards,'originals':refs,'fixture_objects':fixtures,'transcript_sha256':digest.hexdigest(),'scope':'anonymous supplied copied statfs numeric records only, no actual filesystem/identity/permissions/user address/syscall','physical_hexagon_v60_hia':'HOLD'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'cases':len(xs),'overflow':over,'guards':guards,'raw_spare_or_padding_nonzero':raw_spare_nonzero}))
if __name__=='__main__':main()
