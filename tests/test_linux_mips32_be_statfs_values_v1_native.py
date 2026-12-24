#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MIPS O32 true BE narrow projection and existing byte-opaque wide96."""
import argparse,ctypes as C,gzip,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as native
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_mips32_be_statfs_values_v1 as author

LOCK=ROOT/'compatibility/linux-mips32-be-statfs-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U32=(1<<32)-1;U64=(1<<64)-1;OVER=U64-74;ERR=U64-21
def guard(d,q):
    s=os.statvfs(d)
    if s.f_bavail*s.f_frsize<5.3*1024**3 or s.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size>15*1024**2:raise ValueError('small independent target budget')
def model(m,b):
    t,bs,bl,bf,ba,fi,ff,f0,f1,nl,fr,fl,*_=struct.unpack('>2I5Q9I4x',b)
    if m:return 0,struct.pack('>3I4x5Q4I24x',t,bs,fr,bl,bf,fi,ff,ba,f0,f1,nl,fl)
    if bs>=2**31 or fr>=2**31 or any(x>U32 for x in (bl,bf,ba)) or any(x>U32 and x!=U64 for x in (fi,ff)):return OVER,b'\xa7'*68
    return 0,struct.pack('>12I20x',t,bs,fr,bl,bf,fi&U32,ff&U32,ba,f0,f1,nl,fl)
def original(linux):
    s=(linux/'fs/statfs.c').read_text();h=(linux/'include/linux/statfs.h').read_text()
    def rec(n):return re.search(r'^struct '+n+r' \{.*?^\};',h,re.M|re.S).group()
    def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
    return '''#include <asm/statfs.h>
typedef __u64 u64;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
_Static_assert(_MIPS_SIM==1 && sizeof(long)==4 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"actual MIPS O32 BE");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+rec('kstatfs')+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==88&&sizeof(struct statfs)==68&&sizeof(struct statfs64)==96,"actual different target sizes");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==8&&__builtin_offsetof(struct kstatfs,f_fsid)==48&&__builtin_offsetof(struct kstatfs,f_spare)==68&&__builtin_offsetof(struct statfs64,f_spare)==72,"actual target offsets");
'''
def fixture(rows,m,negative):
    out=bytearray();changed=False
    for b in rows:
        rc,v=model(m,b);v=bytearray(v)
        if negative and rc==0 and not changed:v[0]^=1;changed=True
        out+=struct.pack('>i',-75 if rc else 0)+b+bytes(v).ljust(96,b'\0')
    assert changed==negative and len(out)==188*len(rows)
    return bytes(out)
def cprog(c,count,m):
    return c+''' 
struct row{int rc;unsigned char in[88],out[96];};
_Static_assert(sizeof(struct row)==188&&__builtin_offsetof(struct row,in)==4&&__builtin_offsetof(struct row,out)==92,"actual fixture row layout");
extern const struct row hepta_rows[];
static int evaluate(void){for(unsigned i=0;i<ROW_COUNT;i++){const struct row*r=&hepta_rows[i];struct kstatfs st;memcpy(&st,r->in,88);unsigned char out[104];for(unsigned j=0;j<104;j++)out[j]=0xa7;int rc=FN(&st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>=OUT_SIZE?0xa7:r->out[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register int v0 __asm__("$2")=4001;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}
'''.replace('FN','do_statfs64' if m else 'do_statfs_native').replace('OUT_SIZE','96' if m else '68').replace('ROW_COUNT',str(count))
def actual_rodata(raw):
    assert raw[:7]==b'\x7fELF\x01\x02\x01'
    off=struct.unpack_from('>I',raw,32)[0];ent,n,si=struct.unpack_from('>HHH',raw,46)
    rows=[struct.unpack_from('>IIIIIIIIII',raw,off+i*ent) for i in range(n)]
    st=rows[si];names=raw[st[4]:st[4]+st[5]]
    found=[]
    for row in rows:
        if names[row[0]:].split(b'\0',1)[0]==b'.rodata':found.append(raw[row[4]:row[4]+row[5]])
    assert len(found)==1
    return found[0]
def main():
    p=argparse.ArgumentParser()
    for x in ('linux-root','headers','build','compiler','mips-root','qemu-mips','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu_mips.resolve();g=a.mips_root.resolve();gcc=g/'usr/bin/mips64el-linux-gnuabi64-gcc';c=a.compiler.resolve();guard(d,q)
    l=json.loads(LOCK.read_text())
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['exported_headers'].items()) and iv(gcc.resolve())==l['mips_gcc'] and iv(q)==l['qemu']
    core.tool(c,l['compiler_sha256'])
    src=(ROOT/'src/linux_mips32_be_statfs_values_v1.hepta').read_bytes();assert src==author.author().encode()
    pairs=[native.native(d/('cold_'+n),c,src,list(author.EXPORTS)) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
    prior=[]
    for path in (a.joint_a,a.joint_b):
        assert iv(path)==l['joint_provider'];lib=C.CDLL(str(path.resolve()));fs=[]
        for name in ('native_linux_statfs_mips32_native_values_v1',l['existing_wide_export']):
            f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
        prior.append((lib,fs))
    rng=random.Random(321706);edges=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(88)]
    for k in range(16):
        for val in edges:
            x=[0]*16;x[k]=val if 2<=k<=6 else val&U32;xs.append(struct.pack('>2I5Q9I',*x)+rng.randbytes(4))
    for i in range(512):
        x=[rng.getrandbits(64 if 2<=k<=6 and not i%2 else 31 if i%2 and k in (1,10) else 32) for k in range(16)]
        xs.append(struct.pack('>2I5Q9I',*x)+rng.randbytes(4))
    digest=H.sha256();guards=over=old_narrow_difference=0
    for m,n in enumerate((68,96)):
        for b in xs:
            want=model(m,b);digest.update(struct.pack('<Q',want[0])+want[1]);over+=bool(want[0])
            for pair,(_,old) in zip(pairs,prior):
                f=old[1] if m else pair[0][author.EXPORTS[0]]
                assert native.invoke(f,b,n)==want
                if not m:assert native.invoke(old[0],b,n)==native.invoke(prior[0][1][0],b,n)
            if not m:old_narrow_difference+=int(native.invoke(prior[0][1][0],b,n)!=want)
        for pair,(_,old) in zip(pairs,prior):
            f=old[1] if m else pair[0][author.EXPORTS[0]]
            for il,ol in ((0,n),(87,n),(89,n),(88,0),(88,n-1),(88,n+1)):
                assert native.invoke(f,xs[0],n,il,ol)[0]==ERR;guards+=1
    assert old_narrow_difference>0
    # Sequential per-mode evidence: exact source/object/ELF gzip readback prior
    # to releasing only our generated raw duplicate. Never relax budget.
    def archive(p):
        b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0);dest.write_bytes(z)
        assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
    code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
    flags=['-EB','-mabi=32','-march=mips32r2','-fno-pic','-mno-abicalls','-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
    fixtures={}
    for m in (0,1):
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
                h=core.run(['readelf','-Wh',exe]);assert b'ELF32' in h and b'MIPS' in h and b'big endian' in h and b'o32' in h and b'mips32r2' in h
                rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if bad else 0),rc;guard(d,q)
                refs[name]={'source':iv(cpath),'elf':iv(exe),'object':iv(obj),'rc':rc,'object_archive':archive(obj),'elf_archive':archive(exe),'fixture':label}
                guard(d,q)
            fixtures[label]['data_object_archive']=archive(data_obj)
        fixtures[f'm{m}_source_archive']=archive(cpath)
    muts={}
    def edge(off,n,v):b=bytearray(88);b[off:off+n]=v.to_bytes(n,'big');return bytes(b)
    for label,old,new,b in (
     ('wrong_low_half','inp15:usize = const() {"value":15}','inp15:usize = const() {"value":11}',edge(8,8,1)),
     ('wrong_size_sign','valid0:bool = compare.lt(v0,sign)','valid0:bool = compare.le(v0,cap)',edge(4,4,2**31)),
     ('wrong_sentinel','sentinel:bool = compare.eq(x,inf)','sentinel:bool = compare.eq(x,cap)',edge(32,8,U64))):
        assert old.encode() in src;mut=src.replace(old.encode(),new.encode(),1);fs,o,*_=native.native(d/label,c,mut,list(author.EXPORTS));assert native.invoke(fs[author.EXPORTS[0]],b,68)!=model(0,b);muts[label]=o;guard(d,q)
    r={'status':'PASS','new_hia_exports':1,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'existing_joint_provider':l['joint_provider'],'existing_wide_export':l['existing_wide_export'],'old_le_narrow_differences':old_narrow_difference,'cases_per_provider':2*len(xs),'overflow_no_write_per_provider':over,'guards':guards,'originals':refs,'fixture_objects':fixtures,'mutants':muts,'transcript_sha256':digest.hexdigest(),'scope':'anonymous supplied copied statfs numeric records only, no actual filesystem/identity/permissions/user address/syscall','physical_mips32be_hia':'HOLD'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'cases':2*len(xs),'overflow':over,'guards':guards,'old_le_narrow_differences':old_narrow_difference}))
if __name__=='__main__':main()
