#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""M68K BE compact copied statfs values, distinct 84-byte raw branch, no actual filesystem."""
import argparse,ctypes as C,gzip,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as native
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_m68k_compact_statfs_values_v1 as author
LOCK=ROOT/'compatibility/linux-m68k-compact-statfs-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U32=(1<<32)-1;U64=(1<<64)-1;OVER=U64-74;ERR=U64-21
def guard(d,q):
    s=os.statvfs(d)
    if s.f_bavail*s.f_frsize<5.3*1024**3 or s.f_favail<70000:raise ValueError('shared resource guard')
    if sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size>15*1024**2:raise ValueError('small independent target budget')
def model(m,b):
    if m:return 0,b
    t,bs,bl,bf,ba,fi,ff,f0,f1,nl,fr,fl,*_=struct.unpack('>2I5Q9I',b)
    if bs>=2**31 or fr>=2**31 or any(x>U32 for x in (bl,bf,ba)) or any(x>U32 and x!=U64 for x in (fi,ff)):return OVER,b'\xa7'*64
    return 0,struct.pack('>12I16x',t,bs,bl,bf,ba,fi&U32,ff&U32,f0,f1,nl,fr,fl)
def original(linux):
    s=(linux/'fs/statfs.c').read_text();h=(linux/'include/linux/statfs.h').read_text()
    def rec(n):return re.search(r'^struct '+n+r' \{.*?^\};',h,re.M|re.S).group()
    def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
    return '''#include <asm/statfs.h>
typedef __u64 u64;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
_Static_assert(sizeof(long)==4 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"actual M68K BE");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+rec('kstatfs')+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==84&&sizeof(struct statfs)==64&&sizeof(struct statfs64)==84,"actual compact target sizes");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==8&&__builtin_offsetof(struct kstatfs,f_fsid)==48&&__builtin_offsetof(struct kstatfs,f_spare)==68&&__builtin_offsetof(struct statfs64,f_spare)==68,"actual target offsets");
'''
def fixture(rows,m,negative):
    out=bytearray();changed=False
    for b in rows:
        rc,v=model(m,b);v=bytearray(v)
        if negative and rc==0 and not changed:v[0]^=1;changed=True
        out+=struct.pack('>i',-75 if rc else 0)+b+bytes(v).ljust(84,b'\0')
    assert changed==negative and len(out)==172*len(rows)
    return bytes(out)
def cprog(c,count,m):
    return c+''' 
struct row{int rc;unsigned char in[84],out[84];};
_Static_assert(sizeof(struct row)==172&&__builtin_offsetof(struct row,in)==4&&__builtin_offsetof(struct row,out)==88,"actual fixture row layout");
extern const struct row hepta_rows[];
static int evaluate(void){for(unsigned i=0;i<ROW_COUNT;i++){const struct row*r=&hepta_rows[i];struct kstatfs st;memcpy(&st,r->in,84);unsigned char out[104];for(unsigned j=0;j<104;j++)out[j]=0xa7;int rc=FN(&st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>=OUT_SIZE?0xa7:r->out[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register int d0 __asm__("d0")=1;register int d1 __asm__("d1")=result;__asm__ volatile("trap #0"::"r"(d0),"r"(d1):"memory");__builtin_unreachable();}
'''.replace('FN','do_statfs64' if m else 'do_statfs_native').replace('OUT_SIZE','84' if m else '64').replace('ROW_COUNT',str(count))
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
    for x in ('linux-root','headers','build','compiler','m68k-root','qemu-m68k','joint-a','joint-b'):p.add_argument('--'+x,type=P.Path,required=True)
    a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu_m68k.resolve();g=a.m68k_root.resolve();gcc=g/'usr/bin/m68k-linux-gnu-gcc';c=a.compiler.resolve();guard(d,q)
    l=json.loads(LOCK.read_text())
    assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['exported_headers'].items()) and iv(gcc.resolve())==l['m68k_gcc'] and iv(q)==l['qemu']
    core.tool(c,l['compiler_sha256'])
    src=(ROOT/'src/linux_m68k_compact_statfs_values_v1.hepta').read_bytes();assert src==author.author().encode()
    pairs=[native.native(d/('cold_'+n),c,src,list(author.EXPORTS)) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
    prior=[]
    for path in (a.joint_a,a.joint_b):
        assert iv(path)==l['prior_joint_provider'];lib=C.CDLL(str(path.resolve()));fs=[]
        for n in ('native_linux_statfs_sparc32_values_v1','native_linux_statfs64_sparc32_values_v1'):
            f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
        prior.append((lib,fs))
    rng=random.Random(321706);edges=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(84)]
    for k in range(16):
        for val in edges:
            x=[0]*16;x[k]=val if 2<=k<=6 else val&U32;xs.append(struct.pack('>2I5Q9I',*x))
    for i in range(512):
        x=[rng.getrandbits(64 if 2<=k<=6 and not i%2 else 31 if i%2 and k in (1,10) else 32) for k in range(16)]
        xs.append(struct.pack('>2I5Q9I',*x))
    digest=H.sha256();guards=0;over=0;old_wide_difference=0
    for m,n in enumerate((64,84)):
        for b in xs:
            want=model(m,b);digest.update(struct.pack('<Q',want[0])+want[1]);over+=bool(want[0])
            for pair,(_,old) in zip(pairs,prior):
                assert native.invoke(pair[0][author.EXPORTS[m]],b,n)==want
                rc,v=native.invoke(old[m],b+b'\x81\x82\x83\x84',88 if m else n)
                if not m:assert (rc,v)==want
                else:
                    assert rc==0 and v==b+b'\x81\x82\x83\x84'
                    assert native.invoke(old[m],b,88)[0]==ERR
            if m:old_wide_difference+=1
        for fs,*_ in pairs:
            for il,ol in ((0,n),(83,n),(85,n),(84,0),(84,n-1),(84,n+1)):
                assert native.invoke(fs[author.EXPORTS[m]],xs[0],n,il,ol)[0]==ERR;guards+=1
    assert old_wide_difference>0
    # Sequential per-mode evidence: exact source/object/ELF gzip readback prior
    # to releasing only our generated raw duplicate. Never relax budget.
    def archive(p):
        b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0);dest.write_bytes(z)
        assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
    code=original(a.linux_root);refs={};env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
    flags=['-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
    fixtures={}
    for m in (0,1):
        cpath=d/f'm{m}_original.c';cpath.write_text(cprog(code,len(xs),m));guard(d,q)
        for bad in (False,True):
            label=f'm{m}_'+('negative' if bad else 'positive')
            data=d/(label+'.bin');asm=d/(label+'.S');data_obj=d/(label+'_data.o')
            payload=fixture(xs,m,bad);data.write_bytes(payload)
            asm.write_text('.section .rodata,"a",@progbits\n.balign 4\n.global hepta_rows\n.type hepta_rows,@object\nhepta_rows:\n.incbin "'+data.name+'"\n.size hepta_rows,.-hepta_rows\n')
            core.run([gcc,*flags,'-c',asm.name,'-o',data_obj.name],env=env,cwd=d);assert actual_rodata(data_obj.read_bytes())==payload;guard(d,q)
            fixtures[label]={'payload':iv(data),'assembly':iv(asm),'actual_target_data_object':iv(data_obj),'payload_archive':archive(data),'assembly_archive':archive(asm)}
            for opt in (('O2',) if bad else ('O0','O2')):
                name=f'm{m}_'+opt+('_negative' if bad else '');exe=d/name;obj=d/(name+'.o')
                core.run([gcc,'-'+opt,*flags,'-c',cpath.name,'-o',obj.name],env=env,cwd=d)
                core.run([gcc,*flags,obj.name,data_obj.name,'-o',exe.name],env=env,cwd=d)
                h=core.run(['readelf','-Wh',exe]);assert b'ELF32' in h and b'MC68000' in h and b'big endian' in h
                rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if bad else 0),rc;guard(d,q)
                refs[name]={'source':iv(cpath),'elf':iv(exe),'object':iv(obj),'rc':rc,'object_archive':archive(obj),'elf_archive':archive(exe),'fixture':label}
                guard(d,q)
            fixtures[label]['data_object_archive']=archive(data_obj)
        fixtures[f'm{m}_source_archive']=archive(cpath)
    muts={}
    def edge_fixture(off,n,v):b=bytearray(84);b[off:off+n]=v.to_bytes(n,'big');return bytes(b)
    for label,mode,x,y,b in (
        ('wrong_size_overflow',0,'valid0:bool = compare.lt(v0,sign)','valid0:bool = compare.le(v0,cap)',edge_fixture(4,4,2**31)),
        ('wrong_raw_tail_extent',1,'so:usize = const() {"value":84}','so:usize = const() {"value":80}',edge_fixture(80,4,1)),
        ('wrong_input_extent',1,'si:usize = const() {"value":84}','si:usize = const() {"value":88}',bytes(84))):
        n=author.EXPORTS[mode];a0=src.index(('fn '+n+'(').encode());b0=src.index(b'\nend\n',a0);part=src[a0:b0];assert x.encode() in part
        mut=src[:a0]+part.replace(x.encode(),y.encode(),1)+src[b0:]
        fs,o,*_=native.native(d/label,c,mut,list(author.EXPORTS));assert native.invoke(fs[n],b,84 if mode else 64)!=model(mode,b);muts[label]=o;guard(d,q)
    a0=src.index(b'fn msf_copy(');b0=src.index(b'\nend\n',a0);part=src[a0:b0]
    assert b'limit:u64 = const() {"value":84}' in part
    mut=src[:a0]+part.replace(b'limit:u64 = const() {"value":84}',b'limit:u64 = const() {"value":80}',1)+src[b0:]
    fs,o,*_=native.native(d/'wrong_actual_raw_tail',c,mut,list(author.EXPORTS))
    b=edge_fixture(80,4,0x12345678);assert native.invoke(fs[author.EXPORTS[1]],b,84)!=model(1,b);muts['wrong_actual_raw_tail']=o;guard(d,q)
    r={'status':'PASS','new_hia_exports':2,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'existing_padded_BE_narrow_adapted_match':len(xs),'existing_wide_exact_input_guard_refusals':old_wide_difference,'cases_per_provider':2*len(xs),'overflow_no_write_per_provider':over,'guards':guards,'mutants':muts,'originals':refs,'fixture_objects':fixtures,'transcript_sha256':digest.hexdigest(),'scope':'anonymous supplied copied statfs numeric records only, no actual filesystem/identity/permissions/user address/syscall','physical_m68k_hia':'HOLD'}
    (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'cases':2*len(xs),'overflow':over,'guards':guards,'old_wide_direct_guard_refusals':old_wide_difference}))
if __name__=='__main__':main()
