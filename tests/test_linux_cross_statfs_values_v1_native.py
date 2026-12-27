#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied Alpha/s390x statfs UAPI values; no filesystem, actual syscall, or user pointer."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_cross_statfs_values_v1 import author
U64=2**64-1;U32=2**32-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux,arch):
    t=lambda p:(linux/p).read_text();s=t('fs/statfs.c');h=t('include/linux/statfs.h');a=t('arch/'+arch+'/include/uapi/asm/statfs.h');g=t('include/uapi/asm-generic/statfs.h');p=t('include/uapi/asm-generic/posix_types.h');assert 'int\tval[2]' in p or 'int val[2]' in p
    def record(z,n):return re.search(r'^struct '+n+r' \{.*?^}[^\n]*;',z,re.M|re.S).group()
    if arch=='alpha':assert '#define __statfs_word __u32' in a;records='#define __statfs_word unsigned int\n#define ARCH_PACK_STATFS64\n'+record(g,'statfs')+'\n'+record(g,'statfs64')
    else:records=record(a,'statfs')+'\n'+record(a,'statfs64')
    def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
    return '''typedef unsigned long long u64;
typedef unsigned long long __u64;
typedef struct {int val[2];} __kernel_fsid_t;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+record(h,'kstatfs')+'\n'+records+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')
def transport(x):return struct.pack('<7Q2I7Q',*x)
def model(arch,x,pad=0xa7):
    typ,bs,bl,bf,ba,fi,ff,fs0,fs1,nl,fr,flags,*spare=x;tr=lambda q:q&U32
    if arch=='alpha':
        if any(v>U32 for v in (bs,bl,bf,ba,fr)) or any(v>U32 and v!=U64 for v in (fi,ff)):return U64-74,bytes([pad])*64
        return 0,struct.pack('<12I16x',*map(tr,(typ,bs,bl,bf,ba,fi,ff,fs0,fs1,nl,fr,flags)))
    return 0,struct.pack('>2I5Q5I20x',tr(typ),tr(bs),bl,bf,ba,fi,ff,fs0,fs1,tr(nl),tr(fr),tr(flags))
def native(build,compiler,source,label,export):
    o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));f=getattr(d,export);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,o
def invoke(f,arch,x,il=120,ol=None):
    n=64 if arch=='alpha' else 88;ol=n if ol is None else ol;i=C.create_string_buffer(b'\x77'*13+transport(x)+b'\x41'*16);o=C.create_string_buffer(b'\xa7'*128);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+n:]==ov[13+n:]
    if rc:assert v==ov
    return rc,v[13:13+n]
def cprog(code,arch,rows,negative=False):
    n=64 if arch=='alpha' else 88;rcs=[]
    for i,x in enumerate(rows):
        rc,v=model(arch,x);v=bytearray(v)
        if negative and i==0:v[0]^=1
        rcs.append('{%d,{%s},{%s}},'%(-75 if rc else 0,','.join(str(v)+'ULL' for v in x),','.join(map(str,v))))
    check=f'\n_Static_assert(sizeof(long)==8&&sizeof(struct kstatfs)==120&&sizeof(struct statfs)=={n},"target");\n'
    if arch=='s390':check+='\n_Static_assert(sizeof(struct statfs64)==88 && __builtin_offsetof(struct statfs,f_fsid)==48 && __builtin_offsetof(struct statfs,f_spare)==68,"mixed");\n'
    return code+check+'\nstruct row{int rc;u64 x[16];unsigned char output[88];};\nstatic const struct row rows[]={\n'+'\n'.join(rcs)+f'''\n}};
static int compare(const struct row*r,struct kstatfs*st,int second){{unsigned char out[104];for(unsigned i=0;i<104;i++)out[i]=0xa7;int rc=second?do_statfs64(st,(void*)out):do_statfs_native(st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>={n}?0xa7:r->output[j]))return 2;return 0;}}
int main(void){{for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){{const struct row*r=&rows[i];const u64*x=r->x;struct kstatfs st;st.f_type=x[0];st.f_bsize=x[1];st.f_blocks=x[2];st.f_bfree=x[3];st.f_bavail=x[4];st.f_files=x[5];st.f_ffree=x[6];st.f_fsid.val[0]=x[7];st.f_fsid.val[1]=x[8];st.f_namelen=x[9];st.f_frsize=x[10];st.f_flags=x[11];for(unsigned j=0;j<4;j++)st.f_spare[j]=x[12+j];int rc=compare(r,&st,0);if(rc)return rc;{ 'rc=compare(r,&st,1);if(rc)return rc;' if arch=='s390' else '' }}}return 0;}}
'''
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--linux-root',type=P.Path,required=True);ap.add_argument('--compiler',type=P.Path,required=True);ap.add_argument('--build',type=P.Path,required=True)
    for k in ('alpha-root','s390-root','alpha-lib','s390-lib','qemu-alpha','qemu-s390x'):ap.add_argument('--'+k,type=P.Path,required=True)
    a=ap.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();lock=json.loads((ROOT/'compatibility/linux-cross-statfs-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';old=(ROOT/'src/linux_statfs_values_v1.hepta').read_bytes();source=(ROOT/'src/linux_cross_statfs_values_v1.hepta').read_bytes();assert ident(old)==lock['reused_alpha_source'] and source==author().encode()
    fa,oa=native(a.build,a.compiler,old,'alpha_reused','native_linux_statfs_compat32_v1');fs,os_=native(a.build,a.compiler,source,'s390_new','native_linux_statfs_s390x_values_v1');rng=random.Random(900612);rows=[tuple([0]*16)];edge=(0,1,U32,U32+1,U64-1,U64,2**63,2**63-1,0x102030405060708)
    for k in range(16):
        for v in edge:
            x=[0]*16;x[k]=v&U32 if k in (7,8) else v;rows.append(tuple(x))
    for i in range(512):
        x=[rng.getrandbits(32 if k in (7,8) or (i%2 and k in (1,2,3,4,5,6,10)) else 64) for k in range(16)];rows.append(tuple(x))
    profiles={};guards=0
    for arch,f in [('alpha',fa),('s390',fs)]:
        digest=H.sha256();errors=0
        for x in rows:
            rc,v=invoke(f,arch,x);assert (rc,v)==model(arch,x);digest.update(struct.pack('<Q',rc)+v);errors+=int(bool(rc))
        n=64 if arch=='alpha' else 88
        for il,ol in [(0,n),(119,n),(121,n),(120,0),(120,n-1),(120,n+1)]:assert invoke(f,arch,rows[0],il,ol)[0]==U64-21;guards+=1
        root=getattr(a,arch+'_root').resolve();lib=getattr(a,arch+'_lib').resolve();trip='alpha-linux-gnu' if arch=='alpha' else 's390x-linux-gnu';gcc=root/'usr/bin'/f'{trip}-gcc-14';emu=getattr(a,'qemu_'+('alpha' if arch=='alpha' else 's390x')).resolve();env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
        assert ident(gcc.read_bytes())['sha256']==('4f9a09111e74b022e8b21f7423631b06b778ccab13880260b19e2b1889737edb' if arch=='alpha' else 'bae9be5c6c5e75d25b36affe34b698d3e0edf6e4026f9cf17229d76ce4a4a7cc');assert ident(emu.read_bytes())['sha256']==('fd729e90326f52e7fd0b0c46c666e50d67803a1f9fca4e524e3ce1061d9bc4d5' if arch=='alpha' else '9f97454561433373d0e0c14b6decabb0fd4c150cdd102299704498bc0fc7d7d2')
        ref={};code=original(a.linux_root,arch);flags=['-static','-B'+str(lib)+'/', '-L'+str(lib)]
        for opt,negative in [('O0',False),('O2',False),('O2',True)]:
            label=arch+'_'+opt+('_negative' if negative else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(code,arch,rows,negative));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and (b'Alpha' if arch=='alpha' else b'IBM S/390') in hdr and (b'little endian' if arch=='alpha' else b'big endian') in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if negative else 0);ref[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
        profiles[arch]={'cases':len(rows),'overflow':errors,'output_sha256':digest.hexdigest(),'reference':ref,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'libc':ident((lib/'libc.a').read_bytes()),'crt1':ident((lib/'crt1.o').read_bytes())}
    mutants={}
    for label,oldstr,newstr,x in [('endian','inp0:usize = const() {"value":3}','inp0:usize = const() {"value":0}',(0x1020304,)+tuple([0]*15)),('fsid','inp48:usize = const() {"value":59}','inp48:usize = const() {"value":63}',tuple([0]*7+[0x1020304,0x11223344]+[0]*7)),('spare','  empty:u8 = const() {"value":0}','  empty:u8 = const() {"value":1}',rows[0])]:
        mut=source.replace(oldstr.encode(),newstr.encode(),1);assert mut!=source;f,o=native(a.build,a.compiler,mut,label,'native_linux_statfs_s390x_values_v1');assert invoke(f,'s390',x)!=model('s390',x);mutants[label]=ident(o.read_bytes())
    result={'profiles':profiles,'cases':2*len(rows),'guards':guards,'native_s390':ident(os_.read_bytes()),'reused_alpha_native':ident(oa.read_bytes()),'mutants':mutants,'physical_target':'HOLD; real original Alpha/s390 ELF QEMU-user, HIA x64 only','live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':2*len(rows),'guards':guards,'mutants':len(mutants),'alpha_overflow':profiles['alpha']['overflow']}))
if __name__=='__main__':main()
