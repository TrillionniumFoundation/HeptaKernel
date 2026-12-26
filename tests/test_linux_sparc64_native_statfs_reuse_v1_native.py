#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SPARC64 BE native raw statfs/statfs64 original C, zero new HIA exports."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,subprocess as S
import test_linux_abi_values_linked_v1_native as core
ROOT=core.ROOT
iv=lambda p:core.ident(p.read_bytes())
LOCK=ROOT/'compatibility/linux-sparc64-native-statfs-reuse-v1-source-lock.json'
def original(linux):
 s=(linux/'fs/statfs.c').read_text()
 k=(linux/'include/linux/statfs.h').read_text()
 u=(linux/'include/uapi/asm-generic/statfs.h').read_text()
 p=(linux/'include/uapi/asm-generic/posix_types.h').read_text()
 assert 'int\tval[2];' in p
 assert '#define\tEOVERFLOW\t75' in (linux/'include/uapi/asm-generic/errno.h').read_text()
 start=k.index('struct kstatfs {');end=k.index('};',start)+2
 c='''typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned long long u64;
typedef long __kernel_long_t;
typedef struct {int val[2];} __kernel_fsid_t;
#define __BITS_PER_LONG (__SIZEOF_LONG__*8)
#define EOVERFLOW 75
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=v;return d;}
'''+k[start:end]+'\n'+u[u.index('#ifndef __statfs_word'):u.index('#endif /* _UAPI_GENERIC_STATFS_H */')]
 for name in ('kstatfs','statfs','statfs64'):
  c+=f'\n_Static_assert(sizeof(struct {name})==120, "SPARC64 120-byte {name}");\n'
  for field,off in [('f_type',0),('f_bsize',8),('f_blocks',16),('f_bfree',24),('f_bavail',32),('f_files',40),('f_ffree',48),('f_fsid',56),('f_namelen',64),('f_frsize',72),('f_flags',80),('f_spare',88)]:
   c+=f'_Static_assert(__builtin_offsetof(struct {name},{field})=={off},"{name} offset {field}");\n'
  c+=f'_Static_assert(sizeof(((struct {name}*)0)->f_fsid)==8 && sizeof(((struct {name}*)0)->f_spare)==32,"field sizes");\n'
 c+='\n_Static_assert(__BYTE_ORDER__==__ORDER_BIG_ENDIAN__ && sizeof(long)==8,"true SPARC64 BE LP64");\n'
 for n in ('do_statfs_native','do_statfs64'):
  i=s.index('static int '+n+'(');a=s.index('\n{',i)+2;b=s.index('\n\tif (copy_to_user(',a)
  c+=f'\nstatic int {n}(struct kstatfs *st,void *result){{\n'+s[a:b]+'\nmemcpy(result,&buf,sizeof(buf));return 0;\n}\n'
 return c
def cprog(c,rows,negative):
 lines=[]
 for i,raw in enumerate(rows):
  expect=bytearray(raw)
  if negative and i==0:expect[113]^=1
  lines.append('{{'+','.join(map(str,raw))+'},{'+','.join(map(str,expect))+'}},')
 return c+'''
struct row{unsigned char input[120],expected[120];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned n=0;n<sizeof(rows)/sizeof(rows[0]);n++){const struct row*r=&rows[n];struct kstatfs st;memcpy(&st,r->input,120);for(unsigned mode=0;mode<2;mode++){unsigned char out[144];memset(out,0xa7,144);int rc=mode?do_statfs64(&st,out+12):do_statfs_native(&st,out+12);if(rc)return 1;for(unsigned j=0;j<144;j++)if(out[j]!=(j<12||j>=132?0xa7:r->expected[j-12]))return 2;for(unsigned j=0;j<120;j++)if(((unsigned char*)&st)[j]!=r->input[j])return 3;}}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def call(f,raw,il=120,ol=120,n=17):
 i=C.create_string_buffer(b'\x6d'*n+raw+b'\x3b'*17);o=C.create_string_buffer(b'\xa7'*(n+140));before=bytes(o);prior=bytes(i)
 rc=f(C.addressof(i)+n,il,C.addressof(o)+n,ol);now=bytes(o)
 assert bytes(i)==prior and now[:n]==before[:n] and now[n+120:]==before[n+120:]
 if rc:assert now==before
 return rc,now[n:n+120]
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','build','compiler','sparc-root','qemu-sparc64'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);compiler=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14'
 l=json.loads(LOCK.read_text());assert all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and iv(gcc)==l['sparc_gcc'] and iv(qemu)==l['qemu']
 core.tool(compiler,l['compiler_sha256'])
 p=ROOT/l['previous_uapi_evidence'];assert iv(p)==l['previous_uapi_evidence_identity'];r=json.loads(p.read_text());assert r['target']=='sparc64'
 rows=r['initial_and_cold_rows'];gen=next(x for x in rows if x['installed_path']=='asm/statfs.h');tracked=next(x for x in rows if x['installed_path']=='asm-generic/statfs.h')
 assert gen['source_kind']=='kbuild_generated_uapi' and r['generated_wrapper']=='#include <asm-generic/statfs.h>\n' and H.sha256(r['generated_wrapper'].encode()).hexdigest()==gen['input_sha256']==gen['installed_sha256']
 assert tracked['input_git_blob']==l['source']['include/uapi/asm-generic/statfs.h']['git_blob_sha1'] and tracked['input_sha256']==l['source']['include/uapi/asm-generic/statfs.h']['sha256']
 src=ROOT/l['source_provider'];assert iv(src)==l['source_provider_identity']
 joint=ROOT/'compatibility/linux-abi-values-linked-v18-light-local-receipt.json';assert iv(joint)==l['prior_joint_receipt_identity'] and json.loads(joint.read_text())['objects']['linux_statfs_values_v1']==l['object']
 names=['native_linux_statfs_native64_v1','native_linux_statfs_native64_statfs64_v1'];providers=[]
 for cold in ('cold_a','cold_b'):
  b=d/cold;b.mkdir();o=b/'old.o';core.compile_obj(compiler,src.read_bytes(),o);assert iv(o)==l['object'];so=b/'provider.so';core.link([o],so)
  assert not core.run(['nm','-u',so]).strip()
  lib=C.CDLL(str(so));fs=[]
  for n in names:
   f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
  providers.append((fs,iv(so),lib))
 assert providers[0][1]==providers[1][1]
 rng=random.Random(0x12064);corpus=[b'\0'*120,b'\xff'*120,bytes(range(120))]+[bytes([0])*i+bytes([v])+bytes([0])*(119-i) for i in range(120) for v in (1,128,255)]+[rng.randbytes(120) for _ in range(256)]
 transcript=H.sha256();guards=0
 for idx,raw in enumerate(corpus):
  for mode in (0,1):
   transcript.update(raw)
   for fs,*_ in providers:assert call(fs[mode],raw,n=13+idx%8)==(0,raw)
 for fs,*_ in providers:
  for f in fs:
   for il,ol in ((0,120),(119,120),(121,120),(120,0),(120,119),(120,121)):
    assert call(f,corpus[2],il,ol)[0]==(1<<64)-22;guards+=1
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label
  p.write_text(cprog(c,corpus,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env)
  hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 result={'status':'PASS','new_hia_exports':0,'originals':refs,'source_lock':iv(LOCK),'prior_object':l['object'],'provider':providers[0][1],'actual_two_exports':names,'cases_per_provider':len(corpus)*2,'guards':guards,'transcript_sha256':transcript.hexdigest(),'physical_sparc64':'HOLD; actual SPARC64 BE Linux C under QEMU-user, HIA on x64 only','scope':'raw already-copied 120-byte records only; no FS, real user memory, permissions or API syscalls'}
 (d/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':result['cases_per_provider'],'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
