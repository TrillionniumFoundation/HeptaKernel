#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied copied rusage 144-byte BE -> 72-byte BE only.
Actual original SPARC64 C and existing exact HIA endian/projection providers."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S
import test_linux_abi_values_linked_v1_native as core
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-sparc64-compat-rusage-be-reuse-v1-source-lock.json'
iv=lambda p:core.ident(p.read_bytes())
def record(s,n):
 a=re.search(r'^struct\s+'+n+r' \{',s,re.M).start();b=s.index('\n};',a)+3;return s[a:b]
def original(linux):
 c=(linux/'kernel/compat.c').read_text()
 assert 'typedef s32 compat_long_t;' in (linux/'include/asm-generic/compat.h').read_text()
 assert 'typedef long\t\t__kernel_long_t;' in (linux/'include/uapi/asm-generic/posix_types.h').read_text()
 t=(linux/'include/uapi/linux/time_types.h').read_text();old=(linux/'include/vdso/time32.h').read_text()
 assert 'typedef s32\t\told_time32_t;' in old
 h=(linux/'include/uapi/linux/resource.h').read_text();compat=(linux/'include/linux/compat.h').read_text()
 a=c.index('int put_compat_rusage(');a=c.index('\n{',a)+2;b=c.index('\n\tif (copy_to_user(',a)
 code='''typedef signed int s32;
typedef long __kernel_long_t;
typedef s32 compat_long_t;
typedef s32 old_time32_t;
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=v;return d;}
'''+record(t,'__kernel_old_timeval')+'\n'+record(old,'old_timeval32')+'\n'+record(h,'rusage')+'\n'+record(compat,'compat_rusage')
 code+='\n_Static_assert(__BYTE_ORDER__==__ORDER_BIG_ENDIAN__ && sizeof(long)==8 && sizeof(struct rusage)==144 && sizeof(struct compat_rusage)==72,"SPARC64 BE shapes");\n'
 for n,w in [('rusage',8),('compat_rusage',4)]:
  for field,i in [('ru_utime',0),('ru_stime',2),('ru_maxrss',4),('ru_ixrss',5),('ru_idrss',6),('ru_isrss',7),('ru_minflt',8),('ru_majflt',9),('ru_nswap',10),('ru_inblock',11),('ru_oublock',12),('ru_msgsnd',13),('ru_msgrcv',14),('ru_nsignals',15),('ru_nvcsw',16),('ru_nivcsw',17)]:
   code+=f'_Static_assert(__builtin_offsetof(struct {n},{field})=={w*i},"{n} {field}");\n'
  code+=f'_Static_assert(sizeof(((struct {n}*)0)->ru_utime)=={2*w} && __builtin_offsetof(struct {n},ru_utime.tv_usec)=={w},"nested timeval");\n'
 return code+'\nstatic int supplied_projection(const struct rusage *r,void*result){\n'+c[a:b]+'\nmemcpy(result,&r32,sizeof(r32));return 0;\n}\n'
def model(raw):
 return struct.pack('>18I',*[x&0xffffffff for x in struct.unpack('>18Q',raw)])
def cprog(c,rows,negative):
 lines=[]
 for i,raw in enumerate(rows):
  out=bytearray(model(raw))
  if negative and i==0:out[71]^=1
  lines.append('{{'+','.join(map(str,raw))+'},{'+','.join(map(str,out))+'}},')
 return c+'''
struct row{unsigned char input[144],expected[72];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned n=0;n<sizeof(rows)/sizeof(rows[0]);n++){const struct row*r=&rows[n];struct rusage st;memcpy(&st,r->input,144);unsigned char out[96];memset(out,0xa7,96);if(supplied_projection(&st,out+12))return 1;for(unsigned j=0;j<96;j++)if(out[j]!=(j<12||j>=84?0xa7:r->expected[j-12]))return 2;for(unsigned j=0;j<144;j++)if(((unsigned char*)&st)[j]!=r->input[j])return 3;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def link(d,c,lock,endian):
 d.mkdir();objects=[]
 for name,src,i in [('endian',endian,lock['endian_provider']['object']),('project',ROOT/lock['source_provider'],lock['object'])]:
  o=d/(name+'.o');core.compile_obj(c,src.read_bytes(),o);assert iv(o)==i;objects.append(o)
 so=d/'provider.so';core.link(objects,so);assert not core.run(['nm','-u',so]).strip();lib=C.CDLL(str(so));f={}
 def fn(key,name,args):
  x=getattr(lib,name);x.argtypes=args;x.restype=C.c_uint64;f[key]=x
 ptr,size,u=C.c_void_p,C.c_size_t,C.c_uint64
 fn('be64','native_linux_get_unaligned_be64_checked_v1',[ptr,size,u,ptr,size])
 fn('le64','native_linux_get_unaligned_le64_checked_v1',[ptr,size,u,ptr,size])
 fn('le32','native_linux_get_unaligned_le32_v1',[ptr,size,u])
 fn('be32put','native_linux_put_unaligned_be32_v1',[ptr,size,u,u])
 fn('project','native_linux_compat_rusage_values_v1',[ptr,size,ptr,size])
 return f,iv(so),lib
def compose(f,raw,wrong=False):
 if len(raw)!=144:return (1<<64)-22,b'\xa7'*72
 # Canonical checked BE64 outputs an LE64 word. Host stages bytes only.
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);before=bytes(i);temp=C.create_string_buffer(b'\xa7'*174);tb=bytes(temp)
 for n in range(18):assert f['le64' if wrong else 'be64'](C.addressof(i)+13,144,8*n,C.addressof(temp)+13+8*n,8)==0
 assert bytes(i)==before and bytes(temp)[:13]==tb[:13] and bytes(temp)[157:]==tb[157:]
 le=C.create_string_buffer(b'\xa7'*102);lb=bytes(le);ti=bytes(temp)
 assert f['project'](C.addressof(temp)+13,144,C.addressof(le)+13,72)==0
 assert bytes(temp)==ti and bytes(le)[:13]==lb[:13] and bytes(le)[85:]==lb[85:]
 out=C.create_string_buffer(b'\xa7'*102);ob=bytes(out);li=bytes(le)
 for n in range(18):
  v=f['le32'](C.addressof(le)+13,72,4*n);assert v<=0xffffffff
  assert f['be32put'](C.addressof(out)+13,72,4*n,v)==0
 assert bytes(le)==li and bytes(out)[:13]==ob[:13] and bytes(out)[85:]==ob[85:]
 return 0,bytes(out)[13:85]
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','sparc-compat-header','build','compiler','sparc-root','qemu-sparc64','endian-source'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);compiler=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';endian=a.endian_source.resolve();l=json.loads(LOCK.read_text())
 assert all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and iv(a.sparc_compat_header)==l['sparc_compat_header'] and iv(gcc)==l['sparc_gcc'] and iv(qemu)==l['qemu'] and iv(endian)==l['endian_provider']['source']
 arch=a.sparc_compat_header.read_text()
 assert '#include <asm-generic/compat.h>' in arch and not re.search(r'(^|\n)#define\s+(compat_long_t|old_time32_t)\b',arch)
 core.tool(compiler,l['compiler_sha256']);assert iv(ROOT/l['source_provider'])==l['source_provider_identity']
 joint=ROOT/'compatibility/linux-abi-values-linked-v18-light-local-receipt.json';assert iv(joint)==l['prior_joint_receipt_identity'] and json.loads(joint.read_text())['objects']['linux_rusage_compat_values_v1']==l['object']
 pairs=[link(d/('cold_'+n),compiler,l,endian) for n in ('a','b')];assert pairs[0][1]==pairs[1][1]
 rng=random.Random(0x72144);edges=[0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63-1,2**63,2**64-1]
 rows=[struct.pack('>18Q',*([v]*18)) for v in edges]+[struct.pack('>18Q',*[v if n==k else 0 for n in range(18)]) for k in range(18) for v in edges]+[rng.randbytes(144) for _ in range(256)]
 sha=H.sha256();guards=0
 for raw in rows:
  want=model(raw);sha.update(raw+want)
  for f,*_ in pairs:assert compose(f,raw)==(0,want)
 for f,*_ in pairs:
  assert compose(f,bytes(range(144)),True)!=(0,model(bytes(range(144))))
  for raw in (b'',rows[0][:-1],rows[0]+b'x'):
   assert compose(f,raw)==((1<<64)-22,b'\xa7'*72);guards+=1
  for il,ol in ((0,72),(143,72),(145,72),(144,0),(144,71),(144,73)):
   i=C.create_string_buffer(160);o=C.create_string_buffer(b'\xa7'*88);before=bytes(o);assert f['project'](i,il,o,ol)==(1<<64)-22 and bytes(o)==before;guards+=1
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(c,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 r={'status':'PASS','new_hia_exports':0,'source_lock':iv(LOCK),'provider':pairs[0][1],'prior_object':l['object'],'endian_object':l['endian_provider']['object'],'cases_per_provider':len(rows),'guards':guards,'actual_wrong_endian_mutant_distinct':True,'originals':refs,'transcript_sha256':sha.hexdigest(),'scope':'supplied copied 18 numeric fields only; host stages bytes, no actual usage observation, task, identity, permissions or user memory','physical_sparc64':'HOLD; actual BE original C QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
