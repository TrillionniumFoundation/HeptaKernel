#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual SPARC64 target legacy timeval correction, all supplied numeric fields."""
import argparse,hashlib as H,json,os,pathlib as P,random,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_compat_rusage_be_reuse_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc64_compat_rusage_be_values_v2 import author,NAME
LOCK=ROOT/'compatibility/linux-sparc64-compat-rusage-be-values-v2-source-lock.json';iv=lambda p:core.ident(p.read_bytes());ERR=(1<<64)-22
OLD='native_linux_sparc64_compat_rusage_be_values_v1'
def model(b):return b''.join(b[8*i+(0 if i in (1,3) else 4):8*i+(4 if i in (1,3) else 8)] for i in range(18))
def normalize(b):
 # The independent generic numeric oracle receives 64-bit represented
 # signed values, no actual target padding is ever interpreted as a value.
 a=bytearray(b)
 for i in (1,3):
  v=b[8*i:8*i+4];a[8*i:8*i+8]=bytes([255 if v[0]&128 else 0])*4+v
 return bytes(a)
def original(linux):
 c=old.original(linux)
 assert c.count('typedef long __kernel_long_t;')==1
 c=c.replace('typedef long __kernel_long_t;','#include <asm/posix_types.h>')
 a=c.index('struct __kernel_old_timeval {');b=c.index('\n};',a)+3;c=c[:a]+c[b:]
 return c+'''
_Static_assert(__BYTE_ORDER__==__ORDER_BIG_ENDIAN__ && sizeof(long)==8 && __BITS_PER_LONG==64,"SPARC64");
_Static_assert(sizeof(struct __kernel_old_timeval)==16 && sizeof(((struct __kernel_old_timeval*)0)->tv_sec)==8 && sizeof(((struct __kernel_old_timeval*)0)->tv_usec)==4,"actual SPARC64 timeval");
_Static_assert(__builtin_offsetof(struct rusage,ru_utime.tv_usec)==8 && __builtin_offsetof(struct rusage,ru_stime.tv_usec)==24,"target usec offsets");
'''
def cprog(c,rows,negative):
 lines=[]
 for i,b in enumerate(rows):
  expect=bytearray(model(b))
  if negative and i==0:expect[4]^=1
  lines.append('{{'+','.join(map(str,b))+'},{'+','.join(map(str,expect))+'}},')
 return c+'''
struct row{unsigned char input[144],expected[72];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned n=0;n<sizeof(rows)/sizeof(rows[0]);n++){const struct row*r=&rows[n];struct rusage st;memcpy(&st,r->input,144);unsigned char out[96];memset(out,0xa7,96);if(supplied_projection(&st,out+12))return 1;for(unsigned j=0;j<96;j++)if(out[j]!=(j<12||j>=84?0xa7:r->expected[j-12]))return 2;for(unsigned j=0;j<144;j++)if(((unsigned char*)&st)[j]!=r->input[j])return 3;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','uapi-root','sparc-compat-header','build','compiler','sparc-root','qemu-sparc64','endian-source'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';endian=a.endian_source.resolve();l=json.loads(LOCK.read_text());b=json.loads((ROOT/l['base_lock']).read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.uapi_root/p)==i for p,i in l['uapi_source'].items()) and all(iv(a.linux_root/p)==i for p,i in b['source'].items()) and iv(a.sparc_compat_header)==b['sparc_compat_header'] and iv(gcc)==b['sparc_gcc'] and iv(qemu)==b['qemu'] and iv(endian)==b['endian_provider']['source'];core.tool(c,b['compiler_sha256'])
 src=(ROOT/'src/linux_sparc64_compat_rusage_be_values_v2.hepta').read_bytes();assert src==author().encode();wrongsrc=(ROOT/'src/linux_sparc64_compat_rusage_be_values_v1.hepta').read_bytes()
 pairs=[raw.native(d/('cold_'+n),c,src,[NAME]) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
 chains=[old.link(d/('chain_'+n),c,b,endian) for n in ('a','b')];assert chains[0][1]==chains[1][1]
 wrong=raw.native(d/'quarantined_v1',c,wrongsrc,[OLD],l['old_generic_fixture_object'])
 rng=random.Random(0x640432);rows=[bytes(range(144)),bytes([255])*144,bytes(144)]
 for k in range(144):
  for v in (1,128,255):
   a0=bytearray(144);a0[k]=v;rows.append(bytes(a0))
 rows += [rng.randbytes(144) for _ in range(128)]
 padding=[]
 for _ in range(64):
  a0=bytearray(rng.randbytes(144));other=bytearray(a0);other[12:16]=bytes(v^255 for v in a0[12:16]);other[28:32]=bytes(v^255 for v in a0[28:32]);padding.append((bytes(a0),bytes(other)));rows += [bytes(a0),bytes(other)]
 sha=H.sha256();diff=guards=0
 for k,x in enumerate(rows):
  want=model(x);sha.update(x+want)
  for pair,chain in zip(pairs,chains):
   assert raw.invoke(pair[0][NAME],x,72,off=13+k%8)==old.compose(chain[0],normalize(x))==(0,want)
  diff+=int(raw.invoke(wrong[0][OLD],x,72)!=(0,want))
 assert diff>0
 for x,y in padding:
  assert model(x)==model(y)
  for fs,*_ in pairs:assert raw.invoke(fs[NAME],x,72)==raw.invoke(fs[NAME],y,72)
  assert raw.invoke(wrong[0][OLD],x,72)!=raw.invoke(wrong[0][OLD],y,72)
 for fs,*_ in pairs:
  for il,ol in ((0,72),(143,72),(145,72),(144,0),(144,71),(144,73)):
   assert raw.invoke(fs[NAME],rows[0],72,il,ol)[0]==ERR;guards+=1
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str((a.uapi_root/'arch/sparc/include/uapi').resolve()),'-I'+str((a.uapi_root/'include/uapi').resolve())];code=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(code,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 result={'status':'PASS','new_target_replacement_exports':1,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'actual_target_originals':refs,'prior_canonical_chain':chains[0][1],'quarantined_v1_object':wrong[1],'quarantined_v1_actual_divergence':diff,'padding_pairs':len(padding),'cases_per_provider':len(rows),'guards':guards,'transcript_sha256':sha.hexdigest(),'scope':'supplied numeric copied values only; no actual task/usage/API/user memory','physical_sparc64':'HOLD; actual SPARC64 BE original C with exact target posix header under QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'old_wrong':diff,'padding_pairs':len(padding),'guards':guards}))
if __name__=='__main__':main()
