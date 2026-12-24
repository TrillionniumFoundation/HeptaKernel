#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MIPS N32 real public user record wire reference for existing N64 compat projection, no FS or kernel execution."""
import argparse,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from test_linux_mips64el_compat_statfs_values_v1_native import native,invoke,model,ident,run,U32,U64

def target_code(linux,rows,negative):
 t=lambda p:(linux/p).read_text();s=t('arch/mips/include/uapi/asm/statfs.h');assert '(_MIPS_SIM == _MIPS_SIM_ABI32) || (_MIPS_SIM == _MIPS_SIM_NABI32)' in s;assert re.search(r'#define __NR_Linux\s+6000',t('arch/mips/include/uapi/asm/unistd.h')) and re.search(r'^58\s+n32\s+exit\s+sys_exit',t('arch/mips/kernel/syscalls/syscall_n32.tbl'),re.M)
 def record(n):return re.findall(r'^struct '+n+r' \{.*?^}[^\n]*;',s,re.M|re.S)
 native=record('statfs');large=record('statfs64');assert len(native)==1 and len(large)==2;lines=[]
 for i,(m,x,v) in enumerate(rows):
  v=bytearray(v)
  if negative and i==0:v[0]^=1
  lines.append('{%d,{%s},{%s}},'%(m,','.join(str(q)+'ULL' for q in x),','.join(map(str,v))))
 return '''typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned long long u64;
typedef struct {int val[2];} __kernel_fsid_t;
#ifndef __MIPSEL__
#error wrong endian
#endif
_Static_assert(_MIPS_SIM==2&&sizeof(long)==4&&sizeof(void*)==4,"N32 actual");
static void copied(void*d,const void*s,unsigned n){unsigned char*a=d;const unsigned char*b=s;for(unsigned i=0;i<n;i++)a[i]=b[i];}
'''+native[0]+'\n'+large[0]+'''
_Static_assert(sizeof(struct statfs)==68&&sizeof(struct statfs64)==96,"actual N32 UAPI sizes");
_Static_assert(__builtin_offsetof(struct statfs,f_frsize)==8&&__builtin_offsetof(struct statfs,f_bavail)==28&&__builtin_offsetof(struct statfs64,f_blocks)==16&&__builtin_offsetof(struct statfs64,f_spare)==72,"N32 actual offsets");
struct row{unsigned m;u64 x[16];unsigned char out[96];};static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
#define CHECK_COMMON(v) if((__u32)(v).f_type!=(__u32)x[0]||(__u32)(v).f_bsize!=(__u32)x[1]||(__u32)(v).f_frsize!=(__u32)x[10]||(__u32)(v).f_fsid.val[0]!=(__u32)x[7]||(__u32)(v).f_fsid.val[1]!=(__u32)x[8]||(__u32)(v).f_namelen!=(__u32)x[9]||(__u32)(v).f_flags!=(__u32)x[11])return 2;
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];const u64*x=r->x;if(!r->m){struct statfs v;copied(&v,r->out,68);CHECK_COMMON(v);if((__u32)v.f_blocks!=(__u32)x[2]||(__u32)v.f_bfree!=(__u32)x[3]||(__u32)v.f_bavail!=(__u32)x[4]||(__u32)v.f_files!=(__u32)x[5]||(__u32)v.f_ffree!=(__u32)x[6])return 2;for(unsigned j=0;j<5;j++)if(v.f_spare[j])return 2;}else{struct statfs64 v;copied(&v,r->out,96);CHECK_COMMON(v);if(v.f_blocks!=x[2]||v.f_bfree!=x[3]||v.f_bavail!=x[4]||v.f_files!=x[5]||v.f_ffree!=x[6]||v.__pad)return 2;for(unsigned j=0;j<5;j++)if(v.f_spare[j])return 2;for(unsigned j=92;j<96;j++)if(r->out[j])return 2;}}return 0;}
void _start(void){int result=evaluate();register int v0 __asm__("$2")=6058;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--qemu-mipsn32el',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();emu=a.qemu_mipsn32el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-mipsn32-statfs-reuse-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_existing_repository_inputs'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='572f2913d3295c63b14702ea463f8dc77e6d80239e27db1be4dc94442cfd7d86';old=json.loads((ROOT/'compatibility/linux-mips64el-compat-statfs-values-v1-local-receipt.json').read_text());source=(ROOT/'src/linux_mips64el_compat_statfs_values_v1.hepta').read_bytes();fs,o=native(a.build,a.compiler,source,'existing_compat_reused');assert ident(o.read_bytes())==old['native'];rng=random.Random(903288);edge=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63);xs=[tuple([0]*16)]
 for k in range(16):
  for v in edge:x=[0]*16;x[k]=v&U32 if k in(7,8) else v;xs.append(tuple(x))
 for i in range(512):xs.append(tuple(rng.getrandbits(32 if k in(7,8) or (i%2 and k in(1,2,3,4,5,6,10)) else 64) for k in range(16)))
 rows=[];overflow=[0,0];digest=H.sha256();guards=0
 for m in (0,1):
  for x in xs:
   rc,v=invoke(fs[m],m,x);assert (rc,v)==model(m,x);digest.update(struct.pack('<Q',rc)+v)
   if rc:overflow[m]+=1
   else:rows.append((m,x,v))
 for m,n in enumerate((68,96)):
  for il,ol in [(0,n),(119,n),(121,n),(120,0),(120,n-1),(120,n+1)]:assert invoke(fs[m],m,xs[0],il,ol)[0]==U64-21;guards+=1
 refs={};flags=['-mabi=n32','-march=mips64r2','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(target_code(a.linux_root,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'MIPS' in hdr and b'little endian' in hdr and b'abi2' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 result={'cases':2*len(xs),'n32_target_successful_wire_decodes':len(rows),'previous_compat_overflow_no_write':overflow,'guards':guards,'transcript_sha256':digest.hexdigest(),'native_reused':ident(o.read_bytes()),'previous_real_n64_kernel_value_receipt':lock['reused_existing_repository_inputs']['compatibility/linux-mips64el-compat-statfs-values-v1-local-receipt.json'],'new_hia_exports':0,'originals':refs,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'actual_n32_user_wire':'PASS only; not an N32 kernel execution or live syscall','physical_n32':'HOLD; true target N32 ELF32 user record under QEMU only','live_fs':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':2*len(xs),'n32_wire_success':len(rows),'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
