#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual alternate target header consumers, separately counting reused namespaces.
No runtime ABI/compatibility, syscall behavior, or target execution claim."""
import argparse,json,os,struct
from pathlib import Path
import linux_uapi_syscall_inventory as base
original=base.profile
ALT={
 'mips_o32_be':('mips','mips64el-linux-gnuabi64-gcc',8,1,2,('-march=mips32r2','-mabi=32','-EB')),
 'mips_n32_be':('mips','mips64el-linux-gnuabi64-gcc',8,1,2,('-march=mips64r2','-mabi=n32','-EB')),
 'mips_n64_be':('mips','mips64el-linux-gnuabi64-gcc',8,2,2,('-march=mips64r2','-mabi=64','-EB')),
 'powerpc32_le':('powerpc','powerpc64le-linux-gnu-gcc',20,1,1,('-m32','-mlittle-endian')),
 'powerpc64_be':('powerpc','powerpc64le-linux-gnu-gcc',21,2,2,('-m64','-mbig-endian')),
 's39031_header':('s390','s390x-linux-gnu-gcc',22,1,2,('-m31',)),
 'um_i386_header':('um','gcc',3,1,1,('-m32',)),
 'um_x32_header':('um','gcc',62,1,1,('-mx32',)),
 'arm_thumb_eabi_header':('arm','arm-linux-gnueabihf-gcc',40,1,1,('-mthumb','-march=armv7-a','-mfpu=vfpv3-d16','-mfloat-abi=hard')),
}
REF={'mips_o32_be':'mips_o32','mips_n32_be':'mips_n32','mips_n64_be':'mips','powerpc32_le':'powerpc32_be','powerpc64_be':'powerpc','s39031_header':'s390','um_i386_header':'i386','um_x32_header':'x32','arm_thumb_eabi_header':'arm'}
ACTIVE={'mips_o32_be':'asm/unistd_o32.h','mips_n32_be':'asm/unistd_n32.h','mips_n64_be':'asm/unistd_n64.h','powerpc32_le':'asm/unistd_32.h','powerpc64_be':'asm/unistd_64.h','s39031_header':'asm/unistd_64.h','um_i386_header':'asm/unistd_32.h','um_x32_header':'asm/unistd_x32.h','arm_thumb_eabi_header':'asm/unistd-eabi.h'}
def profile(name):return ALT[name] if name in ALT else original(name)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',choices=sorted(ALT),required=True);p.add_argument('--reference-values',type=Path,required=True);p.add_argument('--tool-path',required=True);p.add_argument('--library-path');p.add_argument('--timeout',type=int,default=60);a=p.parse_args()
 st=os.statvfs(a.out.parent);assert st.f_bavail*st.f_frsize>=5*1024**3 and st.f_favail>=70000,'shared resource floor'
 base.profile=profile
 try:r=base.qualify(a.source,a.evidence,a.out,a.profile,a.tool_path,a.library_path,a.timeout)
 finally:base.profile=original
 ref=json.loads(a.reference_values.read_bytes());name=a.profile;assert ref['profile']==REF[name]
 active=[x['installed_path'] for x in r['generated_syscall_headers']['original_generator_commands'] if x['active_in_real_target_dependency_list']]
 assert active==[ACTIVE[name]],'wrong actual generated header dependency'
 obj=(a.out/'initial/constants.o').read_bytes();assert obj==(a.out/'cold/constants.o').read_bytes()
 fmt='<' if ALT[name][4]==1 else '>';off=36 if ALT[name][3]==1 else 48;flags=struct.unpack_from(fmt+'I',obj,off)[0]
 values=r['values'];right=ref['values']
 diff={k:[values.get(k),right.get(k)] for k in set(values)|set(right) if values.get(k)!=right.get(k)}
 if name.startswith('mips_'):
  abi=name.split('_')[1];assert values['__NR_Linux']=={'o32':4000,'n32':6000,'n64':5000}[abi];assert bool(flags&0x20)==(abi=='n32')
 if name=='um_x32_header':assert values['__X32_SYSCALL_BIT']==0x40000000
 if name=='arm_thumb_eabi_header':
  assert values['__NR_SYSCALL_BASE']==0 and flags>>24==5
  macros=(a.out/'initial/macros.txt').read_text();assert '#define __thumb__ 1\n' in macros
 out={'status':'PASS_ACTUAL_REUSED_NAMESPACE_TARGET_HEADER_NOT_RUNTIME' if not diff else 'DIFFERENT_ACTUAL_NAMESPACE_REVIEW_REQUIRED','profile':name,'comparison_profile':REF[name],'reference_values_identity':base.fixed.digest(a.reference_values.read_bytes()),'actual_target_flags':list(ALT[name][5]),'actual_elf_flags':flags,'active_generated_header':active[0],'numeric_count':len(values),'matched_source_rows':r['generated_syscall_headers']['actual_matched_active_rows'],'actual_numeric_differences':diff,'original_profile_receipt_identity':base.fixed.digest((a.out/'report.json').read_bytes()),'new_distinct_namespace_count':0 if not diff else None,'target_executed':False,'inventory_complete':False}
 (a.out/'reused-profile.json').write_bytes(base.fixed.json_bytes(out));print(json.dumps({k:out[k] for k in ('profile','status','numeric_count','matched_source_rows','actual_elf_flags')},sort_keys=True))
 return 1 if diff else 0
if __name__=='__main__':raise SystemExit(main())
