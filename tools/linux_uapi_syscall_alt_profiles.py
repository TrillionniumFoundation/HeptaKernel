#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Additional actual UAPI ABI variants over the exact original export inventory.
Only preprocess and compile numeric constants to ELF; never invoke a syscall."""
import argparse,json,os,struct,sys,subprocess
from pathlib import Path
import linux_uapi_syscall_inventory as base
original=base.profile
ALT={
 'mips_o32':('mips','mips64el-linux-gnuabi64-gcc',8,1,1,('-march=mips32r2','-mabi=32','-EL')),
 'mips_n32':('mips','mips64el-linux-gnuabi64-gcc',8,1,1,('-march=mips64r2','-mabi=n32','-EL')),
 'sparc32':('sparc64','sparc64-linux-gnu-gcc',2,1,2,('-m32',)),
 'powerpc32_be':('powerpc','powerpc64le-linux-gnu-gcc',20,1,2,('-m32','-mbig-endian')),
 'riscv32':('riscv','riscv64-linux-gnu-gcc',243,1,1,('-march=rv32imac','-mabi=ilp32')),
 'arm_oabi_header':('arm','arm-linux-gnueabihf-gcc',40,1,1,('-marm','-march=armv5te','-mabi=apcs-gnu','-mfloat-abi=soft')),
}
ACTIVE={'mips_o32':'asm/unistd_o32.h','mips_n32':'asm/unistd_n32.h','sparc32':'asm/unistd_32.h','powerpc32_be':'asm/unistd_32.h','riscv32':'asm/unistd_32.h','arm_oabi_header':'asm/unistd-oabi.h'}
def profile(name):
 return ALT[name] if name in ALT else original(name)
def guard(out):
 st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>=5*1024**3 and st.f_favail>=70000,'shared resource floor'
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--profile',choices=sorted(ALT),required=True);p.add_argument('--tool-path',required=True);p.add_argument('--library-path');p.add_argument('--timeout',type=int,default=60);a=p.parse_args()
 guard(a.out);base.profile=profile
 try:r=base.qualify(a.source,a.evidence,a.out,a.profile,a.tool_path,a.library_path,a.timeout)
 finally:base.profile=original
 guard(a.out);name=a.profile
 active=[x['installed_path'] for x in r['generated_syscall_headers']['original_generator_commands'] if x['active_in_real_target_dependency_list']]
 assert active==[ACTIVE[name]],'wrong actual generated header dependency'
 raw=(a.out/'initial/constants.o').read_bytes();other=(a.out/'cold/constants.o').read_bytes();assert raw==other
 fmt='<' if ALT[name][4]==1 else '>';eflags=struct.unpack_from(fmt+'I',raw,36)[0]
 values=r['values']
 if name.startswith('mips'):
  assert values['__NR_Linux']==(4000 if name=='mips_o32' else 6000),'actual MIPS base differs'
  if name=='mips_n32':assert eflags&0x20,'missing ELF ABI2'
  else:assert not eflags&0x20 and eflags&0x1000,'missing actual ELF O32'
 if name=='arm_oabi_header':
  assert values['__NR_SYSCALL_BASE']==0x900000 and values['__NR_read']==0x900003,'actual OABI namespace differs'
  assert (eflags>>24)==0,'unexpected EABI-tagged output'
 extra={'status':'PASS_ACTUAL_ALTERNATE_UAPI_NUMBER_PROFILE_NOT_RUNTIME','profile':name,'actual_active_generated_header':active[0],'target_flags':list(ALT[name][5]),'actual_elf_flags':eflags,'actual_numeric_macros':len(values),'active_source_rows':r['generated_syscall_headers']['active_selected_table_rows'],'actual_matched_source_rows':r['generated_syscall_headers']['actual_matched_active_rows'],'original_generators_reproduced':r['generated_syscall_headers']['generated_headers_reproduced'],'original_profile_receipt_identity':base.fixed.digest((a.out/'report.json').read_bytes()),'actual_arch_number_base':values.get('__NR_Linux',values.get('__NR_SYSCALL_BASE')),'target_executed':False,'inventory_complete':False,'full_rewrite_complete':False}
 (a.out/'alternate-profile.json').write_bytes(base.fixed.json_bytes(extra));print(json.dumps(extra,sort_keys=True));return 0
if __name__=='__main__':raise SystemExit(main())
