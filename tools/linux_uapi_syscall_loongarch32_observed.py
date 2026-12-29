#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New actual LLVM LoongArch32 header-only witness, not the old GCC LP64 lane."""
import argparse,json,os,shutil,struct
from pathlib import Path
import linux_uapi_syscall_inventory as base
OLD=base.profile;NAME='loongarch32_llvm_header';SHA='0a3c55936ac43954fbe4914e6e73b577ca9e35e75d89ef13d3e28c187f41ca1a'
def profile(n):
 return ('loongarch','clang-19',258,1,1,('--target=loongarch32-linux-gnu','-mabi=ilp32s')) if n==NAME else OLD(n)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--tool-path',required=True);p.add_argument('--library-path');p.add_argument('--timeout',type=int,default=60);a=p.parse_args()
 st=os.statvfs(a.out.parent);assert st.f_bavail*st.f_frsize>=5*1024**3 and st.f_favail>=70000
 assert 1<=a.timeout<=120 and not a.out.exists()
 compiler=shutil.which('clang-19',path=a.tool_path);assert compiler and base.fixed.digest(Path(compiler).resolve().read_bytes())==SHA,'wrong qualified alternate compiler'
 source=a.source.resolve();out=a.out.resolve();assert source!=out and source not in out.parents and out not in source.parents
 base.profile=profile
 try:
  summary,prior,rows,headers=base.load_export(a.evidence,NAME)
  # Do not use base.qualify: that gate is intentionally same compiler as the
  # archived LP64 export. This is a separately pinned actual LLVM32 witness.
  tracked=base.fixed.tracked_tree(source)
  env={'PATH':a.tool_path,'LC_ALL':'C','LANG':'C','TZ':'UTC'}
  if a.library_path:env['LD_LIBRARY_PATH']=a.library_path
  out.mkdir()
  x,values=base.evaluate_once(headers,out/'initial',NAME,env,a.timeout)
  y,cold=base.evaluate_once(headers,out/'cold',NAME,env,a.timeout)
  assert x==y and values==cold
  for n in ('macros.txt','expanded.txt','constants.c','constants.o','values.json','dependencies.mk','dependencies.json'):assert (out/'initial'/n).read_bytes()==(out/'cold'/n).read_bytes()
  macros=(out/'initial/macros.txt').read_text();assert '#define __loongarch_grlen 32\n' in macros and '#define __SIZEOF_LONG__ 4\n' in macros and '#define __SIZEOF_POINTER__ 4\n' in macros
  gen=base.regenerate_original_headers(source,a.evidence,out,'loongarch',values,headers,rows,tracked,env,a.timeout)
  active=[g['installed_path'] for g in gen['original_generator_commands'] if g['active_in_real_target_dependency_list']];assert active==['asm/unistd_32.h']
  raw=(out/'initial/constants.o').read_bytes();eflags=struct.unpack_from('<I',raw,36)[0];assert eflags&7==1,'actual soft-float ABI flag differs'
  r={'status':'PASS_SEPARATE_LLVM32_ACTUAL_TARGET_UAPI_NUMBER_HEADER_ONLY','profile':NAME,'linux_commit':base.fixed.COMMIT,'linux_root_tree':base.fixed.TREE,'source_export_arch':'loongarch','source_export_archive_sha256':summary['archive_sha256'],'prior_source_export_GCC64_compiler':prior['target_toolchain']['tools']['gcc']['sha256'],'alternate_actual_clang19_sha256':SHA,'target_flags':list(profile(NAME)[5]),'actual_elf_flags':eflags,'actual_32bit_target_macros':True,'active_header':active[0],'initial':x,'cold':y,'cold_raw_outputs_equal':True,'values':values,'generated_syscall_headers':gen,'numeric_macro_count':len(values),'matched_active_source_rows':gen['actual_matched_active_rows'],'target_executed':False,'inventory_complete':False,'full_rewrite_complete':False,'scope':'actual compiler target UAPI numeric constants; no target CPU/core or runtime claim'}
  (out/'report.json').write_bytes(base.fixed.json_bytes(r));print(json.dumps({k:r[k] for k in ('profile','status','numeric_macro_count','matched_active_source_rows','actual_elf_flags')}))
 finally:base.profile=OLD
if __name__=='__main__':main()
