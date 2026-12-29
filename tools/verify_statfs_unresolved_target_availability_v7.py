#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Why each remaining exact C profile remains HOLD; no kernel interaction."""
import argparse,hashlib as H,io,json,pathlib as P,struct,subprocess as S,sys,tarfile
from verify_statfs_behavior_target_join_v1 import ROOT,BASE,ident,need,read
OLD='validation/linux-uapi-statfs-behavior-target-join-v6-20261224/receipt.json'
V='validation/linux-uapi-statfs-unresolved-target-availability-v7-20261224'
def main():
 p=argparse.ArgumentParser();p.add_argument('--abi-root',type=P.Path,required=True);p.add_argument('--qemu-package',type=P.Path,required=True);p.add_argument('--manifest',type=P.Path,default=ROOT/'compatibility/linux-uapi-statfs-unresolved-target-availability-v7.json');a=p.parse_args();m=json.loads(a.manifest.read_text())
 prior=read(ROOT/OLD,m['prior_join_identity']);obs=S.run([sys.executable,str(ROOT/'tools/verify_statfs_behavior_target_join_v6.py'),'--abi-root',str(a.abi_root.resolve())],capture_output=True,check=True).stdout;need(ident(obs)==m['prior_join_identity'],'prior join differs')
 base=read(ROOT/BASE,m['base_report_identity']);hold=set(prior['remaining_target_C_behavior_HOLD']);need(len(hold)==13,'wrong previous exact target HOLD scope')
 z=(ROOT/V/'evidence.tar.xz').read_bytes();need(ident(z)==m['archive_identity'],'wrong evidence archive')
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
  ns=t.getmembers();need(all(n.isfile() for n in ns) and len(ns)==len(m['members']),'wrong archive roster');rows={n.name:t.extractfile(n).read() for n in ns}
 need({n:ident(b) for n,b in rows.items()}==m['members'],'wrong evidence bytes')
 with a.qemu_package.open('rb') as f:need(H.file_digest(f,'sha256').hexdigest()==m['qemu_package_sha256'],'wrong exact QEMU package')
 proc=S.Popen(['dpkg-deb','--fsys-tarfile',str(a.qemu_package.resolve())],stdout=S.PIPE)
 with tarfile.open(fileobj=proc.stdout,mode='r|*') as t:roster={n.name:{'type':n.type.decode(),'bytes':n.size,'link':n.linkname} for n in t if n.name.startswith('./usr/bin/qemu-')}
 proc.stdout.close();need(proc.wait()==0 and roster==m['actual_qemu_member_roster'],'wrong actual emulator roster')
 groups={}
 for target,o in m['new_negative_probes'].items():
  need(target in hold and o['compiler_identity']['sha256']==base['profiles'][target]['compiler_sha256'] and o['qemu_package_sha256']==m['qemu_package_sha256'],'wrong actual unsupported target compiler/package')
  b=rows[target+'/exit-only'];need(ident(b)==o['elf_identity'] and ident(rows[target+'/exit-only.c'])==o['source_identity'] and b[:4]==b'\x7fELF','wrong target ELF')
  cls,end=b[4],b[5];mach=struct.unpack_from('<H' if end==1 else '>H',b,18)[0]
  need([mach,cls,end,b[6]]==base['profiles'][target]['actual_target_elf_identity'] and rows[target+'/compile.exit'].strip()==b'0' and rows[target+'/execute.exit'].strip()==b'255' and b'Invalid ELF image for this architecture' in rows[target+'/execute.stderr'],'wrong actual rejected target')
  groups[target]={'status':'HOLD_REAL_TARGET_ELF_REJECTED','probe':o,'compiler_warning_nonstandard_ilp32s':b'has not been standardized' in rows[target+'/compile.stderr']}
 need(set(m['new_negative_probes'])=={'x32','s39031_header','loongarch32_llvm_header'},'wrong new probe roster')
 for target,o in prior['negative_target_probes'].items():groups[target]={'status':'HOLD_REAL_TARGET_ELF_REJECTED','prior_exact_probe':o}
 absent={'arc':'qemu-arc','csky':'qemu-csky','nios2':'qemu-nios2'}
 for target,n in absent.items():
  need('./usr/bin/'+n not in roster,'expected target emulator exists in original package')
  groups[target]={'status':'HOLD_NO_TARGET_EMULATOR_IN_FIXED_PACKAGE','missing_member':'./usr/bin/'+n}
 budget=m['original_active_stage_budget'];need(budget==15728640,'wrong original budget')
 k='./usr/bin/qemu-aarch64';need(k in roster and roster[k]['bytes']>budget,'wrong arm64 budget scope')
 groups['arm64']={'status':'HOLD_ORIGINAL_TOOL_ALONE_EXCEEDS_STAGE_BUDGET','bytes':roster[k]['bytes'],'budget':budget}
 groups['hexagon_v60']={'status':'HOLD_EXACT_CPU_MODEL_NOT_PRESENT_IN_TESTED_QEMU','prior_compat_only_evidence':'v60 compiled/v66 emulated; exact v60 and v2 HOLD'}
 for x,y in [('um','x86_64'),('um_i386_header','i386'),('um_x32_header','x32')]:
  pp=base['profiles'];need(pp[x]['values']==pp[y]['values'] and pp[x]['compiler_sha256']==pp[y]['compiler_sha256'] and pp[x]['actual_target_elf_identity']==pp[y]['actual_target_elf_identity'],'wrong header layout equivalence')
  def deps(t):return {n['installed_path']:n['installed_sha256'] for n in json.loads(rows['headers/'+t+'/dependencies.json'])}
  need(deps(x)==deps(y) and rows['headers/'+x+'/values.json']==rows['headers/'+y+'/values.json'],'wrong actual header input/field bytes equivalence')
  groups[x]={'status':'HOLD_INDEPENDENT_UML_RUNTIME_ORIGINAL_C_NOT_EXECUTED','same_target_layout_and_compiler_as':y,'exact_exported_header_dependencies':len(deps(x)),'does_not_imply_UML_kernel_behavior':True}
 need(set(groups)==hold and len(groups)==13,'unclassified exact target HOLD')
 print(json.dumps({'status':'PASS_ALL_13_REMAINING_EXACT_HOLD_PROFILES_CLASSIFIED_NOT_CLOSED','prior_join_identity':m['prior_join_identity'],'unchanged_direct_original_C_subset_count':24,'unchanged_wire_only_count':2,'actual_remaining_exact_HOLD_count':13,'qemu_package_sha256':m['qemu_package_sha256'],'actual_qemu_executable_roster_count':len(roster),'target_availability':groups,'physical_target_hia':'HOLD','inventory_complete':False,'full_rewrite_complete':False},sort_keys=True,indent=2))
if __name__=='__main__':main()
