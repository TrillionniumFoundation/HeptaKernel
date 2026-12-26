#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend immutable v3 join with PPC64 LE/BE and supplemental MIPS N64BE compat."""
import argparse,hashlib as H,io,json,pathlib as P,struct,subprocess as S,sys,tarfile
from verify_statfs_behavior_target_join_v1 import ROOT,BASE,ident,need,read
OLD='validation/linux-uapi-statfs-behavior-target-join-v3-20261224/receipt.json'
def main():
 p=argparse.ArgumentParser();p.add_argument('--abi-root',type=P.Path,required=True);p.add_argument('--manifest',type=P.Path,default=ROOT/'compatibility/linux-uapi-statfs-behavior-target-join-v4.json');a=p.parse_args();m=json.loads(a.manifest.read_text())
 prev=read(ROOT/OLD,m['prior_join_identity'])
 actual=S.run([sys.executable,str(ROOT/'tools/verify_statfs_behavior_target_join_v3.py'),'--abi-root',str(a.abi_root.resolve())],capture_output=True,check=True).stdout
 need(ident(actual)==m['prior_join_identity'],'prior dynamic join mismatch')
 base=read(ROOT/BASE,m['base_report_identity']);out={};seen=set()
 for x in m['new_targets']:
  name=x['profile'];need(name in prev['remaining_target_C_behavior_HOLD'] and name not in seen,'duplicate or wrong target');seen.add(name)
  prof=base['profiles'][name];v=prof['values'];need([v[k] for k in ('statfs_size','statfs64_size','statfs64_alignment','statfs_f_bsize_signed','statfs64_f_spare_offset')]==x['declared_layout'],'wrong actual layout')
  l=read(a.abi_root/x['lock_path'],x['lock_identity']);r=read(a.abi_root/x['receipt_path'],x['receipt_identity'])
  need(l['linux_commit']==base['linux_commit'] and l['original_export_statfs_layout_report_sha256']==m['base_report_identity']['sha256'] and l[x['gcc_key']]['sha256']==prof['compiler_sha256'],'wrong source/compiler identity')
  ad=a.abi_root/x['archive_directory'];am=read(ad/'manifest.json',x['archive_manifest_identity']);need(ident((ad/'receipt.json').read_bytes())==x['receipt_identity'],'wrong archive receipt')
  archive=b''.join(q.read_bytes() for q in sorted(ad.glob('evidence.tar.xz.part-*')));need(len(archive)==am['archive_bytes'] and H.sha256(archive).hexdigest()==am['archive_sha256'],'wrong archive byte identity')
  with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
   nodes=t.getmembers();need(all(n.isfile() for n in nodes) and len(nodes)==len(am['members']),'wrong archive roster');rows={n.name:t.extractfile(n).read() for n in nodes}
  need(set(rows)==set(am['members']) and all(len(b)==am['members'][n]['bytes'] and H.sha256(b).hexdigest()==am['members'][n]['sha256'] for n,b in rows.items()),'wrong artifact bytes')
  mode_receipts=[r];stage='PASS_ONE_BOUNDED_STAGE'
  need(r['status']=='PASS' and r['cases_per_provider']==x['cases'] and r['guards']==x['guards'],'wrong single-stage receipt')
  # Ordinary process probe is evidence of exact target executability only.
  if name=='openrisc':
   need(l['exit_only_default_zero']['actual_qemu_rc']==255 and l['exit_only_user_address']['actual_qemu_rc']==7,'wrong zero vs ordinary user-address probe')
   need(ident(rows['probe/exit-only'])==l['exit_only_default_zero']['elf'] and ident(rows['probe/exit-only-user-address'])==l['exit_only_user_address']['elf'],'wrong exact OpenRISC probe')
   need(struct.unpack_from('>I',rows['probe/exit-only'],24)[0]==0 and struct.unpack_from('>I',rows['probe/exit-only-user-address'],24)[0]==65536,'wrong actual ELF link base')
  else:need(l['exit_only']['actual_qemu_rc']==7 and ident(rows['probe/exit-only'])==l['exit_only']['elf'],'wrong ordinary process probe')
  elfmap={};cases=guards=overflow=0
  for q in mode_receipts:
   need(q['source_lock']==x['lock_identity'] and q[x['physical_key']]=='HOLD','wrong source or physical target qualification')
   cases+=q['cases_per_provider'];guards+=q['guards'];overflow+=q['overflow_no_write_per_provider']
   for n,o in q['originals'].items():
    need(n not in elfmap,'duplicate ELF');b=rows[n];need(ident(b)==o['elf'] and b[:4]==b'\x7fELF','wrong exact actual ELF')
    cls,endian=b[4],b[5];machine=struct.unpack_from('<H' if endian==1 else '>H',b,18)[0]
    need([machine,cls,endian,b[6]]==prof['actual_target_elf_identity'] and o['rc']==(2 if n.endswith('negative') else 0),'wrong ELF target/result')
    elfmap[n]={'identity':o['elf'],'rc':o['rc']}
  need((cases,guards,overflow,len(elfmap))==(x['cases'],x['guards'],x['overflow'],x['actual_executables']),'wrong complete denominator')
  if name in ('powerpc','powerpc64_be'):need(r['original_c_modes_per_row']==2,'wrong native+wide evaluation scope')
  out[name]={'stage_status':stage,'profile_layout':x['declared_layout'],'cases_per_provider':cases,'guards':guards,'overflow_per_provider':overflow,'original_modes_per_row':r.get('original_c_modes_per_row',1),'original_elf_observations':elfmap,'exact_receipt':x['receipt_identity'],'exact_source_lock':x['lock_identity'],'physical_target_hia':'HOLD','covered_public_types':['statfs','statfs64'],'compat_statfs64_behavior':'HOLD'}
 need(len(seen)==2,'wrong new target scope')
 direct=sorted(set(prev['direct_original_C_subset_targets'])|seen);wire=prev['wire_only_targets'];held=sorted(set(prev['remaining_target_C_behavior_HOLD'])-seen);need((len(direct),len(wire),len(held))==(22,1,16),'wrong 39-profile partition')
 # Supplemental kernel compat value behavior is not another header profile.
 x=m['supplemental_mips_n64_be_compat'];prof=base['profiles']['mips_n64_be'];need('mips_n64_be' in direct,'missing original native N64 target')
 l=read(a.abi_root/x['lock_path'],x['lock_identity']);r=read(a.abi_root/x['receipt_path'],x['receipt_identity']);need(l['linux_commit']==base['linux_commit'] and l['mips_gcc']['sha256']==prof['compiler_sha256'] and r['source_lock_sha256']==x['lock_identity']['sha256'],'wrong supplemental identity')
 need(r['status']=='PASS_TWO_INDEPENDENT_MODES_COMBINED_BUDGET_HOLD' and r['combined_budget']=='HOLD' and r['physical_mips64be_compat_hia']=='HOLD' and r['cases_per_provider_across_modes']==1346 and r['overflow_no_write_per_provider_by_mode']==[289,266] and r['guards_across_modes']==24 and r['actual_compiled_mutants']==4,'wrong supplemental mode/hold scope')
 ad=a.abi_root/x['archive_directory'];am=read(ad/'manifest.json',x['archive_manifest_identity']);need(ident((ad/'receipt.json').read_bytes())==x['receipt_identity'],'wrong supplemental archive receipt')
 obs=S.run([sys.executable,str(ad/'replay.py')],capture_output=True,check=True).stdout.decode();need('original combined budget failure exactly recovered' in obs,'supplemental actual failure recovery missing')
 z=b''.join(q.read_bytes() for q in sorted(ad.glob('evidence.tar.xz.part-*')));need(len(z)==am['archive_bytes'] and H.sha256(z).hexdigest()==am['archive_sha256'],'wrong supplemental archive bytes')
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
  ns=t.getmembers();need(all(n.isfile() for n in ns) and len(ns)==len(am['members']),'wrong supplemental archive roster');rows={n.name:t.extractfile(n).read() for n in ns}
 need(set(rows)==set(am['members']) and all(len(b)==am['members'][n]['bytes'] and H.sha256(b).hexdigest()==am['members'][n]['sha256'] for n,b in rows.items()),'wrong supplemental artifacts')
 elfmap={}
 for i in (0,1):
  mr=read(ad/f'mode{i}-receipt.json',x['mode_receipt_identities'][i]);need(mr['mode']==i and mr['single_stage_combined_budget']=='HOLD' and mr['source_lock']==x['lock_identity'] and mr['cases_per_provider']==673 and mr['guards']==12,'wrong supplemental independent mode')
  for n,o in mr['originals'].items():
   b=rows[n];need(n not in elfmap and ident(b)==o['elf'] and b[:4]==b'\x7fELF','wrong supplemental target C ELF')
   need([struct.unpack_from('>H',b,18)[0],b[4],b[5],b[6]]==prof['actual_target_elf_identity'] and o['rc']==(2 if n.endswith('negative') else 0),'wrong supplemental ELF target/result')
   elfmap[n]={'identity':o['elf'],'rc':o['rc']}
 need(len(elfmap)==6,'wrong supplemental ELF denominator')
 supplemental={'profile':'mips_n64_be','copied_kernel_compat_types':['compat_statfs','compat_statfs64'],'not_N32_user_wire':True,'separate_modes_pass_combined_budget_HOLD':True,'physical_target_hia':'HOLD','original_elf_observations':elfmap,'cases_per_provider_across_modes':1346,'overflow_no_write_per_provider_by_mode':[289,266],'guards':24,'actual_compiled_mutants':4,'receipt':x['receipt_identity'],'source_lock':x['lock_identity']}
 print(json.dumps({'status':'PASS_EXACT_TARGET_BEHAVIOR_JOIN_WITH_PRIOR_RV64_COMBINED_BUDGET_HOLD','abi_exact_remote_commit':m['abi_exact_remote_commit'],'prior_join_identity':m['prior_join_identity'],'direct_original_C_subset_targets':direct,'wire_only_targets':wire,'remaining_target_C_behavior_HOLD':held,'new_targets':out,'supplemental_kernel_compat':supplemental,'unchanged_header_compiles':78,'distinct_layout_profiles':39,'physical_target_hia':'HOLD','full_rewrite_complete':False,'inventory_complete':False},indent=2,sort_keys=True))
if __name__=='__main__':main()
