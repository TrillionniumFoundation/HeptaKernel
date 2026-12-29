#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend immutable v4 join with ARM Thumb/OABI and distinct Hexagon compatibility."""
import argparse,hashlib as H,io,json,pathlib as P,struct,subprocess as S,sys,tarfile
from verify_statfs_behavior_target_join_v1 import ROOT,BASE,ident,need,read
OLD='validation/linux-uapi-statfs-behavior-target-join-v4-20261224/receipt.json'
def main():
 p=argparse.ArgumentParser();p.add_argument('--abi-root',type=P.Path,required=True);p.add_argument('--manifest',type=P.Path,default=ROOT/'compatibility/linux-uapi-statfs-behavior-target-join-v5.json');a=p.parse_args();m=json.loads(a.manifest.read_text())
 prev=read(ROOT/OLD,m['prior_join_identity'])
 actual=S.run([sys.executable,str(ROOT/'tools/verify_statfs_behavior_target_join_v4.py'),'--abi-root',str(a.abi_root.resolve())],capture_output=True,check=True).stdout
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
  need(l['exit_only']['actual_qemu_rc']==7 and ident(rows['probe/exit-only'])==l['exit_only']['elf'],'wrong ordinary process probe')
  probe=rows['probe/exit-only'];entry=struct.unpack_from('<I',probe,24)[0];flags=struct.unpack_from('<I',probe,36)[0]
  if name=='arm_thumb_eabi_header':need(entry&1 and flags>>24==5,'wrong Thumb EABI probe')
  elif name=='arm_oabi_header':need(not entry&1 and flags>>24==0,'wrong genuine OABI probe')
  else:raise ValueError('wrong ARM target')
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
  
  out[name]={'stage_status':stage,'profile_layout':x['declared_layout'],'cases_per_provider':cases,'guards':guards,'overflow_per_provider':overflow,'original_modes_per_row':r.get('original_c_modes_per_row',1),'original_elf_observations':elfmap,'exact_receipt':x['receipt_identity'],'exact_source_lock':x['lock_identity'],'physical_target_hia':'HOLD','covered_public_types':['statfs','statfs64'],'compat_statfs64_behavior':'HOLD'}
 need(len(seen)==2,'wrong new target scope')
 direct=sorted(set(prev['direct_original_C_subset_targets'])|seen);wire=prev['wire_only_targets'];held=sorted(set(prev['remaining_target_C_behavior_HOLD'])-seen);need((len(direct),len(wire),len(held))==(24,1,14),'wrong 39-profile partition')
 # Hexagon v60-compiled/v66-emulated compatibility is deliberately NOT direct.
 x=m['supplemental_hexagon_compatible'];name='hexagon_v60';need(name in held,'exact v60 must remain HOLD');prof=base['profiles'][name]
 l=read(a.abi_root/x['lock_path'],x['lock_identity']);r=read(a.abi_root/x['receipt_path'],x['receipt_identity']);need(l['linux_commit']==base['linux_commit'] and l['original_export_statfs_layout_report_sha256']==m['base_report_identity']['sha256'] and l['hexagon_clang']['sha256']==prof['compiler_sha256'] and r['source_lock_sha256']==x['lock_identity']['sha256'],'wrong supplemental source/compiler')
 need(r['status']=='PASS_DISTINCT_V60_COMPILED_V66_EMULATED_COMPATIBILITY_WITNESS_ONLY' and r['exact_v60_cpu_execution']=='HOLD' and r['original_v2_scope']=='HOLD' and r['physical_hexagon_hia']=='HOLD' and r['cases_per_provider_across_modes']==450 and r['overflow_no_write_per_provider']==65 and r['guards_across_modes']==24,'wrong supplemental scope')
 ad=a.abi_root/x['archive_directory'];am=read(ad/'manifest.json',x['archive_manifest_identity']);need(ident((ad/'receipt.json').read_bytes())==x['receipt_identity'],'wrong supplemental archive receipt')
 obs=S.run([sys.executable,str(ad/'replay.py')],capture_output=True,check=True).stdout.decode();need('v60 exact CPU and original v2 HOLD' in obs,'wrong actual compatibility replay')
 z=b''.join(q.read_bytes() for q in sorted(ad.glob('evidence.tar.xz.part-*')));need(len(z)==am['archive_bytes'] and H.sha256(z).hexdigest()==am['archive_sha256'],'wrong supplemental archive bytes')
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
  nodes=t.getmembers();need(all(n.isfile() for n in nodes) and len(nodes)==len(am['members']),'wrong supplemental archive roster');rows={n.name:t.extractfile(n).read() for n in nodes}
 need(set(rows)==set(am['members']) and all(len(b)==am['members'][n]['bytes'] and H.sha256(b).hexdigest()==am['members'][n]['sha256'] for n,b in rows.items()),'wrong supplemental artifacts')
 need(l['exit_only']['actual_v60_cpu_rc']==1 and l['exit_only']['actual_v66_cpu_rc']==7 and ident(rows['probe/exit-only'])==l['exit_only']['elf'] and ident(rows['upstream/arch-hexagon-Makefile'])==l['source']['arch/hexagon/Makefile'],'wrong exact separate CPU/flag probe')
 elfmap={}
 for i in (0,1):
  mr=read(ad/f'mode{i}-receipt.json',x['mode_receipt_identities'][i]);need(mr['mode']==i and mr['exact_v60_cpu_execution']=='HOLD' and mr['actual_emulated_cpu']=='v66' and mr['source_lock']==x['lock_identity'] and mr['cases_per_provider']==225 and mr['guards']==12,'wrong compatibility denominator')
  for n,o in mr['originals'].items():
   b=rows[n];need(n not in elfmap and ident(b)==o['elf'] and b[:4]==b'\x7fELF','wrong supplemental target C ELF')
   need([struct.unpack_from('<H',b,18)[0],b[4],b[5],b[6]]==prof['actual_target_elf_identity'] and struct.unpack_from('<I',b,36)[0]==0x60 and o['rc']==(2 if n.endswith('negative') else 0),'wrong v60 compiled ELF/result')
   elfmap[n]={'identity':o['elf'],'rc':o['rc']}
 need(len(elfmap)==6,'wrong compatibility ELF denominator')
 supplemental={'profile':name,'actual_compiled_cpu':'v60','actual_emulated_cpu':'v66','exact_target_cpu_execution':'HOLD','original_v2_scope':'HOLD','physical_target_hia':'HOLD','original_elf_observations':elfmap,'cases_per_provider_across_modes':450,'overflow_no_write_per_provider':65,'guards':24,'receipt':x['receipt_identity'],'source_lock':x['lock_identity']}
 print(json.dumps({'status':'PASS_EXACT_TARGET_BEHAVIOR_JOIN_WITH_HEXAGON_EXACT_CPU_HOLD','abi_exact_remote_commit':m['abi_exact_remote_commit'],'prior_join_identity':m['prior_join_identity'],'direct_original_C_subset_targets':direct,'wire_only_targets':wire,'remaining_target_C_behavior_HOLD':held,'new_targets':out,'supplemental_hexagon_compatibility':supplemental,'unchanged_header_compiles':78,'distinct_layout_profiles':39,'physical_target_hia':'HOLD','full_rewrite_complete':False,'inventory_complete':False},indent=2,sort_keys=True))
if __name__=='__main__':main()
