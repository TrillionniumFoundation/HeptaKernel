#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend prior target partition with N32 BE actual wire-only, S390 raw and true ELF rejections."""
import argparse,hashlib as H,io,json,pathlib as P,struct,subprocess as S,sys,tarfile
from verify_statfs_behavior_target_join_v1 import ROOT,BASE,ident,need,read
V='validation/linux-uapi-statfs-behavior-target-join-v6-20261224'
OLD='validation/linux-uapi-statfs-behavior-target-join-v5-20261224/receipt.json'
def archive(ad,x):
 am=read(ad/'manifest.json',x['archive_manifest_identity']);z=b''.join(p.read_bytes() for p in sorted(ad.glob('evidence.tar.xz.part-*')));need(len(z)==am['archive_bytes'] and H.sha256(z).hexdigest()==am['archive_sha256'],'wrong archive')
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:
  n=t.getmembers();need(all(x.isfile() for x in n) and len(n)==len(am['members']),'wrong archive roster');rows={q.name:t.extractfile(q).read() for q in n}
 need(set(rows)==set(am['members']) and all(len(b)==am['members'][n]['bytes'] and H.sha256(b).hexdigest()==am['members'][n]['sha256'] for n,b in rows.items()),'wrong archive payload')
 return rows
def elf(b,prof):
 need(b[:4]==b'\x7fELF','not ELF');return [struct.unpack_from('<H' if b[5]==1 else '>H',b,18)[0],b[4],b[5],b[6]]==prof['actual_target_elf_identity']
def main():
 p=argparse.ArgumentParser();p.add_argument('--abi-root',type=P.Path,required=True);p.add_argument('--manifest',type=P.Path,default=ROOT/'compatibility/linux-uapi-statfs-behavior-target-join-v6.json');a=p.parse_args();m=json.loads(a.manifest.read_text())
 prior=read(ROOT/OLD,m['prior_join_identity']);obs=S.run([sys.executable,str(ROOT/'tools/verify_statfs_behavior_target_join_v5.py'),'--abi-root',str(a.abi_root.resolve())],capture_output=True,check=True).stdout;need(ident(obs)==m['prior_join_identity'],'prior join differs')
 base=read(ROOT/BASE,m['base_report_identity']);hold=set(prior['remaining_target_C_behavior_HOLD']);direct=prior['direct_original_C_subset_targets'];wire=prior['wire_only_targets']
 # N32 BE user-record decoding is structurally separate from actual kernel C.
 x=m['n32be_wire'];l=read(a.abi_root/x['lock_path'],x['lock_identity']);r=read(a.abi_root/x['receipt_path'],x['receipt_identity']);prof=base['profiles']['mips_n32_be'];need('mips_n32_be' in hold and l['linux_commit']==base['linux_commit'] and l['mips_gcc']['sha256']==prof['compiler_sha256'] and r['source_lock_sha256']==x['lock_identity']['sha256'],'wrong N32 target/source')
 need(r['status']=='PASS_ACTUAL_N32_BE_USER_WIRE_ONLY' and r['actual_n32_user_wire_rows']==791 and r['previous_n64be_overflow_excluded']==555 and r['not_actual_n32_kernel_or_syscall'] and r['physical_n32be_hia']=='HOLD','wrong N32 wire scope')
 ad=a.abi_root/x['archive_directory'];rows=archive(ad,x);need(ident((ad/'receipt.json').read_bytes())==x['receipt_identity'],'wrong N32 archive receipt');S.run([sys.executable,str(ad/'replay.py')],capture_output=True,check=True)
 ne={}
 for i,c in ((0,384),(1,407)):
  s=read(ad/f'mode{i}-receipt.json',x['mode_receipt_identities'][i]);need(s['mode']==i and s['actual_target_wire_success_rows']==c and s['source_lock']==x['lock_identity'],'wrong N32 mode scope')
  for n,o in s['originals'].items():
   nn=f'mode{i}/'+n;b=rows[nn];need(ident(b)==o['elf'] and elf(b,prof) and struct.unpack_from('>I',b,36)[0]&0x20 and o['rc']==(2 if n.endswith('negative') else 0),'wrong N32 BE ELF/result')
   ne[nn]={'identity':o['elf'],'rc':o['rc']}
 need(len(ne)==6,'wrong N32 original artifact count')
 hold.remove('mips_n32_be');wire=sorted(set(wire)|{'mips_n32_be'})
 # S390 already counted direct; new raw input contract is supplemental only.
 x=m['s390x_raw'];l=read(a.abi_root/x['lock_path'],x['lock_identity']);r=read(a.abi_root/x['receipt_path'],x['receipt_identity']);prof=base['profiles']['s390'];need('s390' in direct and l['linux_commit']==base['linux_commit'] and l['s390_gcc']['sha256']==prof['compiler_sha256'] and r['source_lock']==x['lock_identity'],'wrong raw S390 target')
 need(r['status']=='PASS' and r['cases_per_provider']==673 and r['original_c_modes_per_row']==2 and r['old_adapted_le_agrees']==673 and r['old_direct_be_differences']==600 and r['physical_s390x_be_hia']=='HOLD','wrong raw S390 scope')
 ad=a.abi_root/x['archive_directory'];rows=archive(ad,x);need(ident((ad/'receipt.json').read_bytes())==x['receipt_identity'],'wrong S390 archive receipt');S.run([sys.executable,str(ad/'replay.py')],capture_output=True,check=True)
 se={}
 for n,o in r['originals'].items():
  b=rows[n];need(ident(b)==o['elf'] and elf(b,prof) and o['rc']==(2 if n.endswith('negative') else 0),'wrong raw S390 original C target')
  se[n]={'identity':o['elf'],'rc':o['rc']}
 need(len(se)==3,'wrong S390 ELF denominator')
 # True target ELF compatibility failures stay HOLD; no substitute arch.
 z=(ROOT/V/'negative-target-probes.tar.xz').read_bytes();need(ident(z)==m['negative_target_archive'],'wrong negative archive')
 with tarfile.open(fileobj=io.BytesIO(z),mode='r:xz') as t:rows={n.name:t.extractfile(n).read() for n in t.getmembers() if n.isfile()}
 need({n:ident(b) for n,b in rows.items()}==m['negative_target_members'],'wrong negative artifacts')
 for target,o in m['negative_target_probes'].items():
  need(target in hold and o['compiler_identity']['sha256']==base['profiles'][target]['compiler_sha256'],'wrong negative target compiler')
  b=rows[target+'/exit-only'];need(ident(b)==o['elf_identity'] and elf(b,base['profiles'][target]) and rows[target+'/compile.exit'].strip()==b'0' and rows[target+'/execute.exit'].strip()==b'255' and b'Invalid ELF image for this architecture' in rows[target+'/execute.stderr'],'wrong target refusal')
 need(set(m['negative_target_probes'])=={'parisc64','powerpc32_le'} and (len(direct),len(wire),len(hold))==(24,2,13),'wrong final partition')
 print(json.dumps({'status':'PASS_EXACT_WIRE_AND_RAW_SUPPLEMENTAL_JOIN_WITH_REAL_TARGET_HOLDS','prior_join_identity':m['prior_join_identity'],'abi_exact_remote_commit':m['abi_exact_remote_commit'],'direct_original_C_subset_targets':direct,'wire_only_targets':wire,'remaining_target_C_behavior_HOLD':sorted(hold),'supplemental_N32_BE':{'user_wire_rows':791,'excluded_prior_N64BE_overflow':555,'true_ELF_observations':ne,'not_kernel_C':True},'supplemental_S390_raw':{'cases':673,'original_c_modes_per_row':2,'old_normalized_adapted_agrees':673,'old_direct_BE_differences':600,'true_ELF_observations':se},'negative_target_probes':m['negative_target_probes'],'physical_target_hia':'HOLD','full_rewrite_complete':False,'inventory_complete':False},sort_keys=True,indent=2))
if __name__=='__main__':main()
