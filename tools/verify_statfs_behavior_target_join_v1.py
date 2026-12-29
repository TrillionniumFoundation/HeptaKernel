#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join already collected actual target C receipts to exact public header inventory."""
import argparse,hashlib as H,io,json,pathlib as P,struct,tarfile
ROOT=P.Path(__file__).resolve().parents[1]
BASE='validation/linux-uapi-statfs-layout-target-inventory-20261224/report.json'
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def need(x,msg):
 if not x:raise ValueError(msg)
def read(path,expected):
 b=path.read_bytes();need(ident(b)==expected,'wrong exact identity: '+path.name);return json.loads(b)
def main():
 p=argparse.ArgumentParser();p.add_argument('--abi-root',type=P.Path,required=True);p.add_argument('--manifest',type=P.Path,default=ROOT/'compatibility/linux-uapi-statfs-behavior-target-join-v1.json');a=p.parse_args();m=json.loads(a.manifest.read_text())
 base=read(ROOT/BASE,m['base_report_identity']);need(base['actual_target_layout_profiles']==39 and base['prior_direct_subset_target_count']==8 and base['prior_wire_only_target_count']==1 and base['remaining_target_C_behavior_HOLD']==30,'unexpected original 39 scope')
 out={};new=set()
 for x in m['new_targets']:
  target=x['profile'];need(target not in new and target in base['profiles'] and target not in base['prior_direct_original_target_C_subset_witnesses'] and target not in base['prior_only_n32_user_wire_witness'],'duplicate or wrong target')
  new.add(target);prof=base['profiles'][target];v=prof['values'];need([v[k] for k in ('statfs_size','statfs64_size','statfs64_alignment','statfs_f_bsize_signed','statfs64_f_spare_offset')]==x['declared_layout'],'wrong public layout')
  l=read(a.abi_root/x['lock_path'],x['lock_identity']);r=read(a.abi_root/x['receipt_path'],x['receipt_identity'])
  need(l['linux_commit']==base['linux_commit'] and l['original_export_statfs_layout_report_sha256']==m['base_report_identity']['sha256'] and l[x['gcc_key']]['sha256']==prof['compiler_sha256'] and r['source_lock']==x['lock_identity'],'wrong pinned source/compiler')
  need(r['status']=='PASS' and r['cases_per_provider']==1346 and r['overflow_no_write_per_provider']==289 and r['guards']==24 and r[x['physical_key']]=='HOLD','wrong bounded behavior receipt')
  ad=a.abi_root/x['archive_directory'];am=read(ad/'manifest.json',x['archive_manifest_identity']);need(ident((ad/'receipt.json').read_bytes())==x['receipt_identity'],'wrong archive receipt')
  archive=b''.join(q.read_bytes() for q in sorted(ad.glob('evidence.tar.xz.part-*')));need(len(archive)==am['archive_bytes'] and H.sha256(archive).hexdigest()==am['archive_sha256'],'wrong archive bytes')
  with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
   nodes=t.getmembers();need(all(n.isfile() for n in nodes) and len(nodes)==len(am['members']),'wrong member roster');rows={n.name:t.extractfile(n).read() for n in nodes}
  need(set(rows)==set(am['members']) and all(len(b)==am['members'][n]['bytes'] and H.sha256(b).hexdigest()==am['members'][n]['sha256'] for n,b in rows.items()),'wrong archive members')
  elfmap={}
  for name,o in r['originals'].items():
   b=rows[name];need(ident(b)==o['elf'] and b[:4]==b'\x7fELF','wrong original C ELF')
   cls,endian=b[4],b[5];machine=struct.unpack_from('<H' if endian==1 else '>H',b,18)[0]
   need([machine,cls,endian,b[6]]==prof['actual_target_elf_identity'],'wrong actual target ELF profile')
   need(o['rc']==(2 if name.endswith('negative') else 0),'wrong original executable result')
   elfmap[name]={'identity':o['elf'],'rc':o['rc']}
  need(len(elfmap)==x['actual_executables'],'wrong original executable denominator')
  out[target]={'physical_target_hia':'HOLD','covered_public_types':['statfs','statfs64'],'compat_statfs64_behavior':'HOLD','public_layout_witness':x['declared_layout'],'cases_per_provider':1346,'overflow_no_write_per_provider':289,'guards':24,'original_elf_observations':elfmap,'exact_receipt':x['receipt_identity'],'exact_source_lock':x['lock_identity'],'archive_manifest':x['archive_manifest_identity'],'transcript_sha256':r['transcript_sha256']}
 need(len(new)==4,'wrong new target denominator')
 direct=sorted(set(base['prior_direct_original_target_C_subset_witnesses'])|new);wire=sorted(base['prior_only_n32_user_wire_witness']);held=sorted(set(base['profiles'])-set(direct)-set(wire));need((len(direct),len(wire),len(held))==(12,1,26),'wrong final partition')
 print(json.dumps({'status':'PASS_EXACT_HEADER_BEHAVIOR_JOIN_NOT_FULL_ABI','base_report_identity':m['base_report_identity'],'abi_exact_remote_commit':m['abi_exact_remote_commit'],'unchanged_header_compiles':78,'distinct_layout_profiles':39,'direct_original_C_subset_targets':direct,'wire_only_targets':wire,'remaining_target_C_behavior_HOLD':held,'new_targets':out,'actual_kernel_syscalls':False,'physical_hia_target_behavior':'HOLD','inventory_complete':False,'full_rewrite_complete':False},indent=2,sort_keys=True))
if __name__=='__main__':main()
