#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive complete static compact-ext2 current103 runs without owner execution."""
from pathlib import Path
import argparse,hashlib,io,json,lzma,stat,tarfile
ROOT=Path(__file__).resolve().parents[1]
SOURCES=('tests/ext2_readonly_compact_current103_v1_support.py',
 'compatibility/ext2-readonly-compact-current103-v1-abi.json',
 'tools/ext2_readonly_compact_current103_v1.mk',
 'docs/ext2-readonly-compact-current103-v1.md',
 'tools/package_ext2_readonly_compact_current103_v1.py')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))
def read(row):
 raw=Path(row['path']).read_bytes()
 assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 return raw
def save(path,value):
 with Path(path).open('x',encoding='utf-8') as stream:stream.write(json.dumps(value,indent=2,sort_keys=True)+'\n')
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--task',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True);args=p.parse_args()
 task=args.task.resolve();output=args.output.resolve()
 assert output.is_relative_to(ROOT/'validation');output.mkdir(parents=True,exist_ok=False)
 build=task/'ext2-readonly-compact-current103-static-r1'
 replay=task/'ext2-readonly-compact-current103-verify-r1'
 acquisition=task/'ext2-readonly-compact-current103-acquisition-r1'
 report=json.loads((build/'report.json').read_bytes());verified=json.loads((replay/'report.json').read_bytes())
 assert report['status']=='LINKED_STATIC' and verified['status']=='PASS'
 assert report['inputs']['baseline']['sha256']=='7de5ae824171fd377e973f57e2962561297665d2833e06f1f3da1b139b13efd9'
 assert report['inputs']['ordinary_qualification']['sha256']=='8d8a838e7113cf78124265b81f2ed693700d063d7e15a8ce86b31b96b9d9f279'
 assert report['linked_native_objects']==103 and report['retained_native_objects']==102
 assert report['changed_native_indices']==[27] and report['compiler_calls']==4
 assert all(report[k]==0 for k in ('ordinary_owner_calls','guest_executions','physical_publication_executions','assembler_calls'))
 assert report['default_runtime_adopted'] is False and report['original_runtime_modified'] is False
 assert report['full_linux_acceptance']=='HOLD'
 assert all(verified[k]==0 for k in ('compiler_calls','native_owner_calls','guest_executions'))
 assert verified['default_runtime_adopted'] is False and verified['full_linux_acceptance']=='HOLD'
 assert verified['input']=={k:v for k,v in identity(build/'report.json').items() if k!='git_blob'}
 assert verified['static_proofs']==report['static_proofs']
 assert report['object_comparison']==report['object_comparison_after']
 for row in report['inputs'].values():read(row)
 assert report['source_inputs']==report['source_inputs_after']
 for name,row in report['source_inputs'].items():assert (build/'inputs/source'/name).read_bytes()==read(row)
 for path,digest in zip(report['inventory']['object_paths'],report['inventory']['object_sha256'],strict=True):
  assert sha(Path(path).read_bytes())==digest
 for key in ('linked','image','observer','linker'):read(report[key])
 assert report['observer_object_exact_copy'] and report['complete_boot_stack_recomputed']
 assert report['original_complete_static_gate_retained']
 boot=report['static_proofs']['boot_stack'];old=report['original_static_proofs']['boot_stack']
 assert (boot['maximum_stack_bytes'],boot['required_stack_bytes'],boot['configured_stack_bytes'])==(19984,64048,65536)
 assert (old['maximum_stack_bytes'],old['required_stack_bytes'],old['configured_stack_bytes'])==(20272,64912,65536)
 assert boot['minimum_capacity_multiple']==old['minimum_capacity_multiple']==3
 assert boot['additional_reserve_bytes']==old['additional_reserve_bytes']==4096
 assert boot['longest_path'][1]=='ext2_vfs_import'
 for name in ('build-status.json','verify-status.json'):
  status=json.loads((acquisition/name).read_bytes())
  assert status['exit_code']==0 and status['output_complete'] and not status['timed_out']
 members=[]
 for directory in (build,replay,acquisition):
  assert directory.is_dir() and not directory.is_symlink()
  for source in sorted(directory.rglob('*')):
   assert not source.is_symlink()
   if source.is_dir():continue
   assert source.is_file()
   row=identity(source);row['member']=str(source.relative_to(task));row['mode']=stat.S_IMODE(source.stat().st_mode)
   members.append(row)
 for name in SOURCES:
  source=ROOT/name;row=identity(source);row['member']='published-source/'+name
  row['mode']=stat.S_IMODE(source.stat().st_mode);members.append(row)
 assert members and len({r['member'] for r in members})==len(members)
 members.sort(key=lambda r:(Path(r['member']).name,r['sha256'],r['member']))
 manifest=dict(schema='heptakernel.ext2-readonly-compact-current103-archive-manifest.v1',
  members=members,regular_members=len(members),uncompressed_bytes=sum(r['bytes'] for r in members),
  complete_new_build_and_verification_directories=True,no_links=True,
  guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
 save(output/'archive-manifest.json',manifest)
 work=task/'ext2-readonly-compact-current103-package-r1';work.mkdir(exist_ok=False)
 archive=work/'archive.tar.xz'
 with lzma.open(archive,'wb',format=lzma.FORMAT_XZ,preset=9) as compressed:
  with tarfile.open(fileobj=compressed,mode='w|',format=tarfile.PAX_FORMAT) as tar:
   for row in members:
    raw=read(row);info=tarfile.TarInfo(row['member']);info.size=len(raw)
    info.mode=row['mode'];info.mtime=0;info.uid=info.gid=0;info.uname=info.gname=''
    tar.addfile(info,io.BytesIO(raw))
 seen=[]
 with tarfile.open(archive,'r:xz') as tar:
  expected={r['member']:r for r in members}
  for entry in tar:
   assert entry.isreg() and entry.name in expected
   row=expected[entry.name];raw=tar.extractfile(entry).read()
   assert entry.size==len(raw)==row['bytes'] and entry.mode==row['mode']
   assert sha(raw)==row['sha256'] and raw==Path(row['path']).read_bytes()
   seen.append(entry.name)
 assert len(seen)==len(set(seen))==len(members)
 parts=[]
 with archive.open('rb') as stream:
  index=0
  while True:
   raw=stream.read(8*1024*1024)
   if not raw:break
   path=output/('archive.tar.xz.part'+str(index).zfill(4))
   with path.open('xb') as target:target.write(raw)
   parts.append(identity(path));index+=1
 assert b''.join(read(r) for r in parts)==archive.read_bytes()
 archive_record=dict(schema='heptakernel.ext2-readonly-compact-current103-archive.v1',
  archive=identity(archive),parts=parts,manifest=identity(output/'archive-manifest.json'),
  regular_members=len(members),uncompressed_bytes=manifest['uncompressed_bytes'],
  full_member_bytes_compared_with_original=True,part_reassembly_equal=True)
 save(output/'archive.json',archive_record)
 reports={}
 for source,name in ((build/'report.json','static-report.json.xz'),(replay/'report.json','verification-report.json.xz')):
  raw=source.read_bytes();path=output/name
  with path.open('xb') as target:target.write(lzma.compress(raw,preset=9))
  assert lzma.decompress(path.read_bytes())==raw
  reports[name]=dict(original=identity(source),compressed=identity(path),full_decompression_equal=True)
 dependencies=dict(frozen_current103=report['inputs']['baseline'],
  qualified_ordinary_ext2=report['inputs']['ordinary_qualification'],
  ordinary_capsule=identity(ROOT/'validation/ext2-readonly-compact-native-20261228-r1/archive.json'),
  qualified_toolchains_and_host_tools=report['tools'])
 summary=dict(schema='heptakernel.ext2-readonly-compact-current103-qualification.v1',
  status='LINKED_STATIC',reports=reports,build_compiler_calls=4,build_native_owner_calls=0,build_guest_calls=0,
  verification_compiler_calls=0,verification_native_owner_calls=0,verification_guest_calls=0,
  linked_native_objects=103,retained_native_objects=102,changed_native_indices=[27],
  original_native_parser_rebuild_exact=True,qualified_compact_machine_text_exact=True,
  original_complete_observer_retained=True,all_174_native_relocations_bound=True,
  all_profile_metadata_bytes_unchanged=True,original_stack_gates_and_capacity_policy_retained=True,
  original_boot_peak=20272,candidate_boot_peak=19984,original_boot_required=64912,candidate_boot_required=64048,
  boot_capacity=65536,peak_reduction=288,policy_budget_reduction=864,
  original_policy_budget_slack=624,candidate_policy_budget_slack=1488,
  original_peak_headroom_under_policy=208,candidate_peak_headroom_under_policy=496,
  next_boot_critical_provider='ext2_vfs_import',complete_static_proof_keys=sorted(report['static_proofs']),
  original_build_gate=report['original_gate'],verification_original_gate=verified['original_gate'],
  external_replay_dependencies=dependencies,new_run_bytes_self_contained=True,
  full_dependency_environment_self_contained=False,archived_regular_members=len(members),
  archived_bytes=manifest['uncompressed_bytes'],archive_bytes=archive_record['archive']['bytes'],
  archive_parts=len(parts),default_runtime_adopted=False,original_runtime_modified=False,full_linux_acceptance='HOLD')
 save(output/'qualification.json',summary)
 readme=f"""# Compact ext2 in complete current103: static evidence

This records a separate 103-object candidate and its public static verifier. Only object index 27, native_disk_exec_parser, changes. Both public-name adaptations are compiled twice. The original object equals the frozen slot, the compact object has the qualified ordinary machine text, and all other 102 complete native object bytes and their order remain identical.

The original current103 verification entry passes before composition and during saved verification. All 174 native relocations, every allocated observer byte and relocation, all final profile metadata bytes, provider interfaces, normal returns and the original complete boot/callback stack gates are checked. The original observer, linker template, metadata selectors, stack policy, frozen images and original sources remain preserved.

## Actual complete boot result

| Measurement | Frozen current103 | Compact candidate |
| --- | ---: | ---: |
| Actual synchronous peak | 20,272 | 19,984 |
| Required bytes under unchanged 3x + 4,096 policy | 64,912 | 64,048 |
| Reservation | 65,536 | 65,536 |
| Policy-budget slack | 624 | 1,488 |
| Actual peak headroom under policy | 208 | 496 |

The longest path now begins through ext2_vfs_import. The standalone parser's 2,688-byte reduction does not equal the complete boot reduction: the full graph improves by 288 peak bytes as the bottleneck changes.

Build: 4 ordinary compiler invocations; zero owner, guest or assembler calls. Saved verification: zero compiler, owner or guest calls; it reads immutable bytes, runs the original verification entry and recomputes original static analyses.

## Retained bytes and dependencies

The archive contains every file from the new build, verification and acquisition directories plus all five source files: {len(members):,} regular members / {manifest['uncompressed_bytes']:,} bytes. Every archived member was reread and compared completely with its original. All parts reassemble exactly. Complete reports are inside the archive and separately provided as lossless JSON.xz files; each decompression is compared with the original complete report.

This is a dependency-bearing evidence layer. Restore the frozen current103 evidence, the compact ordinary evidence and qualified toolchains/host tools at their recorded locations before invoking the public verifier. Exact report hashes and identities are in qualification.json; no original gate is skipped. The new complete source snapshots, 103 object snapshots, original observer, linked images, compiler inputs and outputs, command receipts, original gate receipts and new static proofs are contained here.

## Public verification

~~~sh
make -f tools/ext2_readonly_compact_current103_v1.mk verify-ext2-readonly-compact-current103-v1 \\
  EXT2_COMPACT_CURRENT103_SAVED_REPORT=/path/to/ext2-readonly-compact-current103-static-r1/report.json \\
  EXT2_COMPACT_CURRENT103_REPLAY_OUTPUT=/path/to/fresh-verification
~~~

Original static-proof assumptions and limitations remain in force. No QEMU, new guest entry, physical page publication, execution terminal or default runtime adoption is performed. Full Linux acceptance remains HOLD.
"""
 with (output/'README.md').open('x',encoding='utf-8') as stream:stream.write(readme)
 files=[]
 for name in SOURCES:
  row=identity(ROOT/name);row['path']=name;files.append(row)
 for path in sorted(output.iterdir()):
  assert path.is_file()
  row=identity(path);row['path']=str(path.relative_to(ROOT));files.append(row)
 inventory=dict(schema='heptakernel.ext2-readonly-compact-current103-publication.v1',
  files=files,archive_members=len(members),archive_bytes=archive_record['archive']['bytes'],
  full_archive_replay_pass=True,source_commit_not_created=True)
 final=task/'ext2-readonly-compact-current103-publication-inventory-r1.json';save(final,inventory)
 print(json.dumps({'status':'PACKAGED','inventory':identity(final),'files':len(files),
  'archive_members':len(members),'archive_bytes':archive_record['archive']['bytes'],
  'uncompressed_bytes':manifest['uncompressed_bytes']},sort_keys=True))
if __name__=='__main__':main()
