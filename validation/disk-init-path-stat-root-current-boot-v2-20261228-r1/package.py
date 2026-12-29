#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze the original current103 boot failure and complete typed v2 controls."""
from pathlib import Path
import hashlib,io,json,tarfile
TASK=Path("/home/qq/heptakernel-b6dee9659703");ROOT=TASK/'repo'
RUN=TASK/'path-stat-root-current103-r1'
OUT=TASK/'path-stat-root-current103-boot-v2-r1'
OLD=RUN/'boot-controls'
CAP=ROOT/'validation/disk-init-path-stat-root-current-boot-v2-20261228-r1'
SOURCES=json.loads("[\"docs/disk-init-path-stat-root-current-boot-stack-v2.md\",\"tests/test_disk_init_path_stat_root_current_boot_stack_v2.py\",\"tests/test_disk_init_path_stat_root_current_boot_stack_v2_support.py\",\"tools/author_disk_init_path_stat_root_current_boot_stack_v2.py\",\"tools/disk_init_path_stat_root_current_boot_stack_v2.mk\"]")
def require(ok,message):
 if not ok:raise ValueError(message)
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def json_read(path):return json.loads(Path(path).read_bytes())
def write(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def check_receipt(row):
 actual=identity(row['path'])
 require(all(actual[k]==row[k] for k in ('path','bytes','sha256')),'Receipt differs: '+row['path'])
 return actual
acquire=json_read(OUT/'report.json');cohort=json_read(OUT/'cohort/report.json')
child=json_read(OUT/'cohort/controls/report.json')
old=json_read(OLD/'report.json');old_child=json_read(OLD/'controls/report.json')
replay=json.loads((OUT/'logs/public-replay.stdout').read_bytes().splitlines()[-1])
require(acquire['status']==cohort['status']==child['status']==replay['status']=='PASS','Incomplete v2 qualification')
require(old['status']=='FAIL' and old_child['status']=='PASS','Original failure history differs')
require(old['error']=="ValueError('Expected a JSON report object')",'Original failure reason differs')
require([r['name'] for r in acquire['stages']]==['derive','public-source','public-build','public-replay'] and
 all(r['status']=='PASS' and r['exit_code']==0 for r in acquire['stages']),'Public entry stages differ')
require(cohort['original_rejection_controls']==48 and cohort['assembler_invocations']==42,'Cohort counts differ')
require(len(child['positive_controls'])==5 and child['rejection_controls']==48,'Original positive/refusal counts differ')
require(len(child['assembled_rejection_controls'])+5==42 and
 len(child['assembled_rejection_controls'])+len(child['changed_image_controls'])==48,'Original static cohort partition differs')
require(replay['replayed_original_positives']==5 and replay['replayed_original_refusals']==48 and
 replay['assembler_invocations']==42 and replay['original_cohort_reexecuted'] is True and
 replay['complete_artifact_comparison'] is True and replay['saved_outputs_unchanged'] is True,'Incomplete replay')
for data in (cohort,replay):
 for key in ('hia_compiler_invocations','native_owner_calls','guest_executions','altered_image_executions'):
  require(data[key]==0,'Unexpected execution: '+key)
 require(data['runtime_qualified'] is False and data['full_linux_acceptance']=='HOLD','Unexpected qualification')
require(cohort['default_runtime_integrated'] is False,'Unexpected default adoption')
require(child['maximum_stack_bytes']==20272 and child['required_stack_bytes']==64912 and
 child['required_stack_bytes']==3*child['maximum_stack_bytes']+4096 and child['evaluated_stack_bytes']==65536,
 'Original boot stack policy differs')
for key in ('image_report','transport_report','child_report','artifact_manifest','canonical_manifest','observer_view'):
 check_receipt(cohort[key])
for row in cohort['source_inputs'].values():check_receipt(row)
for row in json_read(cohort['artifact_manifest']['path']).values():check_receipt(row)
require(replay['report']==identity(OUT/'cohort/report.json'),'Replay input receipt differs')
for row in acquire['stages']:
 for stream in ('stdout','stderr'):check_receipt(row[stream])
CAP.mkdir(parents=True,exist_ok=False)
entries={}
def add_file(source,name):
 source=Path(source).resolve()
 require(source.is_file() and not source.is_symlink(),'Invalid capsule source')
 require(name not in entries and not Path(name).is_absolute() and '..' not in Path(name).parts,'Unsafe duplicate archive member')
 entries[name]=source
def add_tree(source,prefix):
 source=Path(source).resolve()
 for path in sorted(source.rglob('*')):
  require(not path.is_symlink(),'Symlink in capsule input')
  if path.is_file():add_file(path,prefix+'/'+str(path.relative_to(source)))
  else:require(path.is_dir(),'Unsupported capsule input')
add_tree(OUT,'v2-run')
add_tree(OLD,'original-v1-failure')
add_tree(TASK/'path-stat-root-current103-boot-v2-source-r1','original-consumer-snapshot')
for suffix in ('stdout','stderr'):add_file(RUN/'logs'/('boot-controls.'+suffix),'original-driver-logs/boot-controls.'+suffix)
for name in SOURCES:add_file(ROOT/name,'source/'+name)
add_file(TASK/'path-stat-root-current103-boot-v2-acquire-r1.py','drivers/acquire.py')
add_file(__file__,'drivers/package.py')
static_capsule=ROOT/'validation/disk-init-path-stat-root-current103-native-static-20261228-r1'
for name in ('summary.json','receipt.json','archive-parts.json'):
 add_file(static_capsule/name,'prerequisite-static-capsule/'+name)
rows=[]
for name,path in sorted(entries.items()):
 row=identity(path);rows.append(dict(member=name,source=row['path'],bytes=row['bytes'],sha256=row['sha256']))
manifest=dict(schema='heptakernel.current103-boot-v2-capsule-members.v1',status='PASS',
 members=rows,member_count=len(rows),uncompressed_bytes=sum(r['bytes'] for r in rows))
write(CAP/'manifest.json',manifest)
archive=CAP/'current103-boot-v2.tar.xz'
with tarfile.open(archive,'w:xz',format=tarfile.PAX_FORMAT,preset=6) as tar:
 for row in rows:
  raw=Path(row['source']).read_bytes()
  require(len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'Source changed during packing')
  info=tarfile.TarInfo(row['member']);info.size=len(raw);info.mode=0o644;info.mtime=0;info.uid=info.gid=0
  tar.addfile(info,io.BytesIO(raw))
checked=0
with tarfile.open(archive,'r:xz') as tar:
 members=tar.getmembers();require(len(members)==len(rows),'Archive member count differs')
 for member,row in zip(members,rows):
  require(member.name==row['member'] and member.isfile() and member.size==row['bytes'],'Archive member metadata differs')
  raw=tar.extractfile(member).read();source=Path(row['source']).read_bytes()
  require(raw==source and hashlib.sha256(raw).hexdigest()==row['sha256'],'Complete member readback differs')
  checked+=1
raw=archive.read_bytes();archive_receipt=identity(archive);parts=[]
for i,start in enumerate(range(0,len(raw),8*1024*1024)):
 p=CAP/(archive.name+'.part'+str(i).zfill(3));p.write_bytes(raw[start:start+8*1024*1024])
 parts.append(dict(name=p.name,**identity(p)))
require(b''.join(Path(p['path']).read_bytes() for p in parts)==raw,'Archive part reassembly differs')
write(CAP/'archive-parts.json',dict(schema='heptakernel.archive-parts.v1',archive=archive_receipt,
 member_count=len(rows),uncompressed_bytes=manifest['uncompressed_bytes'],parts=parts,
 reassembled_identical=True))
source_receipts={name:identity(ROOT/name) for name in SOURCES}
summary=dict(schema='heptakernel.current103-boot-v2-qualified-static-controls.v1',status='PASS',
 acquisition=identity(OUT/'report.json'),cohort=identity(OUT/'cohort/report.json'),
 original_child=identity(OUT/'cohort/controls/report.json'),saved_replay=replay,
 original_failure=identity(OLD/'report.json'),original_failure_child=identity(OLD/'controls/report.json'),
 original_failure_status='FAIL',original_failure_child_status='PASS',
 image_report=cohort['image_report'],transport_report=cohort['transport_report'],
 source_files=source_receipts,source_regressions=1,
 positives_per_complete_cohort=5,refusals_per_complete_cohort=48,
 assembler_invocations_per_complete_cohort=42,successful_build_and_replay_cohorts=2,
 maximum_stack_bytes=20272,required_stack_bytes=64912,configured_stack_bytes=65536,
 minimum_capacity_multiple=3,additional_reserve_bytes=4096,
 policy_budget_slack_bytes=624,maximum_peak_allowed_by_policy=20480,actual_peak_headroom_under_policy_bytes=208,
 actual_peak_unused_stack_bytes=45264,
 hia_compiler_invocations=0,native_owner_calls=0,guest_executions=0,altered_image_executions=0,
 runtime_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD',
 archive=archive_receipt,archive_parts=parts,manifest=identity(CAP/'manifest.json'),
 archive_members_compared_byte_for_byte=checked,
 external_prerequisites=['frozen runtime101-r1 native/baseline closure','qualified 13-profile toolchains-v2',
 'completed current103 image and transport artifacts from native/static capsule'],
 independently_relocatable=False,
 public_build_entry='tools/disk_init_path_stat_root_current_boot_stack_v2.mk',
 replay_command=['/usr/bin/make','-f','tools/disk_init_path_stat_root_current_boot_stack_v2.mk',
 'verify-disk-init-path-stat-root-current-boot-stack-v2',
 'PATH_STAT_ROOT_BOOT_V2_SAVED_REPORT='+str(OUT/'cohort/report.json')])
write(CAP/'summary.json',summary);write(CAP/'replay.json',replay)
write(CAP/'previous-failure.json',dict(wrapper=identity(OLD/'report.json'),child=identity(OLD/'controls/report.json'),
 error=old['error'],wrapper_status='FAIL',child_status='PASS',completed_assembler_commands=42,
 original_rejection_controls=48,complete_original_artifacts_in_archive=True))
(CAP/'acquire.py').write_bytes((TASK/'path-stat-root-current103-boot-v2-acquire-r1.py').read_bytes())
(CAP/'package.py').write_bytes(Path(__file__).read_bytes())
readme=f"""# Current103 boot control argv-array repair and complete replay

This capsule records the unchanged original wrapper failure, the corrected
versioned public entry, and a complete successful fresh-cohort saved replay.
The original child already passed its 5 positives and 48 refusals. Its parent
then rejected a real assembler command JSON array with an object-only reader.
The original FAIL report and all child artifacts are preserved byte for byte.

The new consumer derives the complete pinned original source with nine
reversible replacements. Only assembler command artifacts use the five-string
argv reader. Ordinary reports retain the original object-only decoder.
Duplicate keys and nonfinite values remain errors. The original command
semantics, 42 assembler invocations, complete image/transport prerequisites,
all object and text bindings, and the complete artifact comparison remain.

The public source regression, full build, and saved replay all passed.
Each successful full cohort ran 5 positives, 48 refusals, and 42 assembler
commands. The successful build and replay are separate cohort executions.
The earlier failed parent also completed the original 42 assembler commands;
it is retained as failure evidence and is not relabeled as a successful v2 run.

## Reproduction

From the original repository working tree:

    make -f tools/disk_init_path_stat_root_current_boot_stack_v2.mk \\
      test-disk-init-path-stat-root-current-boot-stack-v2-source

    make -f tools/disk_init_path_stat_root_current_boot_stack_v2.mk \\
      verify-disk-init-path-stat-root-current-boot-stack-v2 \\
      PATH_STAT_ROOT_BOOT_V2_SAVED_REPORT={OUT/'cohort/report.json'}

The source, full control, and replay entry are documented in
docs/disk-init-path-stat-root-current-boot-stack-v2.md. The archive includes all
completed run and original failure files, both source snapshots, the executed
acquisition and packaging scripts, and the static prerequisite capsule
receipts. Reassemble the listed part files before reading the tar.xz archive.
All {len(rows)} members ({manifest['uncompressed_bytes']} uncompressed bytes)
were compared byte for byte with the original files after compression.

Original gates use exact absolute paths and external frozen input trees.
The runtime101 native/baseline closure, qualified 13 compiler profiles, and the
published current103 image/transport capsule remain required. This capsule is
not independently relocatable and does not replace those original gates.

## Stack and scope

The actual boot peak is 20,272 bytes. The unchanged 3x+4,096 policy requires
64,912 of 65,536 reserved bytes. The policy budget has 624 bytes remaining;
the greatest admitted peak is 20,480, or 208 bytes above this measured peak.
The raw reservation minus actual peak is 45,264 bytes.

There were zero HIA compiler calls, native owner calls, guest executions, or
altered-image executions in this control work. Runtime qualification and
default integration remain false. Full Linux acceptance remains HOLD.
"""
(CAP/'README.md').write_text(readme)
write(CAP/'receipt.json',dict(schema='heptakernel.current103-boot-v2-capsule-receipt.v1',status='PASS',
 archive=archive_receipt,manifest=identity(CAP/'manifest.json'),summary=identity(CAP/'summary.json'),
 member_count=checked,uncompressed_bytes=manifest['uncompressed_bytes'],
 all_members_equal_original_bytes=True,part_reassembly_identical=True,
 original_failure_preserved=True,original_sources_and_gate_policy_unchanged=True,
 guest_executions=0,native_owner_calls=0,default_runtime_integrated=False,full_linux_acceptance='HOLD'))
publication=[]
paths=[ROOT/name for name in SOURCES]+[p for p in CAP.iterdir() if p.is_file() and p!=archive]
for p in sorted(paths):
 raw=p.read_bytes();row=identity(p)
 publication.append(dict(path=str(p.relative_to(ROOT)),bytes=len(raw),sha256=row['sha256'],
 expected_git_blob_sha=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()))
inventory=TASK/'path-stat-root-current-boot-v2-publication-r1.json';write(inventory,publication)
print(json.dumps(dict(status='PASS',capsule=str(CAP),archive=archive_receipt,parts=len(parts),
 members=len(rows),uncompressed_bytes=manifest['uncompressed_bytes'],
 publication_files=len(publication),inventory=identity(inventory)),sort_keys=True),flush=True)
