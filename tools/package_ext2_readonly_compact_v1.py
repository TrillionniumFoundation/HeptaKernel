#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain complete ordinary compact-ext2 runs and verify every archived byte."""
from pathlib import Path
import argparse,hashlib,io,json,lzma,tarfile
ROOT=Path(__file__).resolve().parents[1]
SOURCES=('src/ext2_readonly_compact_v1.hepta','tools/author_ext2_readonly_compact_v1.py',
 'compatibility/ext2-readonly-compact-v1-abi.json','tests/test_ext2_readonly_compact_v1.py',
 'tools/ext2_readonly_compact_v1.mk','docs/ext2-readonly-compact-v1.md',
 'tools/package_ext2_readonly_compact_v1.py')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def write_json(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--task',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 task=a.task.resolve();output=a.output.resolve();output.mkdir(parents=True,exist_ok=False)
 assert output.is_relative_to(ROOT/'validation')
 native=task/'ext2-readonly-compact-native-r4';saved=task/'ext2-readonly-compact-replay-r1'
 nr=json.loads((native/'report.json').read_bytes());rr=json.loads((saved/'report.json').read_bytes())
 assert nr['status']==rr['status']=='PASS' and nr['paired_records']==rr['paired_records']==469
 assert nr['actual_native_calls']==952 and nr['native_calls_per_implementation']==476
 assert nr['compiler_calls']==4 and nr['guard_comparison']['cases']==7
 assert nr['totals']==dict(calls=469,output_bytes=380680,size_feature_calls=6,stat_bytes=2256)
 assert (rr['compiler_calls'],rr['native_calls'],rr['guest_calls'])==(0,0,0)
 assert rr['raw_artifacts_verified']==len(nr['artifacts'])==718
 assert (nr['default_runtime_adopted'],nr['guest_calls'],nr['full_linux_acceptance'])==(False,0,'HOLD')
 for row in nr['artifacts']:
  raw=(native/row['path']).read_bytes()
  assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 for name,row in nr['sources'].items():
  raw=(native/'source-inputs'/name).read_bytes()
  assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and (ROOT/name).read_bytes()==raw
 old=(task/'ext2-readonly-compact-native-r3/native/candidate/compiler-input.hepta').read_bytes()
 new=(native/'native/candidate/compiler-input.hepta').read_bytes()
 assert old.count(b'\n\n')==3 and old.replace(b'\n\n',b'\n')==new
 assert sha(new)=='385ea078d841e639863fd028d615821f1e7f55d3427480a44ce78bc60b34d764'
 failures=[]
 for label in ('r1','r2','r3'):
  directory=task/('ext2-readonly-compact-native-'+label)
  r=json.loads((directory/'report.json').read_bytes());assert r['status']=='FAIL'
  commands=json.loads((directory/'native/candidate/compile-commands.json').read_bytes())
  assert len(commands)==1 and commands[0]['exit']==2
  assert (directory/'native/candidate/native-0.o').read_bytes()==b''
  assert (directory/'native/candidate/compile-0.stderr').read_bytes()==b''
  failures.append(dict(run=label,report=identity(directory/'report.json'),candidate_compile=commands[0]))
 diagnostic=task/'ext2-readonly-compact-compile-diagnostic-r1'
 diagnostic_report=json.loads((diagnostic/'report.json').read_bytes())
 assert [r['phase'] for r in diagnostic_report['records']]==['preflight','stat','read']
 assert all(r['exit']==2 and r['stdout_bytes']==r['stderr_bytes']==0 for r in diagnostic_report['records'])
 roots=[native,saved,diagnostic,task/'ext2-readonly-compact-acquisition-r1']
 roots += [task/('ext2-readonly-compact-native-'+x) for x in ('r1','r2','r3')]
 roots += [task/('ext2-readonly-compact-source-'+x) for x in ('r1','r2','r3','r4')]
 members=[]
 for directory in roots:
  assert directory.is_dir()
  for source in sorted(directory.rglob('*')):
   if source.is_dir():assert not source.is_symlink();continue
   assert source.is_file() and not source.is_symlink()
   row=identity(source);row['member']=str(source.relative_to(task));members.append(row)
 for name in SOURCES:
  source=ROOT/name;row=identity(source);row['member']='published-source/'+name;members.append(row)
 assert len({r['member'] for r in members})==len(members)
 members.sort(key=lambda r:(Path(r['member']).name,r['sha256'],r['member']))
 manifest=dict(schema='heptakernel.ext2-readonly-compact-archive-manifest.v1',
  members=members,regular_members=len(members),uncompressed_bytes=sum(r['bytes'] for r in members),
  no_links=True,complete_success_and_failure_runs=True,default_runtime_adopted=False,
  guest_calls=0,full_linux_acceptance='HOLD')
 write_json(output/'archive-manifest.json',manifest)
 work=task/'ext2-readonly-compact-package-r1';work.mkdir(exist_ok=False)
 archive=work/'archive.tar.xz'
 with lzma.open(archive,'wb',format=lzma.FORMAT_XZ,preset=9) as compressed:
  with tarfile.open(fileobj=compressed,mode='w|',format=tarfile.PAX_FORMAT) as stream:
   for row in members:
    raw=Path(row['path']).read_bytes()
    assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
    info=tarfile.TarInfo(row['member']);info.size=len(raw);info.mode=0o644;info.mtime=0
    info.uid=info.gid=0;info.uname=info.gname=''
    stream.addfile(info,io.BytesIO(raw))
 verified=[]
 with tarfile.open(archive,'r:xz') as stream:
  expected={row['member']:row for row in members}
  for entry in stream:
   assert entry.isreg() and entry.name in expected
   row=expected[entry.name];raw=stream.extractfile(entry).read()
   assert entry.size==row['bytes'] and len(raw)==row['bytes'] and sha(raw)==row['sha256']
   assert raw==Path(row['path']).read_bytes()
   verified.append(entry.name)
 assert len(verified)==len(set(verified))==len(members)
 parts=[]
 with archive.open('rb') as stream:
  index=0
  while True:
   raw=stream.read(8*1024*1024)
   if not raw:break
   path=output/('archive.tar.xz.part'+str(index).zfill(4));path.write_bytes(raw)
   parts.append(identity(path));index+=1
 assert b''.join(Path(r['path']).read_bytes() for r in parts)==archive.read_bytes()

 archive_record=dict(schema='heptakernel.ext2-readonly-compact-archive.v1',
  archive=identity(archive),parts=parts,manifest=identity(output/'archive-manifest.json'),
  regular_members=len(members),uncompressed_bytes=manifest['uncompressed_bytes'],
  full_member_bytes_compared_with_original=True,part_reassembly_equal=True)
 write_json(output/'archive.json',archive_record)
 for source,name in [(native/'report.json','native-report.json'),(saved/'report.json','replay-report.json')]:
  (output/name).write_bytes(source.read_bytes())
 original_peak=nr['native']['stack']['original']['exports']['f0']['with_one_call_return_bytes']
 candidate_peak=nr['native']['stack']['candidate']['exports']['f0']['with_one_call_return_bytes']
 assert (original_peak,candidate_peak)==(16080,13392)
 summary=dict(schema='heptakernel.ext2-readonly-compact-qualification.v1',status='PASS',
  native=identity(native/'report.json'),saved_replay=identity(saved/'report.json'),
  paired_records=469,guard_cases_per_implementation=7,actual_native_calls=952,
  original_corpus_case_counts_preserved=True,all_four_original_fixture_shapes=True,
  exact_original_candidate_returns_and_full_guarded_roots=True,
  exact_file_bytes_compared=nr['totals']['output_bytes']-nr['totals']['stat_bytes'],
  exact_stat_bytes_compared=nr['totals']['stat_bytes'],large_file_feature_cases=6,
  original_helper_source_suffix_unchanged=True,unchanged_helper_count=18,
  exact_original_source_inverse=True,candidate_source_sha256=sha(new),
  standalone_stack=dict(original_peak=original_peak,candidate_peak=candidate_peak,
   peak_reduction_bytes=original_peak-candidate_peak,original_required=52336,candidate_required=44272,
   reservation=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096),
  earlier_compile_refusals=failures,isolated_phase_diagnostic=identity(diagnostic/'report.json'),
  final_separator_only_delta=dict(removed_extra_LF_bytes=3,every_nonempty_line_unchanged=True,
   rejected_source_sha256=sha(old),accepted_source_sha256=sha(new)),
  raw_success_artifacts_verified=718,archive=archive_record,
  complete_runtime_boot_stack_recomputed=False,default_runtime_adopted=False,guest_calls=0,
  original_runtime_101_102_103_changed=False,full_linux_acceptance='HOLD')
 write_json(output/'qualification.json',summary)
 readme="""# Compact ordinary ext2 readonly qualification

The independently named ordinary candidate passes the original full host corpus.
There are 469 exact original/candidate pairs and seven protected-buffer cases per
implementation: 952 actual native calls. The four original image shapes and all
six LARGE_FILE boundary cases are retained. All image, request and output roots,
actual canaries and both actual return values are preserved and compared, including
cases whose original oracle accepts any negative errno.

The original 18 helper functions and complete suffix remain byte-identical.
The public entry phase split has a checked full inverse, including one-to-one
SSA result renaming. The final source is separately bound to the unchanged
qualified link-views compiler and identical public ABI metadata.

The ordinary complete helper graph peak falls from 16,080 to 13,392 bytes.
Under the unchanged 3 x peak + 4,096 policy its requirement falls from 52,336
to 44,272 bytes within the same 65,536 reservation. These are standalone values.
This package does not recompute or claim the complete current103 boot stack.

The public saved replay verifies all 718 successful-run artifacts, runs the
unchanged original corpus oracle against all recorded full roots, compares the
seven observed protected cases, and reexecutes both static stack analyses.
It performs zero compiler, native-owner or guest calls.

## Preserved refusals

The three unsuccessful acquisition runs and the three isolated phase diagnostic
compiles are retained in full. Each candidate refusal has exit 2 and empty native
object/stderr. The final r3-to-r4 source change removes exactly three extra LF
separators between functions; every nonempty line is unchanged. The locked
compiler then accepts the same nonempty source twice. Earlier inputs, source
author snapshots, command streams, reports and complete compiler outputs remain
inside the archive. Those diagnostic attempts are not counted as qualification.

## Archive and reproduction

archive.json lists ordered parts and their full identities. Concatenate the parts
in that order and require the reconstructed size and SHA-256 to match archive.json.
archive-manifest.json lists every regular member, its original path, exact size and
SHA-256. Extract into a new directory with a data-only tar filter after verifying
the complete regular-member inventory. The producer compared each archived member
with its original full bytes and checked part reassembly.

The six qualified implementation/test/interface files plus the archive producer
are separately published. All source snapshots, original/candidate objects and
shared libraries, exact guarded-root bytes, fixture images and authored payloads,
compiler/link command streams, stack proofs, failures and replay evidence are
also retained. Identical guarded roots share one content-addressed file; each
record independently identifies its before/original-after/candidate-after roots.

From the repository, use new replay output:

~~~sh
TMPDIR=/home/qq/heptakernel-b6dee9659703/tmp make -f tools/ext2_readonly_compact_v1.mk verify-ext2-readonly-compact-v1 EXT2_COMPACT_SAVED_REPORT=/home/qq/heptakernel-b6dee9659703/ext2-readonly-compact-native-r4/report.json EXT2_COMPACT_REPLAY_OUTPUT=/home/qq/heptakernel-b6dee9659703/ext2-readonly-compact-independent-replay
~~~

The reader can remap archived run paths under the selected saved report's parent.
It requires the recorded qualified views profile and original source/tool
identities; the external qualified compiler installation is not duplicated in
this capsule. The runtime 101/102/103 sources and images remain untouched.
No QEMU, guest, device I/O, physical publication or default adoption is claimed.
Full Linux acceptance remains HOLD.
"""
 (output/'README.md').write_text(readme)
 files=[ROOT/name for name in SOURCES]+sorted(p for p in output.iterdir() if p.is_file())
 inventory=[dict(path=str(path.relative_to(ROOT)),**{k:v for k,v in identity(path).items() if k!='path'})
            for path in files]
 publication=task/'ext2-readonly-compact-publication-inventory-r1.json'
 write_json(publication,dict(schema='heptakernel.ext2-readonly-compact-publication.v1',
  status='READY',files=inventory,source_files=len(SOURCES),archive=archive_record,
  guest_calls=0,default_runtime_adopted=False,full_linux_acceptance='HOLD'))
 print(json.dumps({'status':'PASS','publication':identity(publication),'files':len(files),
  'archive_bytes':archive.stat().st_size,'archive_parts':len(parts),'members':len(members),
  'uncompressed_bytes':manifest['uncompressed_bytes']},sort_keys=True))
if __name__=='__main__':main()
