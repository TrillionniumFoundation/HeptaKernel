#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain complete owned-vector capture evidence; no compilation or native calls."""
from __future__ import annotations
import argparse,json,stat,sys,tarfile
from io import BytesIO
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Capture retention requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import replay_disk_init_exec_frontier_v1 as common
import replay_disk_init_production_exec_capture_v1 as replay
FORMAT='heptakernel.production-exec-capture-evidence.v1'
SCHEMA='heptakernel.production-exec-capture-validation.v1'
FILES=(
 'src/disk_init_production_exec_capture_v1.hepta',
 'compatibility/disk-init-production-exec-capture-v1-abi.json',
 'tools/author_disk_init_production_exec_capture_v1.py',
 'tests/disk_init_production_exec_capture_v1_build_support.py',
 'tests/disk_init_production_exec_capture_v1_cases.py',
 'tests/test_disk_init_production_exec_capture_v1.py',
 'tests/replay_disk_init_production_exec_capture_v1.py',
 'docs/disk-init-production-exec-capture-v1.md',
 'tools/retain_disk_init_production_exec_capture_v1.py')
DEFAULT_OUTPUT=ROOT/'validation/native-disk-init-production-exec-capture-v1-20261228'
sha=common.sha;identity=common.identity;require=common.require;same=common.same
json_bytes=lambda value:(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def completed(path):
    report=json.loads(Path(path).read_bytes())
    require(report['schema']==replay.SCHEMA and report['status']=='PASS','Completed saved replay required')
    require(report['mode']=='saved-observations-only' and report['new_native_calls']==report['new_guest_executions']==0,
            'Saved replay execution boundary')
    require(report['runtime_qualified'] is report['default_runtime_adopted'] is False,'No default qualification')
    require(report['scope']['actual_privileged_copy_successes']==0 and
            report['scope']['guest_physical_copy_qualified'] is False,'No physical-copy qualification')
    require(report['original_total_public_calls']==191 and report['tamper_controls']['rejected']==15,
            'Original and saved control counts')
    audit=common.Audit()
    for row in report['checked_files']:audit.receipt(row)
    for key in ('host_report','build_report','vector_build_report','acquisition','source_reader','reader_snapshot'):
        audit.receipt(report[key])
    same(Path(report['reader_snapshot']['path']).read_bytes(),Path(replay.__file__).read_bytes(),'Frozen reader source')
    same(report['source_reader'],identity(replay.__file__),'Current reader identity')
    return report

def summary_for(report,replay_receipt,archive_receipt,stats):
    return dict(schema=SCHEMA,status='PASS',validation_date='2026-12-28',
        replay=replay_receipt,source_reader=report['source_reader'],original_host=report['host_report'],
        native_build=report['build_report'],original_acquisition=report['acquisition'],
        main=report['main'],consumers=report['consumers'],real_graph=report['real_graph'],
        protected=report['protected'],malformed_planner=report['malformed_planner'],
        altered_HIA=report['altered_HIA'],saved_tamper_rejections=report['tamper_controls']['rejected'],
        original_current_source_public_calls=191,
        independent_capture_oracle=True,ownership_oracle=report['ownership_oracle'],
        vector_oracle=report['vector_oracle'],superseded_runs_counted_as_current=False,
        archive=dict(**archive_receipt,format=FORMAT,**stats),
        new_native_calls=0,new_guest_executions=0,privileged_copy_successes=0,
        runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')

def verify_archive(path,summary_path=None):
    path=Path(path).resolve();manifest=None;found=set();sizes={};replay_raw=None
    with tarfile.open(path,'r|xz') as archive:
        for member in archive:
            require(member.isfile() and member.mode==0o444 and member.name not in found,
                    'Invalid or repeated archive member')
            found.add(member.name);raw=archive.extractfile(member).read()
            require(len(raw)==member.size,'Complete archive member')
            if member.name=='manifest.json':
                require(len(found)==1 and manifest is None,'Manifest must be first')
                manifest=json.loads(raw);require(manifest['format']==FORMAT,'Evidence format')
            else:
                require(manifest is not None and member.name.startswith('blobs/'),'Unexpected archive member')
                digest=member.name[6:];require(len(digest)==64 and sha(raw)==digest,'Archive payload digest')
                sizes[digest]=len(raw)
                if digest==manifest['replay']['sha256']:replay_raw=raw
    require(manifest is not None and replay_raw is not None,'Missing manifest/replay payload')
    files=manifest['files'];names=[row['path'] for row in files]
    same(names,sorted(set(names)),'Canonical distinct logical path order')
    for row in files:
        name=Path(row['path'])
        require(not name.is_absolute() and name.parts and '..' not in name.parts and name.as_posix()==row['path'],
                'Unsafe logical path')
        require(type(row['mode']) is int and 0<=row['mode']<=0o777,'Logical file mode')
        require(type(row['bytes']) is int and row['bytes']>=0 and sizes.get(row['sha256'])==row['bytes'],
                'Logical payload bytes')
    same(set(sizes),{row['sha256'] for row in files},'Complete exact blob inventory')
    stats=dict(logical_files=len(files),unique_payloads=len(sizes),logical_bytes=sum(r['bytes'] for r in files),
               unique_bytes=sum(sizes.values()),complete_member_readback=True)
    for key in ('logical_files','unique_payloads','logical_bytes','unique_bytes'):
        same(manifest[key],stats[key],'Archive aggregate '+key)
    report=json.loads(replay_raw)
    require(report['schema']==replay.SCHEMA and report['status']=='PASS','Archived saved replay status')
    require(report['new_native_calls']==report['new_guest_executions']==0 and
            report['runtime_qualified'] is report['default_runtime_adopted'] is False,'Archived execution scope')
    same(report['source_reader'],manifest['reader'],'Frozen archived reader')
    require(manifest['scope']['owned_guest_executed'] is False and
            manifest['scope']['current_native_public_calls']==191 and
            manifest['scope']['default_runtime_modified'] is False,'Archive qualification scope')
    by_path={row['path']:row for row in files};base=Path(manifest['original_base'])
    required=[manifest['replay'],manifest['reader'],manifest['retainer'],*manifest['publication_sources'].values(),
              *report['checked_files']]
    required.extend(report[k] for k in ('host_report','build_report','vector_build_report','acquisition','reader_snapshot'))
    for attempt in manifest['replay_attempts']:
        required.append(attempt['report'])
        if attempt.get('reader_snapshot'):required.append(attempt['reader_snapshot'])
    for receipt in required:
        source=Path(receipt['path'])
        if source.is_relative_to(base):
            row=by_path.get(source.relative_to(base).as_posix())
            require(row is not None and row['bytes']==receipt['bytes'] and row['sha256']==receipt['sha256'],
                    'Required archived dependency absent: '+str(source))
        else:
            same(manifest['external_system_tool_identities'].get(str(source)),receipt,'External tool identity')
    if summary_path is not None:
        expected=summary_for(report,manifest['replay'],identity(path),stats)
        same(json.loads(Path(summary_path).read_bytes()),expected,'Summary bound to complete archive')
    return dict(status='PASS',archive=identity(path),**stats)

def retain(report_path,output):
    report_path=Path(report_path).resolve();output=Path(output).resolve()
    require(not output.exists(),'Use a new evidence directory')
    with common.no_execution():report=completed(report_path)
    base=ROOT.parent
    trees={base/'runtime101-r1',base/'toolchains-v2/profiles',base/'toolchains',
           Path(report['vector_build_report']['path']).parent}
    native=[]
    for prefix in ('production-exec-capture-build-r','production-exec-capture-host-r'):
        for directory in sorted(base.glob(prefix+'*')):
            if not directory.is_dir():continue
            source=directory/'report.json';require(source.is_file(),'Incomplete native run tree')
            observed=json.loads(source.read_bytes())
            require(observed.get('schema','').startswith('heptakernel.disk-init-production-exec-capture-'),
                    'Unrelated native report under reserved prefix')
            trees.add(directory)
            native.append(dict(report=identity(source),status=observed['status'],
                current_source_qualification=str(source) in (report['build_report']['path'],report['host_report']['path']),
                original_source_snapshots_retained=True))
    paths=set();external={}
    for directory in trees:
        require(directory.resolve()==directory and directory.is_relative_to(base) and directory.is_dir(),
                'Evidence tree escaped task root')
        paths.update(path for path in directory.rglob('*') if path.is_file())
    for row in report['checked_files']:
        path=Path(row['path'])
        if path.is_relative_to(base):paths.add(path)
        else:external[str(path)]=row
    paths.update(ROOT/name for name in FILES)
    for key in ('acquisition','reader_snapshot'):paths.add(Path(report[key]['path']))
    paths.add(report_path)
    replay_acquisition=base/'production-exec-capture-replay-acquisition-r1.json'
    require(replay_acquisition.is_file(),'Missing saved-replay PTY records')
    paths.add(replay_acquisition);attempts=[]
    for path in sorted(base.glob('production-exec-capture-replay-r*.json')):
        observed=json.loads(path.read_bytes())
        require(observed['schema']==replay.SCHEMA,'Unexpected replay attempt schema')
        snapshot=path.with_suffix('.reader.py')
        require(snapshot.is_file(),'Missing exact replay attempt reader snapshot')
        paths.update((path,snapshot))
        attempts.append(dict(report=identity(path),reader_snapshot=identity(snapshot),
                             status=observed['status'],error=observed.get('error')))
    files=[];payloads={}
    for path in sorted(paths,key=lambda p:p.relative_to(base).as_posix()):
        require(path.resolve()==path and path.is_absolute() and path.is_relative_to(base) and not path.is_symlink(),
                'Canonical retained file required')
        before=path.stat();require(stat.S_ISREG(before.st_mode),'Regular retained file required')
        raw=path.read_bytes();after=path.stat()
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
                'Retained file changed while reading: '+str(path))
        digest=sha(raw)
        files.append(dict(path=path.relative_to(base).as_posix(),bytes=len(raw),sha256=digest,
                          mode=stat.S_IMODE(before.st_mode)))
        if digest not in payloads:payloads[digest]=dict(path=path,bytes=len(raw))
        else:require(payloads[digest]['bytes']==len(raw),'Repeated payload size')
    manifest=dict(format=FORMAT,original_base=str(base),original_source_root=str(ROOT),
        replay=identity(report_path),reader=report['source_reader'],retainer=identity(__file__),
        publication_sources={name:identity(ROOT/name) for name in FILES},
        files=files,logical_files=len(files),unique_payloads=len(payloads),
        logical_bytes=sum(row['bytes'] for row in files),unique_bytes=sum(row['bytes'] for row in payloads.values()),
        complete_trees=[str(path) for path in sorted(trees)],
        native_runs=native,replay_attempts=attempts,
        external_system_tool_identities=dict(sorted(external.items())),
        scope=dict(current_native_public_calls=191,superseded_native_runs_requalified=False,
                   owned_guest_executed=False,privileged_copy_successes=0,default_runtime_modified=False,
                   unrelated_production102_guest_campaigns_included=False,
                   original_unobserved_bytes_reconstructed=False))
    output.mkdir(parents=True,exist_ok=False);archive_path=output/'raw-evidence.tar.xz'
    def add(archive,name,raw):
        member=tarfile.TarInfo(name)
        member.size=len(raw);member.mode=0o444;member.mtime=0;member.uid=member.gid=0
        archive.addfile(member,BytesIO(raw))
    with tarfile.open(archive_path,'w:xz',preset=6,format=tarfile.USTAR_FORMAT) as archive:
        add(archive,'manifest.json',json_bytes(manifest))
        for digest,row in sorted(payloads.items()):
            raw=row['path'].read_bytes()
            require(len(raw)==row['bytes'] and sha(raw)==digest,'File changed during archive creation')
            add(archive,'blobs/'+digest,raw)
    checked=verify_archive(archive_path)
    stats={k:checked[k] for k in ('logical_files','unique_payloads','logical_bytes','unique_bytes','complete_member_readback')}
    summary=summary_for(report,manifest['replay'],identity(archive_path),stats)
    (output/'summary.json').write_bytes(json_bytes(summary))
    (output/'README.md').write_text(README)
    verify_archive(archive_path,output/'summary.json')
    inventory={name:identity(ROOT/name) for name in FILES}
    for path in (output/'README.md',output/'summary.json',archive_path):
        inventory[path.relative_to(ROOT).as_posix()]=identity(path)
    (base/'production-exec-capture-publication-inventory.json').write_bytes(json_bytes(inventory))
    return summary

README="""# Owned exec argv/envp capture: retained native evidence

This package preserves the final private HIA capture component, its real four-object provider graph, native host observations and strict saved replay. It does not replace default runtime101/102 or claim a guest exec transaction.

## Actual current-source calls

| Class | Calls | Provider boundary |
|---|---:|---|
| Main capture | 138 | HIA caller + real HIA planner/ownership + explicit C transport double |
| Existing vector consumer | 34 | Real HIA consumer of each successful captured window |
| Real four-HIA graph | 5 | Four early EINVAL refusals and one terminal host-IF EBUSY refusal |
| Protected children | 4 | Two full-output C-transport calls; two early-refusal receipts |
| Altered HIA implementations | 2 | Actual pointer-truncation and missing-NUL wrong implementations |
| Planner status controls | 8 | C refusal provider: four positive statuses map EIO, four negatives propagate |

The final native campaign exits 0 with 191 public entry calls. The main corpus records 2,537 C-transport invocations and compares 14,203,139 complete root/source-page bytes. Actual privileged physical-copy successes and guest executions are zero. The successful C transport observations receive no real-terminal-success credit.

The original syscall frame is preserved in full; classification uses only its low 32-bit syscall number. Actual user pointer words remain 64-bit throughout ownership admission. The private rebased window describes captured bytes, not a substituted source pointer.

See docs/disk-init-production-exec-capture-v1.md and the machine-readable ABI for layout, publication, errors, kernel ownership prerequisites and downstream integration boundaries.

## Saved reader

The saved reader checks every main case in order, complete inputs/outputs, resident guards, readonly source pages, transfer plan/event bytes, complete vector consumer roots, actual wrong-HIA controls, eight malformed-planner controls, all source/ELF identities and the original complete PTY observations. Fifteen in-memory saved-evidence alterations must be rejected.

Capture traversal and layout use a separately authored Python specification. The ownership provider uses its original oracle; the consumer uses its original independent stack model. The retained vector stack-disassembly certificate is identity-bound but not recomputed. The reader blocks native loading, subprocesses, fork/exec/spawn and mmap.

Two protected child calls have full saved outputs and resident padding. Two retain only completion/status receipts. Inaccessible guard bytes were never observed; replay does not execute the protection again. Original PTYs combine stdout and stderr, with no independent-empty-stderr claim.

Use a new replay result path:

~~~sh
python3 -I -S -B tests/replay_disk_init_production_exec_capture_v1.py --host-report /absolute/production-exec-capture-host-r3/report.json --acquisition /absolute/production-exec-capture-acquisition-r1.json --output /absolute/new-capture-replay.json
~~~

## Complete content-addressed retention

raw-evidence.tar.xz starts with manifest.json. Each logical file maps to an exact byte count, SHA-256 and original mode; each distinct payload appears once at blobs/<sha256>. Every member and every required replay dependency is checked on archive readback.

Original current and superseded native run trees, exact source snapshots, objects, complete compile/link streams, call traces, root payloads, acquisition records, replay attempts, runtime101 dependencies and compiler profiles are retained. Historical runs stay distinct and are not requalified against modified source. No original record is shortened or rewritten. Unrelated default102 guest campaigns are outside this package.

External system tools are represented by exact identities. Semantic replay requires the recorded base and matching original tool/source dependencies; do not rewrite receipts to substitute a different environment. Byte-level archive verification requires no compiler, subject library loading or guest:

~~~sh
python3 -I -S -B tools/retain_disk_init_production_exec_capture_v1.py --verify-archive validation/native-disk-init-production-exec-capture-v1-20261228/raw-evidence.tar.xz --summary validation/native-disk-init-production-exec-capture-v1-20261228/summary.json
~~~

A new evidence directory can be made from a completed saved replay:

~~~sh
python3 -I -S -B tools/retain_disk_init_production_exec_capture_v1.py --replay-report /absolute/completed-capture-replay.json --output /absolute/repo/validation/new-capture-evidence
~~~

The current component is private preparation. Pathname/image selection, live page replacement, return-frame publication and actual guest physical-copy qualification remain separate work. Runtime adoption and full Linux acceptance remain HOLD.
"""

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--replay-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-archive',type=Path)
    parser.add_argument('--summary',type=Path)
    args=parser.parse_args()
    if args.verify_archive:
        require(args.replay_report is None and args.output is None,'Choose verification or retention')
        result=verify_archive(args.verify_archive,args.summary)
    else:
        require(args.replay_report is not None and args.summary is None,'Completed replay path required')
        result=retain(args.replay_report,args.output or DEFAULT_OUTPUT)
        result=dict(status='CAPTURED',archive=result['archive'],original_current_calls=191,
                    new_native_calls=0,privileged_copy_successes=0)
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':
    main()
