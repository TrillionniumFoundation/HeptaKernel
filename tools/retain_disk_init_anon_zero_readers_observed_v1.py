#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain and portably replay complete ordinary zero-reader observations."""
from __future__ import annotations
import argparse,json,sys,tarfile,tempfile
from io import BytesIO
from pathlib import Path
from unittest import mock
if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence retention requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_anon_zero_readers_observed_v1_support as s
import replay_disk_init_anon_zero_readers_observed_v1 as reader
FORMAT='heptakernel.anon-zero-readers-observed-evidence.v1'
FILES=(
 'tests/disk_init_anon_zero_readers_observed_v1_support.py',
 'tests/test_disk_init_anon_zero_readers_observed_v1.py',
 'tests/replay_disk_init_anon_zero_readers_observed_v1.py',
 'tools/retain_disk_init_anon_zero_readers_observed_v1.py',
 'docs/disk-init-anon-zero-readers-observed-v1.md')
DEFAULT_OUTPUT=ROOT/'validation/native-disk-init-anon-zero-readers-observed-v1-20261228'

def safe(name):
    s.relative_name(name)
    s.require('\\' not in name and ':' not in name,'Canonical archive name')
    return name

def archive_check(path,digest=None,extract=None):
    path=Path(path).resolve();archive_raw=path.read_bytes()
    if digest is not None:s.same(s.sha(archive_raw),digest,'Archive outer identity')
    manifest=None;seen=set();small={}
    with tarfile.open(fileobj=BytesIO(archive_raw),mode='r|xz') as archive:
        for member in archive:
            safe(member.name)
            s.require(member.isfile() and not member.islnk() and not member.issym() and
                      member.mode==0o444 and member.name not in seen,'Regular unique archive member')
            seen.add(member.name);raw=archive.extractfile(member).read()
            s.require(len(raw)==member.size,'Complete archive member bytes')
            if member.name=='manifest.json':
                s.require(len(seen)==1 and manifest is None,'Manifest must be first')
                manifest=reader.strict_json(raw);s.require(manifest['format']==FORMAT,'Evidence format')
            else:
                s.require(manifest is not None and member.name in manifest['files'],'Declared archive member')
                claim=manifest['files'][member.name]
                s.require(len(raw)==claim['bytes'] and s.sha(raw)==claim['sha256'],'Exact archive member identity')
                if member.name in ('run/report.json','proof/saved-replay.json','proof/reader-snapshot.py',
                    'acquisition/native.json') or member.name.startswith('source/'):
                    small[member.name]=raw
            if extract is not None:
                destination=Path(extract)/member.name
                destination.parent.mkdir(parents=True,exist_ok=True)
                s.require(not destination.exists(),'Fresh extraction member')
                destination.write_bytes(raw)
    s.require(manifest is not None,'Complete archive manifest')
    s.same(seen,{'manifest.json',*manifest['files']},'Exact complete archive inventory')
    for name in manifest['files']:safe(name)
    run=reader.strict_json(small['run/report.json']);s.validate_scope(run)
    replay=reader.strict_json(small['proof/saved-replay.json'])
    s.require(replay['schema']==reader.SCHEMA and replay['status']=='PASS' and
              replay['saved_per_call_records_replayed']==replay['saved_returns_replayed']==32580 and
              replay['new_native_calls']==0 and replay['controls']['rejected_count']==16,'Complete archived saved replay')
    s.same(replay['input_report'],dict(bytes=len(small['run/report.json']),sha256=s.sha(small['run/report.json'])),
           'Replay binds actual run report')
    s.require(replay['complete_zero_entry_calls']==replay['actual_guest_executions']==0 and
              replay['runtime_qualified'] is replay['default_runtime_adopted'] is False,'Archived scope')
    for name,row in run['files'].items():
        s.same(manifest['files']['run/'+name],row,'Complete new native run retained')
    s.same({name[4:] for name in manifest['files'] if name.startswith('run/')},
           {'report.json',*run['files']},'Exact new native run file set')
    for relative in FILES:
        s.require('source/'+relative in manifest['files'],'Missing companion source')
    s.same(small['proof/reader-snapshot.py'],small['source/tests/replay_disk_init_anon_zero_readers_observed_v1.py'],
           'Exact passing reader snapshot')
    s.same(replay['reader']['sha256'],s.sha(small['proof/reader-snapshot.py']),'Frozen passing reader identity')
    s.require(manifest['actual_new_helper_calls']==32580 and manifest['complete_zero_owner_calls']==0 and
              manifest['native_calls_during_retention']==0,'Archive execution scope')
    s.require(len(manifest['files'])==manifest['regular_files'] and
              sum(row['bytes'] for row in manifest['files'].values())==manifest['uncompressed_bytes'],
              'Archive totals')
    stats=dict(status='PASS',archive=s.identity(path),regular_files=manifest['regular_files'],
               uncompressed_bytes=manifest['uncompressed_bytes'],all_members_read_back=True,
               complete_native_run_retained=True,original_helper_calls=32580,new_native_calls=0)
    return stats,manifest,small

def summary_for(run,replay,archive_stats):
    return dict(schema='heptakernel.anon-zero-readers-observed-validation.v1',status='PASS',
        validation_date='2026-12-28',actual_new_helper_calls=32580,per_call_records=32580,
        byte_calls=16304,word_calls=16276,logical_endpoint_calls=15968,
        original_schedule_and_oracle_unchanged=True,new_independent_oracle_claimed=False,
        historical_aggregate_run_relabelled=False,
        root_bytes_before=132471936,root_bytes_after=132471936,
        resident_guard_bytes_before=2085120,resident_guard_bytes_after=2085120,
        complete_allocation_bytes_observed=269114112,
        native_report=dict(bytes=len(run),sha256=s.sha(run)),
        saved_replay=dict(bytes=len(replay),sha256=s.sha(replay)),saved_replay_new_native_calls=0,
        altered_evidence_rejections=16,unchanged_control_classes=4,execution_guard_probes=2,
        helper_library_sha256=s.PIN['helper_library'],helper_object_sha256=s.PIN['helper_object'],
        archive=archive_stats,complete_zero_entry_calls=0,page_zero_operations=0,
        control_register_or_msr_accesses=0,guest_executions=0,new_HIA_compilations=0,new_native_links=0,
        runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')

def retain(args):
    run=args.run.resolve();acquisition=args.acquisition.resolve();proof=args.saved_replay.resolve()
    output=(args.output or DEFAULT_OUTPUT).resolve()
    s.require(not output.exists(),'Fresh retention directory')
    native_raw=(run/'report.json').read_bytes();native=reader.strict_json(native_raw)
    proof_raw=proof.read_bytes();saved=reader.strict_json(proof_raw)
    with reader.no_native_execution() as blocked:
        s.validate_scope(native);s.verify_files(run,native)
        s.require(saved['schema']==reader.SCHEMA and saved['status']=='PASS' and
                  saved['controls']['rejected_count']==16 and saved['new_native_calls']==0,'Complete passing saved replay')
        s.same(saved['input_report'],dict(bytes=len(native_raw),sha256=s.sha(native_raw)),'Saved replay input binding')
        s.same(Path(saved['reader_snapshot']['path']).read_bytes(),Path(reader.__file__).read_bytes(),'Exact passing reader source')
        reader.check_acquisition(acquisition,native,native['original_identities']['original_report']['path'])
        s.require(not blocked,'No native requests during retention')
    paths={}
    for path in sorted(run.rglob('*')):
        if path.is_file():paths['run/'+path.relative_to(run).as_posix()]=path
    paths['acquisition/native.json']=acquisition
    paths['acquisition/development.json']=ROOT.parent/'zero-reader-observed-development-acquisition-r1.json'
    paths['proof/saved-replay.json']=proof
    paths['proof/reader-snapshot.py']=Path(saved['reader_snapshot']['path'])
    for relative in FILES:paths['source/'+relative]=ROOT/relative
    upstream=ROOT/'validation/native-disk-init-anon-usercopy-frontier-v1-20261228'
    paths['upstream/README.md']=upstream/'README.md'
    paths['upstream/run-processes.json']=upstream/'run-processes.json'
    rows={}
    for name,path in sorted(paths.items()):
        safe(name);s.require(path.resolve()==path and path.is_file() and not path.is_symlink(),'Regular retained input')
        raw=path.read_bytes();rows[name]=dict(bytes=len(raw),sha256=s.sha(raw))
    manifest=dict(format=FORMAT,files=rows,regular_files=len(rows),
        uncompressed_bytes=sum(row['bytes'] for row in rows.values()),actual_new_helper_calls=32580,
        complete_zero_owner_calls=0,native_calls_during_retention=0,
        original_aggregate_run_per_call_records=0,current_native_run_per_call_records=32580,
        unchanged_original_test_sha256=s.PIN['original_test'],
        original_native_acquisition='acquisition/native.json',source_files=list(FILES),
        complete_new_run_retained=True,unrecorded_original_outputs_reconstructed=False,
        runtime_qualified=False,default_runtime_adopted=False)
    output.mkdir(parents=True,exist_ok=False);archive_path=output/'raw-evidence.tar.xz'
    def add(archive,name,raw):
        item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o444;item.mtime=0;item.uid=item.gid=0
        archive.addfile(item,BytesIO(raw))
    with tarfile.open(archive_path,'w:xz',preset=6,format=tarfile.USTAR_FORMAT) as archive:
        add(archive,'manifest.json',s.json_bytes(manifest))
        for name,path in sorted(paths.items()):
            raw=path.read_bytes();s.require(len(raw)==rows[name]['bytes'] and s.sha(raw)==rows[name]['sha256'],
                                           'Input changed during capture')
            add(archive,name,raw)
    checked,_,_=archive_check(archive_path)
    summary=summary_for(native_raw,proof_raw,checked)
    s.write_json(output/'summary.json',summary)
    (output/'README.md').write_text(readme(checked['archive']['sha256']))
    inventory={relative:s.identity(ROOT/relative) for relative in FILES}
    for path in output.iterdir():
        if path.is_file():inventory[path.relative_to(ROOT).as_posix()]=s.identity(path)
    s.write_json(ROOT.parent/'zero-reader-observed-publication-inventory-r1.json',inventory)
    return dict(status='CAPTURED',archive=checked,actual_new_helper_calls=32580,
                retention_native_calls=0,output=str(output))

def portable(args):
    s.require(args.sha256 is not None and args.output is not None,'Pinned archive digest and fresh replay output')
    s.require(args.output.is_absolute() and not args.output.exists(),'Fresh absolute replay output')
    with reader.no_native_execution() as blocked:
        with tempfile.TemporaryDirectory(prefix='zero-reader-saved-',dir=args.output.parent) as directory:
            checked,manifest,small=archive_check(args.replay_archive,args.sha256,Path(directory))
            for relative in FILES:
                s.same(small['source/'+relative],(ROOT/relative).read_bytes(),'Frozen companion source: '+relative)
            argv=[str(Path(reader.__file__).resolve()),'--run',str(Path(directory)/'run'),
                '--acquisition',str(Path(directory)/'acquisition/native.json'),'--output',str(args.output)]
            if args.controls:argv.append('--controls')
            with mock.patch.object(sys,'argv',argv):reader.main()
            saved=reader.strict_json(args.output.read_bytes())
            s.require(saved['status']=='PASS' and saved['new_native_calls']==0,'Portable saved replay')
            s.require(not blocked,'No native requests escaped the saved-reader guard')
    receipt=args.output.with_suffix('.archive.json')
    s.require(not receipt.exists(),'Fresh archive replay receipt')
    s.write_json(receipt,dict(schema='heptakernel.zero-reader-portable-replay.v1',status='PASS',
        archive_check=checked,saved_replay=s.identity(args.output),frozen_sources_identical=True,
        temporary_extraction_removed=True,new_native_calls=0,guest_executions=0))
    return dict(status='PASS',mode='portable-saved-replay',report=s.identity(args.output),
                archive=checked['archive'],actual_prior_calls=32580,new_native_calls=0)

def readme(digest):
    return """# Ordinary zero-readers: complete new per-call evidence

A fresh ordinary-host-helper campaign executed the unchanged 32,580-call original schedule and saved every actual return, complete before/after root, resident guards, allocation geometry and call order. The old four-row aggregate-only run is not relabelled as per-call evidence.

The only loaded subject was the existing three-function helper library: scalar dispatcher, av_byte and av_load64. Complete loaded text was checked before and after use. The companion loaded an immutable sealed copy, with no external imports, relocations, constructors or complete-zero-owner export. No HIA compilation, native link, full zero-owner entry, page-zero operation, control-register/MSR operation or guest execution occurred.

## Current native evidence

| Category | Actual calls |
|---|---:|
| Byte readers | 16,304 |
| Word readers | 16,276 |
| Total ordinary helper calls | 32,580 |
| Logical endpoint calls, included in total | 15,968 |

Both original patterns and capacities 64/4,096 are retained. Every original valid byte and eight-byte offset, including unaligned words and endpoint range 105–4,096, remains in its original order.

The corpus saves 132,471,936 root bytes before and the same number after calls, plus 2,085,120 actual resident guard bytes before and the same number after. Complete allocation observations total 269,114,112 bytes. Ten complete content-addressed payloads preserve repeated bytes; each trace row retains its own actual return and snapshot references.

Expected values never generate observations. The observer reads actual host memory before and after the actual helper invocation and writes its record before the original assertions. Resident guards are 32-byte canaries; this does not claim hardware readonly mappings or protected-page behavior.

## Saved verification

The reader uses the exact checksum-bound original Python loop, nested execute body and assertions. Pure Python recorded buffers supply only saved after bytes and saved native returns. The helper library is never loaded during saved replay.

All 32,580 records, returns, complete roots/guards, original counters, four groups, all retained files, exact helper source/object/shared identities and original native PTY receipts are checked. Sixteen evidence alterations are rejected; four unmodified observation classes pass. Separate guard probes block native loading and subprocess creation.

The model is same-original-schedule-and-oracle. No new independent semantic oracle is claimed. Original PTY output combines stdout and stderr; no separate-empty-stderr observation is invented.

## Portable archive replay

The archive retains the complete fresh observation directory, ten root payloads, every call, existing helper artifacts, exact original source selection, actual acquisition records, passing reader snapshot and companion source. All regular members have exact sizes and hashes; links, duplicates and traversal paths are rejected.

Archive SHA-256:

    """+digest+"""

From a checkout with these exact companion sources:

~~~sh
python3 -I -S -B tools/retain_disk_init_anon_zero_readers_observed_v1.py --verify-archive validation/native-disk-init-anon-zero-readers-observed-v1-20261228/raw-evidence.tar.xz --sha256 """+digest+"""
python3 -I -S -B tools/retain_disk_init_anon_zero_readers_observed_v1.py --replay-archive validation/native-disk-init-anon-zero-readers-observed-v1-20261228/raw-evidence.tar.xz --sha256 """+digest+""" --output /absolute/new-zero-reader-portable-replay.json --controls
~~~

Choose a fresh output pathname. Portable replay verifies and extracts a temporary frozen run next to the result, replays it without native execution, and removes the temporary tree. No original absolute task directory, compiler, QEMU or helper library loading is needed.

The component details and direct native/saved CLI commands are in docs/disk-init-anon-zero-readers-observed-v1.md. This batch closes the ordinary helper's missing per-call evidence through a new actual run. Full zero admission, physical page writes, privileged-owner behavior, guest execution, runtime adoption and full Linux acceptance remain separate.
"""

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path)
    parser.add_argument('--acquisition',type=Path)
    parser.add_argument('--saved-replay',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-archive',type=Path)
    parser.add_argument('--replay-archive',type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--controls',action='store_true')
    args=parser.parse_args()
    if args.verify_archive:
        s.require(not args.replay_archive and not args.run,'Choose archive inspection or creation')
        result=archive_check(args.verify_archive,args.sha256)[0]
    elif args.replay_archive:
        s.require(not args.run and not args.acquisition and not args.saved_replay,'Choose portable replay or retention')
        result=portable(args)
    else:
        s.require(args.run and args.acquisition and args.saved_replay,'Complete observed run and saved replay required')
        result=retain(args)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
