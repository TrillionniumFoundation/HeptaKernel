#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain exact ordinary capture/preparation evidence and verify every archive byte."""
from __future__ import annotations
import argparse,hashlib,json,stat,sys,tarfile
from io import BytesIO
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import replay_disk_init_exec_capture_prepare_v1 as replay
FORMAT='heptakernel.exec-capture-prepare-evidence.v1'
SCHEMA='heptakernel.exec-capture-prepare-validation.v1'
sha,identity,require,same,json_bytes=replay.sha,replay.identity,replay.require,replay.same,replay.json_bytes
FILES=(
 'src/disk_init_exec_commit_prepare_compact_v1.hepta',
 'compatibility/disk-init-exec-commit-prepare-compact-v1-abi.json',
 'tools/author_disk_init_exec_commit_prepare_compact_v1.py',
 'tests/disk_init_exec_commit_prepare_compact_v1_build_support.py',
 'tests/test_disk_init_exec_commit_prepare_compact_v1.py',
 'docs/disk-init-exec-commit-prepare-compact-v1.md',
 'src/disk_init_exec_capture_prepare_v1.hepta',
 'compatibility/disk-init-exec-capture-prepare-v1-abi.json',
 'tools/author_disk_init_exec_capture_prepare_v1.py',
 'tests/disk_init_exec_capture_prepare_v1_build_support.py',
 'tests/disk_init_exec_capture_prepare_v1_cases.py',
 'tests/test_disk_init_exec_capture_prepare_v1.py',
 'tests/replay_disk_init_exec_capture_prepare_v1.py',
 'docs/disk-init-exec-capture-prepare-v1.md',
 'tools/retain_disk_init_exec_capture_prepare_v1.py')
TREES=(
 'exec-capture-prepare-compiler-probe-r1','exec-capture-prepare-native-r1',
 'exec-capture-prepare-forwarder-bound-r1','exec-capture-prepare-compact-diagnostic-r1',
 'exec-capture-prepare-compact-diagnostic-r2','exec-capture-prepare-pre-final-inputs-r1',
 'exec-commit-prepare-compact-native-r1','exec-capture-prepare-native-r2',
 'exec-commit-prepare-compact-host-r1','exec-capture-prepare-host-r1')
def completed(path):
    path=Path(path).resolve();report=json.loads(path.read_bytes())
    same((report['schema'],report['status'],report['mode']),(replay.SCHEMA,'PASS','saved-observations-only'),'Completed strict replay')
    same(report['original_actual_ordinary_calls'],229,'Actual ordinary target calls')
    same(report['tamper_controls']['rejected'],23,'Saved rejection controls')
    same(report['execution_probes']['blocked'],4,'Actual blocked execution probes')
    for key in ('new_native_calls','new_guest_executions','new_subprocesses','physical_page_writes'):
        same(report[key],0,'Saved-only scope '+key)
    require(report['runtime_qualified'] is report['default_runtime_adopted'] is False,'Private qualification')
    for row in report['checked_files']:
        raw=Path(row['path']).read_bytes();same((len(raw),sha(raw)),(row['bytes'],row['sha256']),'Frozen verified dependency')
    same(identity(replay.__file__),report['source_reader'],'Frozen current reader source')
    snapshot=path.with_suffix('.reader.py');same(snapshot.read_bytes(),Path(replay.__file__).read_bytes(),'Exact executed reader snapshot')
    return report
def canonical_original_path(value,label):
    require(type(value) is str and value.startswith('/') and '\x00' not in value,'Canonical absolute '+label)
    require(value=='/' or all(part not in ('','.','..') for part in value.split('/')[1:]),'Canonical absolute '+label)
    path=Path(value)
    require(path.is_absolute() and path.as_posix()==value,'Canonical absolute '+label)
    return path
def validate_original_paths(manifest):
    source=canonical_original_path(manifest['original_source_root'],'original_source_root')
    require(source!=Path('/'),'Non-root original_source_root')
    origins=set()
    for row in manifest['files']:
        original=canonical_original_path(row['original_path'],'original_path')
        require(str(original) not in origins,'Distinct original file path')
        origins.add(str(original))
    return source
def source_extraction_plan(manifest,destination):
    source=validate_original_paths(manifest);repo=(destination/'repo').resolve()
    result=[]
    for row in manifest['files']:
        original=canonical_original_path(row['original_path'],'original_path')
        if original.is_relative_to(source):
            relative=original.relative_to(source)
            require(bool(relative.parts) and '..' not in relative.parts,'Nonempty relative source file')
            target=destination/'repo'/relative
            require(target!=destination/'repo' and target.is_relative_to(destination/'repo') and
              target.resolve().is_relative_to(repo),'Source target stays under fresh destination/repo')
            result.append((row,target))
    return result
def verify_archive(path,summary=None):
    path=Path(path).resolve();manifest=None;sizes={};seen=set();saved=None
    with tarfile.open(path,'r|xz') as archive:
        for member in archive:
            require(member.isfile() and member.mode==0o444 and member.name not in seen,'Regular unique archive member')
            seen.add(member.name);raw=archive.extractfile(member).read();same(len(raw),member.size,'Complete member bytes')
            if member.name=='manifest.json':
                require(len(seen)==1 and manifest is None,'Manifest first')
                manifest=json.loads(raw);same(manifest['format'],FORMAT,'Archive format');validate_original_paths(manifest)
            else:
                require(manifest is not None and member.name.startswith('blobs/'),'Blob member namespace')
                digest=member.name[6:];require(len(digest)==64 and sha(raw)==digest,'Content-addressed payload')
                sizes[digest]=len(raw)
                if digest==manifest['replay']['sha256']:saved=raw
    require(manifest is not None and saved is not None,'Manifest and completed replay retained')
    files=manifest['files'];names=[row['logical_path'] for row in files]
    same(names,sorted(set(names)),'Canonical logical file order')
    originals=set()
    for row in files:
        name=Path(row['logical_path']);origin=canonical_original_path(row['original_path'],'original_path')
        require(not name.is_absolute() and '..' not in name.parts and name.as_posix()==row['logical_path'],'Safe logical path')
        require(origin.is_absolute() and str(origin) not in originals,'Distinct original file path')
        originals.add(str(origin));require(type(row['mode']) is int and 0<=row['mode']<=0o777,'Retained mode')
        same(sizes.get(row['sha256']),row['bytes'],'Exact logical payload extent')
    same(set(sizes),{r['sha256'] for r in files},'Exact complete payload inventory')
    stats=dict(logical_files=len(files),unique_payloads=len(sizes),logical_bytes=sum(r['bytes'] for r in files),
      unique_bytes=sum(sizes.values()),complete_member_readback=True)
    for key in ('logical_files','unique_payloads','logical_bytes','unique_bytes'):same(manifest[key],stats[key],'Archive '+key)
    report=json.loads(saved)
    same((report['schema'],report['status'],report['original_actual_ordinary_calls']),(replay.SCHEMA,'PASS',229),'Archived strict replay')
    same(report['new_native_calls'],0,'Archived no-native boundary')
    same(report['source_reader'],manifest['reader'],'Frozen archived reader')
    by_path={row['original_path']:row for row in files}
    needed=[manifest['replay'],manifest['reader'],manifest['retainer'],*manifest['publication_sources'].values(),
      *report['checked_files']]
    for row in manifest['replay_attempts']:needed.extend((row['report'],row['reader_snapshot']))
    for receipt in needed:
        row=by_path.get(receipt['path']);require(row is not None,'Missing archived dependency '+receipt['path'])
        same((row['bytes'],row['sha256']),(receipt['bytes'],receipt['sha256']),'Archived receipt identity')
    same(manifest['scope'],dict(original_compact_calls=89,actual_capture_calls=25,actual_adapter_calls=115,
      actual_ordinary_calls=229,new_native_calls=0,guest_executions=0,physical_transport_executed=False,
      default_runtime_adopted=False,whole_kernel_owner_stack_proved=False),'Archive scope')
    if summary:
        body=json.loads(Path(summary).read_bytes())
        same((body['archive']['bytes'],body['archive']['sha256']),(path.stat().st_size,sha(path.read_bytes())),'Summary complete archive identity')
        same(body['archive_stats'],stats,'Summary full inventory')
        same(body['replay'],manifest['replay'],'Summary strict reader result')
        same(body['scope'],manifest['scope'],'Summary exact qualification scope')
    return dict(status='PASS',archive=identity(path),**stats)
def extract_archive(path,destination):
    verified=verify_archive(path);destination=Path(destination).resolve()
    require(not destination.exists(),'Fresh portable destination')
    with tarfile.open(path,'r|xz') as archive:
        first=next(iter(archive));same(first.name,'manifest.json','Preflight manifest first')
        manifest_bytes=archive.extractfile(first).read();manifest=json.loads(manifest_bytes)
    plan=source_extraction_plan(manifest,destination)
    # Validate the complete catalog and every reconstructed target before any write.
    destination.mkdir(parents=True)
    seen=set()
    with tarfile.open(path,'r|xz') as archive:
        for member in archive:
            require(member.isfile() and member.mode==0o444 and member.name not in seen,'Regular unique extracted member')
            seen.add(member.name);raw=archive.extractfile(member).read();same(len(raw),member.size,'Complete extracted member')
            if member.name=='manifest.json':
                same(len(seen),1,'Extracted manifest first');same(raw,manifest_bytes,'Stable preflight manifest')
            else:
                require(member.name.startswith('blobs/'),'Extracted blob namespace')
                digest=member.name[6:]
                require(len(digest)==64 and sha(raw)==digest,'Extracted content-addressed payload')
            target=destination/member.name
            require(target.resolve().is_relative_to(destination),'Archive target stays under destination')
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open('xb') as stream:stream.write(raw)
            target.chmod(0o444)
    repo=(destination/'repo').resolve()
    for row,target in plan:
        require(target.resolve().is_relative_to(repo) and target!=repo,'Source target stays under fresh destination/repo')
        raw=(destination/'blobs'/row['sha256']).read_bytes()
        same((len(raw),sha(raw)),(row['bytes'],row['sha256']),'Complete source payload before write')
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open('xb') as stream:stream.write(raw)
        target.chmod(0o444)
    same(sha((destination/'repo/tests/replay_disk_init_exec_capture_prepare_v1.py').read_bytes()),manifest['reader']['sha256'],'Portable exact reader')
    return dict(status='EXTRACTED',destination=str(destination),manifest=identity(destination/'manifest.json'),
      source_root=str(destination/'repo'),archive=verified['archive'],new_native_calls=0,
      extraction_tool=identity(__file__),frozen_producer=manifest['retainer'])

def verify_acquisition(path):
    report=json.loads(Path(path).read_bytes())
    same(report['schema'],'heptakernel.exec-capture-prepare-acquisition.v1','PTY receipt schema')
    require(report['separate_stderr_observed'] is False,'PTY stream boundary')
    rows=report['receipts'];same(len(rows),10,'Every retained PTY completion')
    expected={'adapter-original-stack-rejection':1,'minimum-forwarder-stack-diagnostic':0,
      'compact-first-source-compiler-rejection':1,'compact-full-composition-static':0,'compact-final-build':0,
      'adapter-final-build':0,'compact-89-actual-calls':0,'capture-25-adapter-115-actual-calls':0,
      'saved-reader-no-target-execution':0,'root-independent-saved-reader':0}
    same({r['label'] for r in rows},set(expected),'PTY completion labels')
    observed={}
    for row in rows:
        same((row['tool'],row['requested_offset']),('h_pty_read',0),'Actual complete terminal read')
        require(row['result'].get('isError') is False,'Successful receipt collection')
        data=json.loads(row['result']['content'][0]['text']);status=data['status']
        require(data['output_complete'] and status['output_complete'] and status['state']=='exited','Complete original process exit')
        same(status['exit_code'],expected[row['label']],'Original exit status')
        same(data['offset'],0,'Complete PTY prefix')
        same(data['next_offset'],status['bytes_stored'],'Complete PTY archive range')
        same(status['bytes_stored'],status['bytes_seen'],'No missing process output')
        require(status['capture_error'] is None and not data['truncated_before_offset'] and not data['text_is_lossy'],'Lossless terminal capture')
        raw=bytes.fromhex(data['bytes_hex']);same(len(raw),data['next_offset'],'All actual terminal bytes')
        same(raw.decode(),data['text'],'Terminal text encoding')
        decoded=[]
        for line in data['text'].splitlines():
            if line.startswith('{'):
                try:decoded.append(json.loads(line))
                except json.JSONDecodeError:pass
        observed[row['label']]=dict(session_id=data['session_id'],exit_code=status['exit_code'],
          complete_merged_output_bytes=len(raw),merged_output_sha256=sha(raw))
        if row['label']=='minimum-forwarder-stack-diagnostic':
            require(any(x.get('required_policy_budget')==66832 and x.get('full_composition_passes_stack') is False for x in decoded),'Measured minimum-forwarder rejection')
        if row['label']=='compact-89-actual-calls':
            require(any(x.get('status')=='PASS' and x.get('actual_compact_calls')==89 and x.get('observed_bytes')==91514784 for x in decoded),'Original 89-call completion')
        if row['label']=='capture-25-adapter-115-actual-calls':
            require(any(x.get('status')=='PASS' and x.get('actual_capture_calls')==25 and x.get('actual_adapter_calls')==115 for x in decoded),'Original composition completion')
        if row['label'] in ('saved-reader-no-target-execution','root-independent-saved-reader'):
            require(any(x.get('status')=='PASS' and x.get('original_actual_ordinary_calls')==229 and x.get('new_native_calls')==0 for x in decoded),'Original saved-only completion')
    return dict(receipts=10,complete_original_merged_streams=True,separate_stderr_observed=False,processes=observed)
def retain(report_path,output,review_files=()):
    report_path=Path(report_path).resolve();output=Path(output).resolve();base=ROOT.parent
    require(not output.exists(),'Fresh retention directory')
    with replay.no_execution():report=completed(report_path)
    acquisition=base/'exec-capture-prepare-acquisition-r1.json';pty=verify_acquisition(acquisition)
    paths={Path(row['path']) for row in report['checked_files']}
    paths.update(ROOT/name for name in FILES)
    paths.update((report_path,report_path.with_suffix('.reader.py'),acquisition,base/'exec-capture-prepare-stack-audit-r1.json'))
    for name in TREES:
        directory=base/name;require(directory.is_dir(),'Required original run tree '+name)
        for path in directory.rglob('*'):
            require(not path.is_symlink(),'No symlink in retained evidence')
            if path.is_file():paths.add(path)
    attempts=[]
    for path in sorted(base.glob('exec-capture-prepare-saved-r*.json')):
        data=json.loads(path.read_bytes());same(data['schema'],replay.SCHEMA,'Reader attempt schema')
        snapshot=path.with_suffix('.reader.py');require(snapshot.is_file(),'Reader attempt source snapshot')
        same(sha(snapshot.read_bytes()),data['source_reader']['sha256'],'Actual version for each reader attempt')
        paths.update((path,snapshot));attempts.append(dict(report=identity(path),reader_snapshot=identity(snapshot),status=data['status']))
    reviews=set(Path(p).resolve() for p in review_files)
    for pattern in ('exec-capture-prepare-root-*.json','capture-prepare-root-*.json'):
        reviews.update(base.glob(pattern))
    for path in sorted(reviews):
        require(path.is_file() and path.is_relative_to(base),'Explicit review inside task root')
        paths.add(path)
        snapshot=path.with_suffix('.reader.py')
        if snapshot.is_file():paths.add(snapshot)
    files=[];payloads={}
    for path in sorted(paths,key=str):
        require(path.is_absolute() and path.resolve()==path and not path.is_symlink(),'Canonical retained path '+str(path))
        before=path.stat();require(stat.S_ISREG(before.st_mode),'Regular retained file')
        raw=path.read_bytes();after=path.stat()
        same((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns),
          (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'File stable while retained')
        digest=sha(raw)
        logical='task/'+path.relative_to(base).as_posix() if path.is_relative_to(base) else 'external/'+sha(str(path).encode())+'/'+path.name
        files.append(dict(logical_path=logical,original_path=str(path),bytes=len(raw),sha256=digest,mode=stat.S_IMODE(before.st_mode)))
        if digest not in payloads:payloads[digest]=dict(path=path,bytes=len(raw))
    files.sort(key=lambda row:row['logical_path'])
    scope=dict(original_compact_calls=89,actual_capture_calls=25,actual_adapter_calls=115,actual_ordinary_calls=229,
      new_native_calls=0,guest_executions=0,physical_transport_executed=False,default_runtime_adopted=False,
      whole_kernel_owner_stack_proved=False)
    manifest=dict(format=FORMAT,original_base=str(base),original_source_root=str(ROOT),
      replay=identity(report_path),reader=report['source_reader'],retainer=identity(__file__),
      acquisition=identity(acquisition),original_process_receipts=pty,
      publication_sources={name:identity(ROOT/name) for name in FILES},
      replay_attempts=attempts,independent_reviews=[identity(p) for p in sorted(reviews)],
      complete_current_and_superseded_run_trees=[str(base/name) for name in TREES],
      files=files,logical_files=len(files),unique_payloads=len(payloads),
      logical_bytes=sum(r['bytes'] for r in files),unique_bytes=sum(r['bytes'] for r in payloads.values()),scope=scope,
      capture_parent_report_boundary='Only its explicit ordinary C-double graph is consumed; no real privileged transport library is loaded or included by following that report.',
      source_history='Early candidate sources, exact compile streams, failed gates and reader snapshots remain separate; not requalified against the final source.')
    output.mkdir(parents=True);archive_path=output/'raw-evidence.tar.xz'
    def add(archive,name,raw):
        member=tarfile.TarInfo(name);member.size=len(raw);member.mode=0o444;member.mtime=0;member.uid=member.gid=0
        archive.addfile(member,BytesIO(raw))
    with tarfile.open(archive_path,'w:xz',preset=6,format=tarfile.USTAR_FORMAT) as archive:
        add(archive,'manifest.json',json_bytes(manifest))
        for digest,row in sorted(payloads.items()):
            raw=row['path'].read_bytes();same((len(raw),sha(raw)),(row['bytes'],digest),'Stable complete payload during archive write')
            add(archive,'blobs/'+digest,raw)
    verified=verify_archive(archive_path)
    stats={k:verified[k] for k in ('logical_files','unique_payloads','logical_bytes','unique_bytes','complete_member_readback')}
    summary=dict(schema=SCHEMA,status='PASS',validation_date='2026-12-28',replay=manifest['replay'],
      source_reader=manifest['reader'],archive=identity(archive_path),archive_stats=stats,scope=scope,
      compact=report['compact'],composition=report['composition'],tamper_controls=report['tamper_controls'],
      execution_probes=report['execution_probes'],acquisition=manifest['acquisition'],
      independent_reviews=manifest['independent_reviews'],full_linux_acceptance='HOLD',
      stack_certificate=report['stack_certificate'])
    (output/'summary.json').write_bytes(json_bytes(summary));(output/'README.md').write_text(README)
    inventory={name:identity(ROOT/name) for name in FILES}
    for path in (output/'README.md',output/'summary.json',archive_path):
        inventory[path.relative_to(ROOT).as_posix()]=identity(path)
    (output/'file-manifest.json').write_bytes(json_bytes(dict(schema=SCHEMA+'.file-manifest',files=inventory)))
    return summary
def split_archive(path,parts_file,chunk_bytes=8*1024*1024):
    path=Path(path).resolve();parts_file=Path(parts_file).resolve()
    require(not parts_file.exists() and chunk_bytes>0,'Fresh parts descriptor')
    digest=hashlib.sha256();parts=[];index=0;total=0
    with path.open('rb') as stream:
        while True:
            raw=stream.read(chunk_bytes)
            if not raw:break
            index+=1;target=parts_file.parent/f'raw-evidence.part-{index:03d}'
            with target.open('xb') as out:out.write(raw)
            digest.update(raw);total+=len(raw)
            parts.append(dict(name=target.name,bytes=len(raw),sha256=sha(raw)))
    manifest=dict(schema=SCHEMA+'.parts',archive_name='raw-evidence.tar.xz',bytes=total,sha256=digest.hexdigest(),
      part_bytes_limit=chunk_bytes,parts=parts,complete_reassembly_required=True)
    same((total,digest.hexdigest()),(path.stat().st_size,sha(path.read_bytes())),'Full split archive identity')
    parts_file.write_bytes(json_bytes(manifest));return manifest
def join_parts(parts_file,output):
    parts_file=Path(parts_file).resolve();output=Path(output).resolve();require(not output.exists(),'Fresh reassembly target')
    report=json.loads(parts_file.read_bytes());same(report['schema'],SCHEMA+'.parts','Parts schema')
    digest=hashlib.sha256();total=0
    with output.open('xb') as stream:
        for index,row in enumerate(report['parts'],1):
            same(row['name'],f'raw-evidence.part-{index:03d}','Canonical part order')
            raw=(parts_file.parent/row['name']).read_bytes()
            same((len(raw),sha(raw)),(row['bytes'],row['sha256']),'Every complete part identity')
            require(len(raw)<=report['part_bytes_limit'],'Part size bound')
            stream.write(raw);digest.update(raw);total+=len(raw)
    same((total,digest.hexdigest()),(report['bytes'],report['sha256']),'Complete exact reassembly')
    return dict(status='REASSEMBLED',archive=identity(output),parts=len(report['parts']))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--replay-report',type=Path)
    p.add_argument('--output',type=Path);p.add_argument('--verify-archive',type=Path);p.add_argument('--summary',type=Path)
    p.add_argument('--extract',type=Path);p.add_argument('--destination',type=Path)
    p.add_argument('--split-archive',type=Path);p.add_argument('--parts-file',type=Path)
    p.add_argument('--join-parts',type=Path);p.add_argument('--review-file',type=Path,action='append',default=[])
    a=p.parse_args()
    require(sum(bool(x) for x in (a.replay_report,a.verify_archive,a.extract,a.split_archive,a.join_parts))==1,'Choose one operation')
    if a.verify_archive:result=verify_archive(a.verify_archive,a.summary)
    elif a.extract:
        require(a.destination is not None,'Fresh destination required');result=extract_archive(a.extract,a.destination)
    elif a.split_archive:
        require(a.parts_file is not None,'Parts descriptor path required');result=split_archive(a.split_archive,a.parts_file)
    elif a.join_parts:
        require(a.output is not None,'Fresh archive output required');result=join_parts(a.join_parts,a.output)
    else:
        require(a.output is not None,'Fresh evidence directory required')
        summary=retain(a.replay_report,a.output,a.review_file)
        result=dict(status='RETAINED',archive=summary['archive'],archive_stats=summary['archive_stats'],scope=summary['scope'])
    print(json.dumps(result,sort_keys=True))

README=r"""# Actual capture output to ordinary private preparation

This package closes an ordinary host composition gap. An HIA adapter checks the current capture return before consuming READY, binds the full raw frame and captured window, and calls the ordinary compact private-preparation owner through a real thirteen-object HIA graph.

Pathname and ELF candidate selection remain caller-supplied. Live page publication, address-space switching, the production syscall entry, and default runtime adoption are outside this batch.

## Actual observations

| Campaign | Actual calls | Scope |
| --- | ---: | --- |
| Compact preparation differential | 89 | 83 original cases, four ordinary provider variants, two wrong-caller controls; exact comparison with the original observed roots and guards |
| Owned argv/envp capture | 25 | Actual HIA caller and HIA ownership/planner providers with an explicit C transport double |
| Adapter to private preparation | 115 | 109 primary cases plus six ordinary provider variants through the actual thirteen-object HIA chain |
| Total | 229 | Ordinary host target calls; saved replay repeats none |

The capture graph has three HIA objects and one C transport object. The host invokes capture first and passes its actual return and buffer bytes to the adapter. This does not prove a single-entry kernel-owner stack.

The adapter corpus includes 84 binding, shape, status and provider-refusal cases. It corrupts raw snapshot words, header fields, full-width pointers, table terminators, strings and zero padding. Both the captured generation and the independently supplied expected generation are changed in their high 32 bits. Exact lengths also use full-width values.

Expected generation comes from bytes 272 through 279 of the actual owners buffer observed before that capture call. It is never copied from capture output offset 112. Complete owners bytes are observed before and after and stay unchanged.

Three actual calls reuse the same capture work and private packet allocations: success, a current syscall-number refusal preserving old READY, and recovery. The middle call is refused because its current return is nonzero. Complete root allocations and resident 64-byte guards are retained. The private packet constructor remains an ordinary buffer operation.

## Unchanged stack gate

The original prepare graph required 64432 bytes. A minimal HIA forwarding function required 66832 bytes and failed the unchanged 65536-byte limit. The first complete adapter required 67456 bytes and was rejected before target execution.

The separately named compact prepare owner changes sequencing layout. Its 22 original helper bodies are retained byte for byte, and all eleven downstream objects remain unchanged. The original provider source, object, reports and observations remain frozen.

The final adapter export through compact preparation has an entry-inclusive static peak of 20176 bytes. The original rule, three times that peak plus a 4096-byte reserve, requires 64624 bytes within 65536. Margin is 912 policy bytes, or 304 peak bytes. A future caller needs a complete proof. The separately invoked upstream capture is not a concurrent frame in this stack result.

Qualification retains the original admission limit: 13 objects, 32 ABI records and 18 external relocations. Complete object text, metadata and rel32 binding are checked. The compact differential compares 91514784 actual before/after bytes with original observations.

## Saved replay and retention

The reader checks every return, order, length, complete input and output, actual guard, owner-generation association, C transport event and reuse link. It verifies source/object/library identities and recalculates linked-text relocation bindings. Original provider models are labeled same-original-oracle. The adapter binding model is separately authored Python.

Twenty-three in-memory semantic or identity alterations must be rejected. Four probes verify that target loading, subprocess creation, fork and mmap are blocked. The original complete stack certificate is bound to its source, policy, decoder and linked image, with budget arithmetic checked. Saved replay does not repeat disassembly or compiler execution.

Original native runs, exact compile streams, superseded source snapshots and failures, ten full persistent-PTY completion receipts, and independent root reviews are retained. PTYs merge stdout and stderr. No separate-empty-stderr claim is made for those streams.

The archive starts with manifest.json. Distinct raw file payloads appear under blobs/<sha256>. The catalog preserves original paths, exact byte counts, hashes and modes. Every member and required replay dependency is checked on archive readback. The original capture parent report is preserved as provenance; only its explicit ordinary C-double graph is consumed. No real privileged transport success library is loaded.

A fresh saved replay in the original workspace:

~~~sh
python3 -I -S -B tests/replay_disk_init_exec_capture_prepare_v1.py --host-report /home/qq/heptakernel-b6dee9659703/exec-capture-prepare-host-r1/report.json --output /absolute/new-saved-replay.json
~~~

If published in parts, reassemble every part before archive verification:

~~~sh
python3 -I -S -B tools/retain_disk_init_exec_capture_prepare_v1.py --join-parts validation/native-disk-init-exec-capture-prepare-v1-20261228/archive-parts.json --output /absolute/raw-evidence.tar.xz
python3 -I -S -B tools/retain_disk_init_exec_capture_prepare_v1.py --verify-archive /absolute/raw-evidence.tar.xz
python3 -I -S -B tools/retain_disk_init_exec_capture_prepare_v1.py --extract /absolute/raw-evidence.tar.xz --destination /absolute/portable
~~~

Run the retained reader from extracted source. The original host-report path is a catalog key resolved to retained blobs:

~~~sh
python3 -I -S -B /absolute/portable/repo/tests/replay_disk_init_exec_capture_prepare_v1.py --manifest /absolute/portable/manifest.json --host-report /home/qq/heptakernel-b6dee9659703/exec-capture-prepare-host-r1/report.json --output /absolute/portable/new-saved-replay.json
~~~

The portable verification record states whether access to the original workspace was denied during the completed readback. This package does not adopt a default runtime, execute a guest, write physical pages or publish an executable image. Full Linux acceptance remains HOLD.
"""

if __name__=='__main__':main()
