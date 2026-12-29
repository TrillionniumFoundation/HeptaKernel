#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split or verify the unchanged capture capsule using bounded Git blobs."""
from __future__ import annotations
import argparse,hashlib,json,sys,tarfile
from io import BytesIO
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Capsule packaging requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import retain_disk_init_production_exec_capture_v1 as retained
SCHEMA='heptakernel.production-exec-capture-archive-parts.v1'
PART_BYTES=65535*128
sha=retained.sha;require=retained.require;same=retained.same
identity=retained.identity
def json_bytes(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

def verify_bytes(raw,receipt,summary):
    require(len(raw)==receipt['bytes'] and sha(raw)==receipt['sha256'],'Complete assembled archive identity')
    manifest=None;found=set();sizes={};replay_raw=None
    with tarfile.open(fileobj=BytesIO(raw),mode='r|xz') as archive:
        for member in archive:
            require(member.isfile() and member.mode==0o444 and member.name not in found,'Archive member')
            found.add(member.name);data=archive.extractfile(member).read()
            require(len(data)==member.size,'Archive member extent')
            if member.name=='manifest.json':
                require(len(found)==1 and manifest is None,'Manifest must be first')
                manifest=json.loads(data);require(manifest['format']==retained.FORMAT,'Archive format')
            else:
                require(manifest is not None and member.name.startswith('blobs/'),'Unexpected archive payload')
                digest=member.name[6:];require(len(digest)==64 and sha(data)==digest,'Archive payload digest')
                sizes[digest]=len(data)
                if digest==manifest['replay']['sha256']:replay_raw=data
    require(manifest is not None and replay_raw is not None,'Missing capsule manifest/replay')
    files=manifest['files'];names=[row['path'] for row in files]
    same(names,sorted(set(names)),'Exact ordered logical files')
    for row in files:
        path=Path(row['path'])
        require(not path.is_absolute() and path.parts and '..' not in path.parts and path.as_posix()==row['path'],
                'Unsafe logical path')
        require(type(row['mode']) is int and 0<=row['mode']<=0o777,'Logical mode')
        require(type(row['bytes']) is int and row['bytes']>=0 and sizes.get(row['sha256'])==row['bytes'],
                'Complete logical file payload')
    same(set(sizes),{row['sha256'] for row in files},'Exact payload inventory')
    stats=dict(logical_files=len(files),unique_payloads=len(sizes),logical_bytes=sum(r['bytes'] for r in files),
               unique_bytes=sum(sizes.values()),complete_member_readback=True)
    for key in ('logical_files','unique_payloads','logical_bytes','unique_bytes'):
        same(manifest[key],stats[key],'Archive aggregate '+key)
    report=json.loads(replay_raw)
    require(report['schema']==retained.replay.SCHEMA and report['status']=='PASS','Saved replay status')
    require(report['new_native_calls']==report['new_guest_executions']==0 and
            report['runtime_qualified'] is report['default_runtime_adopted'] is False,'Execution scope')
    same(report['source_reader'],manifest['reader'],'Frozen reader binding')
    require(manifest['scope']['owned_guest_executed'] is False and
            manifest['scope']['current_native_public_calls']==191 and
            manifest['scope']['default_runtime_modified'] is False,'Capsule scope')
    base=Path(manifest['original_base']);by_path={r['path']:r for r in files}
    required=[manifest['replay'],manifest['reader'],manifest['retainer'],
              *manifest['publication_sources'].values(),*report['checked_files']]
    required.extend(report[k] for k in ('host_report','build_report','vector_build_report','acquisition','reader_snapshot'))
    for attempt in manifest['replay_attempts']:
        required.append(attempt['report'])
        if attempt.get('reader_snapshot'):required.append(attempt['reader_snapshot'])
    for row in required:
        path=Path(row['path'])
        if path.is_relative_to(base):
            actual=by_path.get(path.relative_to(base).as_posix())
            require(actual is not None and actual['bytes']==row['bytes'] and actual['sha256']==row['sha256'],
                    'Missing exact archived dependency')
        else:same(manifest['external_system_tool_identities'].get(str(path)),row,'External tool identity')
    same(summary,retained.summary_for(report,manifest['replay'],receipt,stats),'Original capsule summary')
    return stats

def verify_index(path):
    path=Path(path).resolve();index=json.loads(path.read_bytes())
    require(index['schema']==SCHEMA and index['part_bytes']==PART_BYTES,'Part index format')
    require(index['original_capsule_bytes_changed'] is False and index['native_runs_repeated']==0,
            'Packaging-only scope')
    own=Path(__file__).resolve().read_bytes()
    require(index['packager']['bytes']==len(own) and index['packager']['sha256']==sha(own),'Packager source binding')
    parts=index['parts'];require(len(parts)==3,'Exact part count')
    payloads=[];offset=0
    for number,row in enumerate(parts):
        same(row['name'],'raw-evidence.tar.xz.part-'+str(number).zfill(2),'Ordered part name')
        require(row['offset']==offset and 0<row['bytes']<=PART_BYTES,'Part interval')
        if number<len(parts)-1:require(row['bytes']==PART_BYTES,'Full leading part')
        data=(path.parent/row['name']).read_bytes()
        require(len(data)==row['bytes'] and sha(data)==row['sha256'],'Part exact bytes')
        payloads.append(data);offset+=len(data)
    require(offset==index['archive']['bytes'],'Complete contiguous archive coverage')
    summary_row=index['summary'];same(summary_row['name'],'summary.json','Original summary name')
    summary_raw=(path.parent/summary_row['name']).read_bytes()
    require(len(summary_raw)==summary_row['bytes'] and sha(summary_raw)==summary_row['sha256'],'Original summary identity')
    raw=b''.join(payloads);stats=verify_bytes(raw,index['archive'],json.loads(summary_raw))
    return dict(status='PASS',archive=index['archive'],parts=len(parts),
                complete_part_readback=True,original_capsule_bytes_changed=False,
                native_runs_repeated=0,**stats),raw

def split(archive,summary):
    archive=Path(archive).resolve();summary=Path(summary).resolve()
    require(archive.parent==summary.parent,'Archive and summary directory')
    raw=archive.read_bytes();receipt=identity(archive);summary_raw=summary.read_bytes()
    verify_bytes(raw,receipt,json.loads(summary_raw))
    destination=archive.parent/'archive-index.json';require(not destination.exists(),'Fresh part index required')
    parts=[]
    for number,offset in enumerate(range(0,len(raw),PART_BYTES)):
        name='raw-evidence.tar.xz.part-'+str(number).zfill(2);path=archive.parent/name
        require(not path.exists(),'Fresh part file required')
        data=raw[offset:offset+PART_BYTES];path.write_bytes(data)
        parts.append(dict(name=name,offset=offset,bytes=len(data),sha256=sha(data)))
    require(len(parts)==3,'Expected bounded three-part capsule')
    index=dict(schema=SCHEMA,archive=receipt,parts=parts,part_bytes=PART_BYTES,
        summary=dict(name=summary.name,bytes=len(summary_raw),sha256=sha(summary_raw)),
        packager=identity(__file__),original_capsule_bytes_changed=False,native_runs_repeated=0,
        reason='The transport accepts request bodies up to 16 MiB; each part encodes below that limit.',
        source_packaging_overlay_outside_original_capsule=True)
    destination.write_bytes(json_bytes(index))
    result,_=verify_index(destination);return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path)
    parser.add_argument('--summary',type=Path)
    parser.add_argument('--verify-index',type=Path)
    parser.add_argument('--assemble-output',type=Path)
    args=parser.parse_args()
    if args.verify_index:
        require(args.archive is None and args.summary is None,'Choose parts or complete archive')
        result,raw=verify_index(args.verify_index)
        if args.assemble_output:
            output=args.assemble_output.resolve();require(not output.exists(),'Refuse to overwrite assembly output')
            output.write_bytes(raw);result['assembled_output']=identity(output)
    else:
        require(args.archive is not None and args.summary is not None and args.assemble_output is None,
                'Complete archive and summary required')
        result=split(args.archive,args.summary)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
