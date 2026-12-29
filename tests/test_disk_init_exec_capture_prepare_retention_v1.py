#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved-data controls for canonical original paths and extraction confinement."""
from __future__ import annotations
import argparse,copy,hashlib,json,os,sys,tarfile
from io import BytesIO
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import retain_disk_init_exec_capture_prepare_v1 as retain
def identity(path):
    raw=Path(path).read_bytes()
    return {'path':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    a=parser.parse_args();output=a.output.resolve()
    if output.exists():raise ValueError('Fresh control output required')
    output.mkdir(parents=True)
    with tarfile.open(a.archive,'r|xz') as archive:
        first=next(iter(archive))
        assert first.name=='manifest.json'
        manifest_raw=archive.extractfile(first).read();manifest=json.loads(manifest_raw)
    source=manifest['original_source_root']
    original=next(r['original_path'] for r in manifest['files'] if r['original_path'].startswith(source+'/src/'))
    cases=[
      ('source-relative','source','repo','Canonical absolute original_source_root'),
      ('source-parent','source',source+'/../repo','Canonical absolute original_source_root'),
      ('source-dot','source',source+'/./','Canonical absolute original_source_root'),
      ('source-double-slash','source',source.replace('/repo','//repo'),'Canonical absolute original_source_root'),
      ('source-filesystem-root','source','/','Non-root original_source_root'),
      ('original-relative','original','src/escaped.hepta','Canonical absolute original_path'),
      ('original-parent-escape','original',source+'/../../outside-source-file.hepta','Canonical absolute original_path'),
      ('original-dot','original',source+'/./src/escaped.hepta','Canonical absolute original_path'),
      ('original-double-slash','original',source+'//src/escaped.hepta','Canonical absolute original_path'),
      ('original-leading-double-slash','original','/'+original,'Canonical absolute original_path'),
      ('original-nul','original',original+'\0suffix','Canonical absolute original_path')]
    checking=[False];mutations=[];execution=[]
    write_flags=os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND
    mutation_events={'os.mkdir','os.remove','os.rmdir','os.rename','os.replace','os.link','os.symlink','os.chmod','os.chown'}
    def audit(event,args):
        if event.startswith('ctypes.dl') or event in {'subprocess.Popen','os.fork','os.forkpty','os.exec','os.posix_spawn','mmap.__new__'}:
            execution.append(event);raise AssertionError('Execution forbidden in extraction control')
        if not checking[0]:return
        write=event in mutation_events
        if event=='open':
            mode=args[1] if len(args)>1 else None;flags=args[2] if len(args)>2 else 0
            write=(isinstance(mode,str) and any(c in mode for c in 'wax+')) or (isinstance(flags,int) and bool(flags&write_flags))
        if write:
            mutations.append({'event':event,'args':repr(args)})
            raise AssertionError('Filesystem mutation attempted before malformed-catalog refusal')
    sys.addaudithook(audit)
    rows=[]
    for index,(name,field,value,error) in enumerate(cases):
        body=copy.deepcopy(manifest)
        if field=='source':body['original_source_root']=value
        else:
            row=next(r for r in body['files'] if r['original_path']==original);row['original_path']=value
        bad=output/(name+'.tar.xz')
        raw=(json.dumps(body,indent=2,sort_keys=True)+'\n').encode()
        with tarfile.open(bad,'w:xz',preset=6,format=tarfile.USTAR_FORMAT) as archive:
            member=tarfile.TarInfo('manifest.json');member.size=len(raw);member.mode=0o444;member.mtime=0
            archive.addfile(member,BytesIO(raw))
        destination=output/('destination-'+name);before=sorted(str(p.relative_to(output)) for p in output.rglob('*'))
        checking[0]=True
        try:
            retain.extract_archive(bad,destination)
        except ValueError as exc:
            observed=str(exc)
        else:raise AssertionError('Malformed catalog accepted: '+name)
        finally:checking[0]=False
        assert error in observed,(name,observed)
        after=sorted(str(p.relative_to(output)) for p in output.rglob('*'))
        assert before==after and not destination.exists() and not mutations and not execution
        rows.append({'index':index,'name':name,'field':field,'malformed_value':value,
          'expected_rejection':error,'actual_rejection':observed,'archive':identity(bad),
          'destination':str(destination),'destination_created':False,'filesystem_mutation_attempts':0})
    report={'schema':'heptakernel.exec-capture-prepare-extractor-path-controls.v1','status':'PASS',
      'source':identity(Path(__file__)),'fixed_retainer':identity(Path(retain.__file__)),
      'frozen_archive':identity(a.archive),'frozen_producer':manifest['retainer'],
      'original_manifest_bytes':len(manifest_raw),'original_manifest_sha256':hashlib.sha256(manifest_raw).hexdigest(),
      'controls':rows,'rejected':len(rows),'filesystem_mutation_attempts':mutations,'execution_attempts':execution,
      'outside_files_created':0,'new_native_calls':0,'new_guest_executions':0,
      'scope':'Malformed catalogs contain the exact original catalog with one path field changed and no payload members. The exact canonical-path error must occur while reading the first manifest, before payload requirements and before any filesystem mutation. The immutable complete archive is checked separately by the fixed verifier and extractor.'}
    p=output/'report.json'
    with p.open('x') as stream:json.dump(report,stream,indent=2,sort_keys=True);stream.write('\n')
    print(json.dumps({'status':'PASS','rejected':len(rows),'outside_files_created':0,'report':identity(p)},sort_keys=True))
if __name__=='__main__':main()
