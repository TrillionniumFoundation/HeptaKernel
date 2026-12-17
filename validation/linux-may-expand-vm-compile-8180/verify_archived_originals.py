#!/usr/bin/env python3
"""Decode preserved transport and compare every original byte; no code loading."""
from pathlib import Path
import base64
import hashlib
import io
import json
import tarfile

ROOT=Path('/workspace/scratch/8180d1087e74/heptakernel-8180/vm-expand-compile-seal')

def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def need(value,message):
 if not value:raise ValueError(message)

def main():
 manifest_raw=(ROOT/'export/archive-manifest.json').read_bytes()
 need(identity(manifest_raw)['git_blob']=='c89afc6768294520ed04dcda8734bb441c8eb1a6','fixed manifest bytes')
 manifest=json.loads(manifest_raw);parts=sorted(manifest['parts'],key=lambda p:p['raw_offset'])
 chunks=[];offset=0
 for part in parts:
  raw=Path(part['local_path']).read_bytes()
  need(identity(raw)==dict(bytes=part['bytes'],sha256=part['sha256'],git_blob=part['sha']),'full original transport bytes')
  need(raw.endswith(b'\n') and b'\n' not in raw[:-1],'canonical one-line base64')
  decoded=base64.b64decode(raw[:-1],validate=True)
  need(base64.b64encode(decoded)+b'\n'==raw and identity(decoded)==part['raw_chunk'],'full chunk decoded identity')
  need(part['raw_offset']==offset,'consecutive complete parts');offset+=len(decoded);chunks.append(decoded)
 archive=b''.join(chunks)
 need(identity(archive)==manifest['archive'] and archive==(ROOT/'export/originals.tar.gz').read_bytes(),
      'full reconstructed archive bytes')
 need(len(archive)==1083032 and identity(archive)['sha256']=='09e0380041e31ca4a17a6dbad635476e9d203e08db8e6e42c8168388b49fbbd9',
      'fixed original archive identity')
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tar:
  members=tar.getmembers();names=[m.name for m in members]
  need(len(members)==55 and len(names)==len(set(names)) and all(m.isfile() and m.mode==0o600 for m in members),
       'complete regular nonexecutable member inventory')
  need(set(names)=={r['archive_member'] for r in manifest['files']}|{'custody.json'},'exact archive member names')
  custody_raw=tar.extractfile('custody.json').read();need(identity(custody_raw)==manifest['custody'],'full custody bytes')
  custody=json.loads(custody_raw)
  need(custody['original_files']==manifest['files'] and custody['spec']==identity((ROOT/'export-specification.json').read_bytes()),
       'full original path/identity map and export specification')
  need(len(custody['original_files'])==82 and custody['original_json_reserialized'] is False,'complete original file count and raw JSON scope')
  total=0
  for row in manifest['files']:
   raw=tar.extractfile(row['archive_member']).read();local=Path(row['original_path']).read_bytes()
   need(raw==local and identity(raw)=={k:row[k] for k in ['bytes','sha256','git_blob']},'complete original member '+row['logical_path'])
   total+=len(raw)
 report=dict(schema='heptakernel.linux-may-expand-vm-archive-readback.v1',status='PASS',
  method='Full byte equality of previously remotely-read-back transport with every original member; no program import or execution.',
  verifier=identity(Path(__file__).read_bytes()),archive=identity(archive),archive_manifest=identity(manifest_raw),
  transport_parts=len(parts),archive_members=55,original_files=82,logical_original_bytes_compared=total,
  raw_JSON_preserved=True,all_member_bytes_equal=True,compiler_calls=0,linker_calls=0,source_model_entries=0,
  subject_entries=0,provider_entries=0,library_loads=0,guest_executions=0,runtime_activation=False)
 raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();path=ROOT/'archive-readback.json';created=False
 try:
  with path.open('xb') as f:created=True;f.write(raw)
  path.chmod(0o600);need(path.read_bytes()==raw,'full readback receipt bytes')
 except BaseException:
  if created:path.unlink(missing_ok=True)
  raise
 print(json.dumps(dict(status='PASS',report=identity(raw),files=82,archive_members=55,parts=len(parts))))

if __name__=='__main__':main()
