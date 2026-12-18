#!/usr/bin/env python3
"""Freeze exact original 162/164 evidence for a validation-only publication."""
from pathlib import Path
import hashlib,io,json,os,stat,tarfile
BASE=Path('/workspace/scratch/284970d60e09')
PUB=BASE/'publication168'
FILES=PUB/'files'
AUDIT=BASE/'rusage-evidence-audit168'
PREFIX='validation/task-rusage-values-native-20261217/local162-164/'
PARENT='fb652be1b2b32a913b91360847f7435fbcce01a4'
TREE='6358d9813284c1314a1bc9a84b53b6b491475f99'
def digest(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def identity(path):return dict(path=str(path),**digest(path.read_bytes()))
def write(path,raw):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 assert path.read_bytes()==raw
 return identity(path)
def json_new(path,value):return write(path,(json.dumps(value,sort_keys=True,indent=2)+'\n').encode())
def tree_from_leaves(leaves):
 root={}
 for row in leaves:
  parts=row['path'].split('/');cursor=root
  for part in parts[:-1]:
   assert part and part not in ('.','..')
   cursor=cursor.setdefault(part,{})
   assert isinstance(cursor,dict)
  name=parts[-1];assert name not in cursor
  cursor[name]=(row['mode'],row['type'],row['sha'])
 entries=[]
 def close(node,prefix):
  payload=b''
  for name,value in sorted(node.items(),key=lambda pair:pair[0].encode()+(b'/' if isinstance(pair[1],dict) else b'')):
   if isinstance(value,dict):
    sha=close(value,prefix+name+'/');mode='040000';kind='tree'
   else:mode,kind,sha=value
   payload+=(mode.lstrip('0') or '0').encode()+b' '+name.encode()+b'\0'+bytes.fromhex(sha)
   entries.append(dict(path=prefix+name,mode=mode,type=kind,sha=sha))
  return hashlib.sha1(b'tree '+str(len(payload)).encode()+b'\0'+payload).hexdigest()
 sha=close(root,'')
 return dict(sha=sha,tree=sorted(entries,key=lambda r:r['path']),truncated=False)

def main():
 FILES.mkdir(parents=True,exist_ok=False)
 report=json.loads((AUDIT/'attempt01/report.json').read_bytes())
 assert report['status']=='ORIGINAL_RESOURCE_NATIVE_EVIDENCE_PASS'
 originals={p:dict(row) for p,row in report['original_input_identities'].items()}
 for directory in (BASE/'local-rusage-build162',BASE/'local-rusage-host164'):
  for p in sorted(directory.rglob('*')):
   if p.is_file():
    assert not p.is_symlink()
    row=identity(p.resolve())
    if row['path'] in originals:assert row==originals[row['path']]
    originals[row['path']]=row
 groups={'original-evidence.tar.xz':{},'original-runtime-bytes.tar.xz':{}}
 for name,row in originals.items():
  p=Path(name)
  assert 'PRIVATE' not in p.name and 'source-only-ci174' not in str(p) and 'source-ci-observation142' not in str(p)
  raw=p.read_bytes();assert digest(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
  if p.is_relative_to(BASE):
   group='original-evidence.tar.xz';member='workspace/'+str(p.relative_to(BASE))
  elif p.is_relative_to('/tmp/heptakernel-284970-rusage-build162'):
   group='original-evidence.tar.xz';member='native-build162/'+str(p.relative_to('/tmp/heptakernel-284970-rusage-build162'))
  else:
   assert p.is_relative_to('/usr/bin') or p.is_relative_to('/opt/codex/runtimes')
   group='original-runtime-bytes.tar.xz';member='runtime/'+str(p).lstrip('/')
  assert member not in groups[group]
  groups[group][member]=dict(original_path=str(p),mode=oct(stat.S_IMODE(p.stat().st_mode)),**digest(raw))
 assert len(groups['original-runtime-bytes.tar.xz'])==7
 archives={}
 for filename,rows in groups.items():
  path=FILES/filename
  with tarfile.open(path,'x:xz',preset=6) as tf:
   for member,row in sorted(rows.items()):
    raw=Path(row['original_path']).read_bytes();assert digest(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
    info=tarfile.TarInfo(member);info.size=len(raw);info.mode=int(row['mode'],8);info.mtime=0
    tf.addfile(info,io.BytesIO(raw))
  with tarfile.open(path,'r:xz') as tf:
   assert tf.getnames()==sorted(rows)
   for member in tf:
    assert member.isfile()
    row=rows[member.name];raw=tf.extractfile(member).read()
    assert digest(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
    assert raw==Path(row['original_path']).read_bytes()
  archives[filename]=dict(file=identity(path),members=len(rows),original_bytes=sum(r['bytes'] for r in rows.values()),
   complete_payload_readback=True,archive_headers_normalized=True)
 json_new(FILES/'original-evidence-members.json',dict(schema='heptakernel.rusage168-original-member-map.v1',
  archives=archives,members=groups,source_reports_rebased=False,private_download_receipts_included=False,
  original_input_count=len(originals),source_CI174_included=False))

 copies={
  'independent-audit.json':AUDIT/'attempt01/report.json',
  'audit-originals.py':AUDIT/'audit-originals.py',
  'audit.stdout':AUDIT/'check-attempt01.stdout','audit.stderr':AUDIT/'check-attempt01.stderr',
  'audit.exit':AUDIT/'check-attempt01.exit','audit-tool-original.json':AUDIT/'check-attempt01-tool.original.json',
  'build162-report.original.json':BASE/'local-rusage-build162/report.json',
  'build162-terminal.original.json':BASE/'local-rusage-build162/terminal-tool-original.json',
  'build162-plan.original.json':BASE/'local-rusage-build162/plan.json',
  'build162-driver.py':BASE/'local-rusage-build162/driver.py',
  'host164-report.original.json':BASE/'local-rusage-host164/report.json',
  'host164-terminal.original.json':BASE/'local-rusage-host164/terminal-tool-original.json',
  'host164-plan.original.json':BASE/'local-rusage-host164/plan.json',
  'host164-driver.py':BASE/'local-rusage-host164/driver.py',
  'native-report.original.json':Path('/tmp/heptakernel-284970-rusage-build162/execution01/native/report.json'),
  'host-report.original.json':BASE/'local-rusage-host164/execution01/host/report.json',
  'source-binding164.original.json':BASE/'local-rusage-host164/source-binding.json',
  'source-manifest162.original.json':BASE/'local-rusage-build162/source-manifest.json',
  'source-peer148.original.json':BASE/'rusage148-full-peer-formatter107/independent-source-review.json',
  'driver-peer162.original.json':BASE/'rusage162-driver-peer-formatter107/independent-driver-source-review.json',
  'driver-peer164-root.original.json':BASE/'local-rusage-host164/root-independent-review.json',
  'prepare-publication.py':Path(__file__).resolve(),
 }
 for name,path in copies.items():write(FILES/name,path.read_bytes())
 write(FILES/'README.md',(PUB/'README.source.md').read_bytes())
 before={p.name:identity(p) for p in sorted(FILES.iterdir()) if p.is_file()}
 json_new(FILES/'bundle-manifest.json',dict(schema='heptakernel.rusage168-publication-bundle.v1',
  publication_parent_owner_commit=PARENT,publication_parent_owner_tree=TREE,
  executed_source_baseline_commit=report['source_and_tool_inputs']['baseline_commit'],
  executed_source_baseline_tree=report['source_and_tool_inputs']['baseline_tree'],
  only_validation_additions=True,prefix=PREFIX,originals_modified=False,
  excludes_manifest_self=True,files=before,scope='162 native build/verify and 164 ordinary host/saved evidence',
  unrelated_CI174_included=False,full_linux_acceptance='HOLD'))
 uploads=[]
 for p in sorted(FILES.iterdir()):
  assert p.is_file()
  uploads.append(dict(local_path=str(p),remote_path=PREFIX+p.name,mode='100644',type='blob',**digest(p.read_bytes())))
 expected_parent=json.loads((BASE/'publication170/expected-full-tree.json').read_bytes())
 assert expected_parent['sha']==TREE and expected_parent['truncated'] is False and len(expected_parent['tree'])==9428
 old_leaves=[{k:r[k] for k in ('path','mode','type','sha')} for r in expected_parent['tree'] if r['type']!='tree']
 assert len(old_leaves)==8689
 recomputed=tree_from_leaves(old_leaves)
 assert recomputed['sha']==TREE
 assert {r['path']:r for r in recomputed['tree']}=={r['path']:{k:r[k] for k in ('path','mode','type','sha')} for r in expected_parent['tree']}
 paths={r['path'] for r in old_leaves};assert len(paths)==len(old_leaves)
 assert all(u['remote_path'] not in paths for u in uploads)
 additions=[dict(path=u['remote_path'],mode=u['mode'],type=u['type'],sha=u['git_blob']) for u in uploads]
 final=tree_from_leaves(old_leaves+additions)
 tree_id=json_new(PUB/'expected-full-tree.json',final)
 manifest=dict(schema='heptakernel.validation-only-publication168.v1',
  repository='TrillionniumFoundation/HeptaKernel',branch='codex/hia-task-wait-observe-284970-candidate97',
  parent_commit=PARENT,base_tree=TREE,expected_tree=final['sha'],
  old_leaf_count=len(old_leaves),added_leaf_count=len(uploads),new_leaf_count=len(old_leaves)+len(uploads),
  expected_full_tree=tree_id,all_existing_leaves_unchanged=True,no_source_or_workflow_changes=True,
  files=uploads,total_upload_bytes=sum(u['bytes'] for u in uploads),archives=archives,
  audit_report=identity(FILES/'independent-audit.json'),refs_modified=False)
 manifest_id=json_new(PUB/'upload-manifest.json',manifest)
 for row in uploads:
  assert digest(Path(row['local_path']).read_bytes())=={k:row[k] for k in ('bytes','sha256','git_blob')}
 print(json.dumps(dict(status='PUBLICATION_PACKAGE_FROZEN',manifest=manifest_id,
  expected_tree=final['sha'],files=len(uploads),bytes=manifest['total_upload_bytes'],
  original_files=len(originals),archives=archives),sort_keys=True))
if __name__=='__main__':main()
