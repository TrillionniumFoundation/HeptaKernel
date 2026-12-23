#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve native evidence verbatim; packaging performs no native executions."""
from __future__ import annotations
import argparse,hashlib,json,lzma,os,stat,tarfile
from pathlib import Path,PurePosixPath

def sha(data):return hashlib.sha256(data).hexdigest()
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def identity(path):
 path=Path(path).absolute();s=path.lstat()
 assert stat.S_ISREG(s.st_mode) and s.st_nlink==1,str(path)
 data=path.read_bytes();assert len(data)==s.st_size
 return dict(path=str(path),bytes=len(data),sha256=sha(data),mode=stat.S_IMODE(s.st_mode))

def verify_archive(archive,manifest):
 entries={row['member']:row for row in manifest['files']};assert len(entries)==len(manifest['files'])
 seen=set()
 with tarfile.open(archive,'r:xz') as stream:
  for member in stream:
   assert member.isfile() and member.name in entries and member.name not in seen
   assert not PurePosixPath(member.name).is_absolute() and '..' not in PurePosixPath(member.name).parts
   row=entries[member.name];data=stream.extractfile(member).read()
   assert len(data)==row['bytes'] and sha(data)==row['sha256'] and member.mode==row['mode']
   seen.add(member.name)
 assert seen==set(entries)
 return dict(status='PASS',files=len(seen),unpacked_bytes=sum(row['bytes'] for row in entries.values()),new_native_subject_calls=0,new_compiler_calls=0)

def package(args):
 output=args.output.absolute();output.mkdir(parents=True,exist_ok=False)
 records={};decoded={}
 def add(path,expected=None):
  path=str(Path(path).absolute())
  row=records.get(path)
  if row is None:row=identity(path);records[path]=row
  if expected is not None:assert row['bytes']==expected['bytes'] and row['sha256']==expected['sha256'],path
  return row
 def walk(tree):
  if isinstance(tree,dict):
   if {'path','bytes','sha256'}<=tree.keys() and isinstance(tree['path'],str) and Path(tree['path']).is_absolute():
    if tree.get('codec')=='zlib':
     add(tree['path'],dict(bytes=tree['stored_bytes'],sha256=tree['stored_sha256']))
     signature=(tree['bytes'],tree['sha256'])
     if tree['path'] not in decoded:
      import zlib
      assert 0<=tree['bytes']<=1048576
      inflater=zlib.decompressobj();data=inflater.decompress(Path(tree['path']).read_bytes(),tree['bytes']+1)
      assert inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail
      assert len(data)==tree['bytes'] and sha(data)==tree['sha256'];decoded[tree['path']]=signature
     assert decoded[tree['path']]==signature
    else:add(tree['path'],tree)
   for item in tree.values():walk(item)
  elif isinstance(tree,list):
   for item in tree:walk(item)
 main=Path(args.qualification).absolute();report=json.loads(main.read_bytes())
 assert report['schema']=='heptakernel.task-pair-ownership-v2-prepare-native.v1' and report['status']=='PASS'
 assert report['production_calls']==504 and report['positive_calls']==66 and report['control_calls']==2
 assert report['physical_grants']==report['physical_page_accesses']==report['guest_executions']==0
 add(main);walk(report)
 roots=[Path(path).absolute() for path in args.tree]
 for root in roots:
  assert root.is_dir()
  for path in sorted(root.rglob('*')):
   if '__pycache__' in path.parts:continue
   assert not path.is_symlink(),str(path)
   if path.is_file():add(path)
 for path in args.receipt:
  add(path);walk(json.loads(Path(path).read_bytes()))
 for path in args.extra:add(path)
 add(__file__)
 rows=[]
 for path,row in sorted(records.items()):
  assert identity(path)==row,path
  rows.append(dict(**row,member='roots/'+path.lstrip('/')))
 manifest=dict(schema='heptakernel.ownership-v2-prepare-evidence-manifest.v1',files=rows,
  qualification=identity(main),source_trees=list(map(str,roots)),compressed_raw_roots=len(decoded),
  new_native_subject_calls=0,new_compiler_calls=0,physical_grants=0,
  archive_semantics='Every original file byte, POSIX mode and absolute origin retained; no extraction to origin paths.')
 manifest_path=output/'manifest.json';manifest_path.write_bytes(encoded(manifest))
 (output/'manifest.json.xz').write_bytes(lzma.compress(manifest_path.read_bytes(),preset=6))
 archive=output/'native-evidence.tar.xz'
 with tarfile.open(archive,'x:xz',preset=6) as stream:
  for row in rows:
   path=Path(row['path']);assert identity(path)=={k:v for k,v in row.items() if k!='member'}
   member=tarfile.TarInfo(row['member']);member.size=row['bytes'];member.mode=row['mode'];member.mtime=0
   with path.open('rb') as handle:stream.addfile(member,handle)
 verification=verify_archive(archive,manifest)
 (output/'archive-verification.json').write_bytes(encoded(verification))
 original=main.read_bytes();assert sha(original)==manifest['qualification']['sha256']
 (output/'qualification-report.json.xz').write_bytes(lzma.compress(original,preset=6))
 assert lzma.decompress((output/'qualification-report.json.xz').read_bytes())==original
 result=dict(schema='heptakernel.ownership-v2-prepare-static-publication.v1',status='PASS',
  qualification=identity(main),manifest=identity(manifest_path),archive=identity(archive),
  manifest_compressed=identity(output/'manifest.json.xz'),report_compressed=identity(output/'qualification-report.json.xz'),verification=identity(output/'archive-verification.json'),
  files=len(rows),unpacked_bytes=verification['unpacked_bytes'],production_calls=504,control_calls=2,
  new_native_subject_calls=0,new_compiler_calls=0,physical_grants=0,
  earlier_failed_attempts_in_main_counts=False,full_linux_acceptance='HOLD')
 (output/'report.json').write_bytes(encoded(result));return result

def main():
 p=argparse.ArgumentParser();p.add_argument('--qualification',type=Path);p.add_argument('--output',type=Path)
 p.add_argument('--tree',type=Path,action='append',default=[]);p.add_argument('--receipt',type=Path,action='append',default=[])
 p.add_argument('--extra',type=Path,action='append',default=[]);p.add_argument('--verify-archive',type=Path);p.add_argument('--manifest',type=Path)
 args=p.parse_args()
 if args.verify_archive:
  assert args.manifest and not args.output and not args.qualification
  result=verify_archive(args.verify_archive,json.loads(args.manifest.read_bytes()))
 else:
  assert args.qualification and args.output and not args.manifest;result=package(args)
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
