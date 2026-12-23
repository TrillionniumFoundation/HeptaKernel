#!/usr/bin/env python3
"""Retain the exact 111-object boot experiment and identify ancestor gaps.

The current experiment's output files, inputs, and 111 original objects are
mandatory. An obsolete ancestor's missing temporary files are recorded, never
regenerated or represented as retained. This packer does not execute a subject.
"""
import argparse,hashlib,io,json,stat,tarfile
from pathlib import Path
def encoded(v):return (json.dumps(v,indent=2,sort_keys=True)+'\n').encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def identity(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def main():
 p=argparse.ArgumentParser();p.add_argument('--task-root',required=True,type=Path);p.add_argument('--inventory-only',action='store_true');a=p.parse_args();root=a.task_root.resolve()
 runtime=json.loads((root/'runtime-r2/report.json').read_bytes());guests=json.loads((root/'guests-r1/report.json').read_bytes());saved=json.loads((root/'saved-r1/report.json').read_bytes())
 assert runtime['status']=='BUILT' and guests['status']==saved['status']=='PASS' and guests['guest_boots']==6 and guests['observed_image_plan_calls']==4
 native_root=Path('/home/qq/heptakernel-cc6-image-plan-v1');native_capsule=native_root/'capsule-r1/native-evidence.tar.xz'
 native_available={r['path']:r for r in json.loads((native_root/'capsule-r1/original-paths.json').read_bytes())}
 rows={};pending=[];parsed=set();gaps={};current_origin=None;current_location=[]
 historical_report=Path('/home/qq/heptakernel-2a79-20261221/frame-main43056/runtime-r1/report.json')
 historical_prefix=str(historical_report.parent/'native')+'/'
 def add(path,expected=None,parse=True):
  path=Path(path).resolve();key=str(path)
  if not path.is_file():
   # This is an explicit boundary around two reviewed ancestor reports. It
   # cannot excuse a missing object, source, snapshot, or output of this boot.
   historical_disk_exec=(isinstance(current_origin,str) and current_origin.startswith(historical_prefix)
     and current_origin.endswith('/base-runtime/disk-exec/report.json')
     and current_location==['ordinary_shared_library']
     and path.name=='native_vfs_resident_bridge.so'
     and expected and expected.get('sha256')=='7d3142d13a43096dbe2cb452802122242d4a70627149a2addd17e0b9e015b6f9')
   assert (current_origin==str(historical_report) or historical_disk_exec) and key.startswith(historical_prefix), (key,current_origin,'missing required evidence')
   assert expected and isinstance(expected.get('sha256'),str) and len(expected['sha256'])==64
   item=dict(path=key,sha256=expected['sha256'],bytes=expected.get('bytes'),status='UNAVAILABLE_HISTORICAL_FILE')
   if key in gaps:
    assert {k:gaps[key][k] for k in item}==item
   else:gaps[key]=dict(item,origins=[])
   origin=dict(report=current_origin,json_location=list(current_location))
   if origin not in gaps[key]['origins']:gaps[key]['origins'].append(origin)
   return
  if key in rows:
   if expected:assert expected['sha256']==rows[key]['sha256'] and expected.get('bytes',rows[key]['bytes'])==rows[key]['bytes'], (key,expected,rows[key])
   return
  actual=identity(path)
  if expected:assert actual['sha256']==expected['sha256'] and actual['bytes']==expected.get('bytes',actual['bytes']),(key,'identity changed')
  actual['mode']=stat.S_IMODE(path.stat().st_mode)
  if key in native_available:
   prior=native_available[key];assert actual['sha256']==prior['sha256'] and actual['bytes']==prior['bytes'];actual.update(external_capsule=str(native_capsule),member=prior['member'])
  rows[key]=actual
  if parse and path.suffix=='.json' and key not in parsed:pending.append(path)
 def visit(value,location=()):
  nonlocal current_location
  current_location=list(location)
  if isinstance(value,dict):
   if isinstance(value.get('path'),str) and value['path'].startswith('/'):
    if isinstance(value.get('object_sha256'),str) and len(value['object_sha256'])==64:add(value['path'],dict(sha256=value['object_sha256']))
    elif isinstance(value.get('sha256'),str) and len(value['sha256'])==64 and isinstance(value.get('bytes'),int):add(value['path'],value)
   for k,v in value.items():visit(v,location+(k,))
   current_location=list(location)
   native=value.get('native_objects')
   if isinstance(native,dict) and isinstance(native.get('paths'),list) and isinstance(native.get('sha256'),list):
    for path,digest in zip(native['paths'],native['sha256'],strict=True):add(path,dict(sha256=digest))
   output=value.get('output');files=value.get('output_files')
   if isinstance(output,str) and output.startswith('/') and isinstance(files,dict):
    for name,entry in files.items():
     if isinstance(entry,dict) and isinstance(entry.get('sha256'),str) and isinstance(entry.get('bytes'),int):
      relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts;add(Path(output)/relative,entry)
  elif isinstance(value,list):
   for i,v in enumerate(value):visit(v,location+(i,))
 # These declared inputs and outputs form the qualification scope. Missing
 # files here are fatal even if an ancestor happens to mention the same path.
 for report in (runtime,guests):
  for row in report['output_files'].values():add(row['path'],row,parse=False)
  for name,row in report['source_inputs'].items():
   add(row['path'],row,parse=False)
   assert Path(row['path']).read_bytes()==(Path(report['output'])/'inputs'/name).read_bytes()
 for path,digest in zip(runtime['native_objects']['paths'],runtime['native_objects']['sha256'],strict=True):
  add(path,dict(sha256=digest),parse=False)
 assert len(runtime['native_objects']['paths'])==111
 for name in ('runtime-source-r1','runtime-source-r2','runtime-r1','runtime-r2','guests-r1','saved-r1','genuine-plan-host-case-r1','independent-review-native-validation-r1'):
  for path in (root/name).rglob('*'):
   if path.is_file() and '__pycache__' not in path.parts and not path.is_symlink():add(path,parse=False)
 for name in ('runtime-r2/report.json','guests-r1/report.json','saved-r1/report.json'):pending.append(root/name)
 for name in ('recovered-110-source-manifest.json','recovered-110-source-differences.json','runtime-r2-command.json','guests-r1-command.json','original-qemu-identity.json','image-plan-111-delivery-r1.tar.xz','image-plan-111-source-r2.tar.xz'):
  if (root/name).is_file():add(root/name,parse=False)
 add(Path(__file__),parse=False)
 while pending:
  path=pending.pop();key=str(path)
  if key in parsed:continue
  parsed.add(key)
  try:value=json.loads(path.read_bytes())
  except (UnicodeDecodeError,json.JSONDecodeError):continue
  current_origin=key;visit(value);current_origin=None
 payloads={}
 for key,row in sorted(rows.items()):
  if 'external_capsule' in row:continue
  member='payload/'+row['sha256']+'-'+format(row['mode'],'o');row['member']=member
  if member in payloads:assert payloads[member]['bytes']==row['bytes']
  else:payloads[member]=row
 manifest=sorted(rows.values(),key=lambda r:r['path']);historical_gaps=sorted(gaps.values(),key=lambda r:r['path'])
 inventory=dict(schema='heptakernel.task-pair-image-plan-boot-capsule.v1',status='INVENTORIED',
  original_paths=len(manifest),embedded_paths=sum('external_capsule' not in r for r in manifest),unique_payloads=len(payloads),unique_payload_bytes=sum(r['bytes'] for r in payloads.values()),
  external_native_capsule=identity(native_capsule),external_paths=sum('external_capsule' in r for r in manifest),
  original_report=identity(root/'guests-r1/report.json'),runtime_report=identity(root/'runtime-r2/report.json'),saved_report=identity(root/'saved-r1/report.json'),
  guest_boots=6,planner_calls=4,skipped_plans=2,required_stack_bytes=65056,capacity=65536,new_guest_boots=0,new_native_calls=0,new_compiler_calls=0,
  scope='exact_current_111_object_boot_and_six_original_guests',current_inputs_outputs_objects_complete=True,
  historical_recursive_retention_complete=not historical_gaps,historical_unavailable_files=len(historical_gaps),historical_report=identity(historical_report),
  historical_report_reexecution_claimed=False,ownership_handoff_qualified=False,current_main_default_qualified=False)
 (root/'capsule-inventory-r1.json').write_bytes(encoded(inventory));(root/'capsule-original-paths-r1.json').write_bytes(encoded(manifest));(root/'capsule-historical-gaps-r1.json').write_bytes(encoded(historical_gaps))
 if a.inventory_only:print(json.dumps(inventory,sort_keys=True));return
 out=root/'capsule-r1';out.mkdir(exist_ok=False);archive=out/'boot-evidence.tar.xz';members=[]
 with tarfile.open(archive,'w:xz',preset=3) as t:
  for member,row in sorted(payloads.items()):
   raw=Path(row['path']).read_bytes();assert sha(raw)==row['sha256'] and len(raw)==row['bytes'];info=tarfile.TarInfo(member);info.mode=row['mode'];info.size=len(raw);info.mtime=0;t.addfile(info,io.BytesIO(raw));members.append(dict(member=member,bytes=len(raw),sha256=row['sha256'],mode=row['mode']))
  for name,value in (('original-paths.json',manifest),('archive-members.json',members),('inventory.json',inventory),('historical-gaps.json',historical_gaps)):
   raw=encoded(value);info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o644;t.addfile(info,io.BytesIO(raw))
 with tarfile.open(archive,'r:xz') as t:
  assert set(t.getnames())==set(payloads)|{'original-paths.json','archive-members.json','inventory.json','historical-gaps.json'}
  for member,row in payloads.items():
   info=t.getmember(member);assert info.isfile() and info.mode==row['mode'];raw=t.extractfile(info).read();assert sha(raw)==row['sha256'] and len(raw)==row['bytes']
  assert json.load(t.extractfile('original-paths.json'))==manifest
  assert json.load(t.extractfile('historical-gaps.json'))==historical_gaps
 for row in manifest:
  actual=identity(row['path']);assert actual['sha256']==row['sha256'] and actual['bytes']==row['bytes']
 summary=dict(inventory,status='PASS',archive=identity(archive),original_paths_rechecked=True,archive_fully_decoded=True,packer=identity(__file__))
 for name,value in (('summary.json',summary),('original-paths.json',manifest),('archive-members.json',members),('historical-gaps.json',historical_gaps)):(out/name).write_bytes(encoded(value))
 print(json.dumps({k:summary[k] for k in ('status','archive','original_paths','unique_payloads','unique_payload_bytes','external_paths','external_native_capsule')},sort_keys=True))
if __name__=='__main__':main()
