#!/usr/bin/env python3
"""Exact current 112/native64/six-guest delta over frozen 111 payload hashes."""
import hashlib,io,json,lzma,stat,tarfile
from pathlib import Path
R=Path('/home/qq/heptakernel-cc6-image-snapshot-v1')
B=Path('/home/qq/heptakernel-cc6-image-plan-boot-v1/capsule-r1')
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def ident(p):
 p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
def main():
 base=json.loads((B/'summary.json').read_bytes());assert base['status']=='PASS'
 assert base['archive']['sha256']=='2270c74933d822e5ec936c262bafeb3da667d78e4abe23b926a870a347ef679b'
 index={}
 for q in json.loads((B/'original-paths.json').read_bytes()):
  k=(q['sha256'],q['bytes'],q['mode'])
  index.setdefault(k,dict(path=q['path'],archive=q.get('external_capsule',base['archive']['path']),member=q['member'],mode=q['mode'],sha256=q['sha256'],bytes=q['bytes']))
 archives={base[k]['path']:base[k] for k in ('archive','external_native_capsule')}
 rt=json.loads((R/'runtime-r1/report.json').read_bytes());gu=json.loads((R/'guests-r1/report.json').read_bytes());na=json.loads((R/'native-r2/report.json').read_bytes());sv=json.loads((R/'saved-r1/report.json').read_bytes())
 assert rt['status']=='BUILT' and gu['status']==na['status']==sv['status']=='PASS'
 assert rt['sealed_inputs']['objects']==112 and rt['boot_stack']['required_stack_bytes']==65056
 assert (gu['guest_boots'],gu['actual_snapshot_calls'],gu['snapshot_bytes_copied'])==(6,4,81920)
 assert (na['subject_calls'],na['positive_calls'])==(64,18)
 rows={};pending=[];parsed=set()
 def add(p,wanted=None,parse=True):
  p=Path(p).resolve();k=str(p);assert p.is_file(),('missing current evidence',k)
  if k in rows:
   if wanted:assert rows[k]['sha256']==wanted['sha256'] and rows[k]['bytes']==wanted.get('bytes',rows[k]['bytes']),(k,'conflicting identity')
   return
  q=ident(p)
  if wanted:assert q['sha256']==wanted['sha256'] and q['bytes']==wanted.get('bytes',q['bytes']),(k,'changed bytes')
  q['mode']=stat.S_IMODE(p.stat().st_mode);old=index.get((q['sha256'],q['bytes'],q['mode']))
  if old:q['base_payload']=old
  rows[k]=q
  if parse and not old and p.suffix=='.json':pending.append(p)
 def visit(v):
  if isinstance(v,dict):
   if isinstance(v.get('path'),str) and v['path'].startswith('/'):
    if isinstance(v.get('object_sha256'),str) and len(v['object_sha256'])==64:add(v['path'],dict(sha256=v['object_sha256']))
    elif isinstance(v.get('sha256'),str) and len(v['sha256'])==64 and isinstance(v.get('bytes'),int):add(v['path'],v)
   for child in v.values():visit(child)
   g=v.get('native_objects')
   if isinstance(g,dict) and isinstance(g.get('paths'),list) and isinstance(g.get('sha256'),list):
    for p,h in zip(g['paths'],g['sha256'],strict=True):add(p,dict(sha256=h))
   out,files=v.get('output'),v.get('output_files')
   if isinstance(out,str) and out.startswith('/') and isinstance(files,dict):
    for n,q in files.items():
     if isinstance(q,dict) and isinstance(q.get('sha256'),str) and isinstance(q.get('bytes'),int):
      rel=Path(n);assert not rel.is_absolute() and '..' not in rel.parts;add(Path(out)/rel,q)
  elif isinstance(v,list):
   for child in v:visit(child)
 for report in (rt,gu):
  for q in report['output_files'].values():add(q['path'],q,False)
  for n,q in report['source_inputs'].items():
   add(q['path'],q,False);assert Path(q['path']).read_bytes()==(Path(report['output'])/'inputs'/n).read_bytes()
 for p,h in zip(rt['native_objects']['paths'],rt['native_objects']['sha256'],strict=True):add(p,dict(sha256=h),False)
 for q in na['source_inputs']+na['artifacts']:add(q['path'],q,False)
 for n in ('source-r1','source-r2','support-r2','native-r1','native-r2','runtime-source-r1','runtime-r1','guests-r1','saved-r1'):
  for p in (R/n).rglob('*'):
   if p.is_file() and not p.is_symlink() and '__pycache__' not in p.parts:add(p,parse=False)
 for n in ('native-r2/report.json','strict-saved-r2.json','runtime-r1/report.json','guests-r1/report.json','saved-r1/report.json'):pending.append(R/n)
 for n in ('native-r1-command.json','native-r2-command.json','support-r2-manifest.json','runtime-r1-command.json','runtime-source-r1-manifest.json','guest-source-r1-identity.json','guests-r1-command.json','unqualified-guest-draft-r1.py','image-snapshot-112-source-manifest-r1.json','image-snapshot-112-delivery-r1.tar.xz','strict-saved-r2.json'):add(R/n,parse=False)
 for p in ('/home/qq/image-snapshot-source-cc6-r1.tar.xz','/home/qq/image-snapshot-112-source-cc6-r1.tar.xz'):add(p,parse=False)
 for j in ('1a2a075abe6-d253-e060','1a2a09b000e-d253-e392','1a2a09d2ddd-d253-e3c9','1a2a0a18282-d253-e44a','1a2a0a3d257-d253-e490','1a2a0a77ee1-d253-e4f8','1a2a0a9abc8-d253-e529'):
  d=Path('/home/qq/.local/state/hepta-runtime-mac-worker/jobs')/j
  for n in ('request.json','started.json','child.json','exit.json','exit.witness.json','stdout.log','stderr.log','stdin.bin'):
   if (d/n).is_file():add(d/n,parse=False)
 for n in ('summary.json','original-paths.json','historical-gaps.json'):add(B/n,parse=False)
 add(__file__,parse=False)
 while pending:
  p=pending.pop();k=str(p)
  if k in parsed:continue
  parsed.add(k);add(p,parse=False)
  if 'base_payload' in rows[k]:continue
  try:v=json.loads(p.read_bytes())
  except (UnicodeDecodeError,json.JSONDecodeError):continue
  visit(v)
 payloads={}
 for p,q in sorted(rows.items()):
  if 'base_payload' in q:continue
  member='payload/'+q['sha256']+'-'+format(q['mode'],'o');q['member']=member
  if member in payloads:assert payloads[member]['bytes']==q['bytes']
  else:payloads[member]=q
 manifest=sorted(rows.values(),key=lambda q:q['path']);needed={}
 for q in manifest:
  if 'base_payload' in q:
   ref=q['base_payload'];needed.setdefault(ref['archive'],{})[ref['member']]=ref
 print(json.dumps(dict(phase='INVENTORIED',paths=len(manifest),embedded_payloads=len(payloads),embedded_bytes=sum(q['bytes'] for q in payloads.values()),base_payloads=sum(map(len,needed.values())))),flush=True)
 verified=[]
 for archive,members in needed.items():
  assert ident(archive)==archives[archive];found=set()
  with tarfile.open(archive,'r|xz') as t:
   for info in t:
    if info.name not in members:continue
    q=members[info.name];assert info.isfile() and info.mode==q['mode'] and info.size==q['bytes']
    assert sha(t.extractfile(info).read())==q['sha256'];found.add(info.name)
  assert found==set(members)
  verified.append(dict(archive=archives[archive],selected_payloads=len(found),selected_bytes=sum(q['bytes'] for q in members.values()),all_selected_payload_bytes_decoded_and_equal=True))
 print(json.dumps(dict(phase='BASE_PAYLOADS_VERIFIED',archives=len(verified))),flush=True)
 inventory=dict(schema='heptakernel.image-snapshot-112-delta-capsule.v1',status='INVENTORIED',scope='exact_current_112_native64_and_six_actual_guests',
  original_paths=len(manifest),embedded_paths=sum('base_payload' not in q for q in manifest),unique_payloads=len(payloads),unique_payload_bytes=sum(q['bytes'] for q in payloads.values()),
  base_original_paths_manifest=ident(B/'original-paths.json'),base_capsules=verified,external_paths=sum('base_payload' in q for q in manifest),
  payload_identity_not_compressed_representation_is_dependency=True,base_historical_gaps=ident(B/'historical-gaps.json'),base_historical_unavailable_files=30,
  historical_gap_reconstruction_claimed=False,current_inputs_outputs_objects_complete=True,
  runtime_report=ident(R/'runtime-r1/report.json'),guest_report=ident(R/'guests-r1/report.json'),native_report=ident(R/'native-r2/report.json'),
  strict_native_saved=ident(R/'strict-saved-r2.json'),guest_saved=ident(R/'saved-r1/report.json'),
  actual_native_calls=64,actual_guest_boots=6,actual_guest_snapshot_calls=4,actual_payload_bytes_copied=81920,new_native_calls=0,new_guest_boots=0,new_compiler_calls=0,
  required_boot_stack=65056,boot_capacity=65536,ownership_handoff_qualified=False,current_main_default_qualified=False)
 out=R/'capsule-r1';out.mkdir();archive=out/'snapshot-evidence-delta.tar.xz';members=[]
 with lzma.LZMAFile(archive,'w',format=lzma.FORMAT_XZ,check=lzma.CHECK_CRC64,filters=[dict(id=lzma.FILTER_LZMA2,preset=6,dict_size=67108864)]) as stream:
  with tarfile.open(fileobj=stream,mode='w|') as t:
   for member,q in sorted(payloads.items()):
    raw=Path(q['path']).read_bytes();assert len(raw)==q['bytes'] and sha(raw)==q['sha256']
    info=tarfile.TarInfo(member);info.mode=q['mode'];info.size=len(raw);info.mtime=0;t.addfile(info,io.BytesIO(raw))
    members.append(dict(member=member,bytes=len(raw),sha256=q['sha256'],mode=q['mode']))
   for n,v in (('original-paths.json',manifest),('archive-members.json',members),('inventory.json',inventory)):
    raw=enc(v);info=tarfile.TarInfo(n);info.size=len(raw);info.mode=0o644;info.mtime=0;t.addfile(info,io.BytesIO(raw))
 decoded=set()
 with tarfile.open(archive,'r|xz') as t:
  for info in t:
   if info.name in payloads:
    q=payloads[info.name];assert info.isfile() and info.mode==q['mode'] and info.size==q['bytes']
    assert sha(t.extractfile(info).read())==q['sha256'];decoded.add(info.name)
   elif info.name=='original-paths.json':assert json.load(t.extractfile(info))==manifest
   elif info.name=='archive-members.json':assert json.load(t.extractfile(info))==members
   elif info.name=='inventory.json':assert json.load(t.extractfile(info))==inventory
   else:raise AssertionError(('unexpected member',info.name))
 assert decoded==set(payloads)
 for q in manifest:
  actual=ident(q['path']);assert actual['sha256']==q['sha256'] and actual['bytes']==q['bytes']
  assert stat.S_IMODE(Path(q['path']).stat().st_mode)==q['mode']
 summary=dict(inventory,status='PASS',archive=ident(archive),packer=ident(__file__),archive_fully_decoded=True,original_paths_and_modes_rechecked=True)
 for n,v in (('summary.json',summary),('original-paths.json',manifest),('archive-members.json',members)):(out/n).write_bytes(enc(v))
 print(json.dumps({k:summary[k] for k in ('status','archive','original_paths','unique_payloads','unique_payload_bytes','external_paths','base_original_paths_manifest')},sort_keys=True),flush=True)
if __name__=='__main__':main()
