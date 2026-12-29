#!/usr/bin/env python3
"""Read-only intersection audit for two explicitly requested concurrent commits."""
import hashlib,json,pathlib
BASE=pathlib.Path('/home/qq/heptakernel-b6dee9659703')
ROOT=BASE/'repo'
def receipt(p):
 data=p.read_bytes()
 return {'path':str(p),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
def checked(p,want):
 got=receipt(p)
 assert got['bytes']==want['bytes'] and got['sha256']==want['sha256'],str(p)
 return got
inp=BASE/'exec-capture-prepare-main-compatibility-inputs-r1.json'
data=json.loads(inp.read_bytes())
changes=[]
for row in data['commits']:
 meta=row['commit_metadata']; cmp=row['compare']
 assert meta['sha']==cmp['head'] and meta['parents'][0]['sha']==cmp['base']
 assert cmp['total_commits']==1 and cmp['ahead_by']==1 and cmp['behind_by']==0
 assert not cmp.get('too_large')
 names=set()
 for f in cmp['files']:
  names.add(f['filename'])
  if f.get('previous_filename'): names.add(f['previous_filename'])
 changes.append({'commit':meta['sha'],'parent':meta['parents'][0]['sha'],'files':sorted(names),'file_count':len(cmp['files'])})
closures=[]
for rel,expected,scope,key in [
 ('exec-capture-prepare-host-r1/report.json',305,'composition source_inputs','source_inputs'),
 ('exec-commit-prepare-compact-host-r1/report.json',293,'compact native differential sources','sources'),
 ('exec-capture-prepare-native-r2/report.json',292,'adapter thirteen-object build source_inputs','source_inputs'),
 ('exec-commit-prepare-compact-native-r1/report.json',287,'compact twelve-object build source_inputs','source_inputs')]:
 p=BASE/rel;r=json.loads(p.read_bytes());sources=r[key]
 assert len(sources)==expected
 for name,item in sources.items():
  assert str(ROOT/name)==item['path'],name
  checked(pathlib.Path(item['path']),item)
 closures.append({'scope':scope,'report':receipt(p),'source_count':len(sources),'source_inputs':sources,
 'intersections':[{'commit':row['commit'],'files':sorted(set(sources)&set(row['files']))} for row in changes]})
rp=BASE/'exec-capture-prepare-saved-r1.json'; rr=json.loads(rp.read_bytes())
all_checked={}
for item in rr['checked_files']:
 checked(pathlib.Path(item['path']),item)
 try: name=str(pathlib.Path(item['path']).relative_to(ROOT))
 except ValueError: continue
 all_checked[name]=item
extra={'report':receipt(rp),'total_checked_files':len(rr['checked_files']),'repository_checked_file_count':len(all_checked),
 'intersections':[{'commit':row['commit'],'files':sorted(set(all_checked)&set(row['files']))} for row in changes]}
matches=[z for c in closures for z in c['intersections'] if z['files']]+[z for z in extra['intersections'] if z['files']]
out={'schema':'heptakernel.exec-capture-prepare-concurrent-main-compatibility.v1',
 'status':'NO_REQUESTED_CHANGED_PATH_IN_FROZEN_CLOSURES' if not matches else 'INTERSECTION_REQUIRES_REVIEW',
 'inputs':receipt(inp),'checker':receipt(pathlib.Path(__file__)),'commits':changes,'closures':closures,
 'saved_reader_dependency_check':extra,'new_native_calls':0,'new_guest_executions':0,
 'scope':'Only the two named parent-to-commit file lists were compared. All reported frozen input bytes were reread. No current-main source was substituted, rebuilt, imported or qualified; this is not general current-main compatibility.',
 'frozen_workspace_base':'88be39f'}
dest=BASE/'exec-capture-prepare-main-compatibility-r2.json'
with dest.open('x') as f: json.dump(out,f,indent=2,sort_keys=True);f.write('\n')
print(json.dumps({'output':receipt(dest),'status':out['status'],'closure_counts':[c['source_count'] for c in closures],'matched_paths':matches,'repository_replay_dependencies':len(all_checked)},sort_keys=True))
