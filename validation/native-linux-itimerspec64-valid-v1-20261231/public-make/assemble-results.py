from pathlib import Path
import hashlib,json,os,shlex,stat
root=Path("/tmp/heptakernel-0095-itimerspec64-valid-v1-public-make-r1")
plan=json.loads((root/'preparation/frozen-render-plan.json').read_bytes())
def pin(path):
 b=path.read_bytes()
 return {'path':str(path),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),'mode':stat.S_IMODE(path.stat().st_mode)}
results=[];names=['capture-command.py','preparation/frozen-render-plan.json','preparation/local-input-unavailability.json']
names += ['worktree/'+r['path'] for r in plan['source_files']]
for s in plan['specs']:
 cap=root/'captures-r2'/s['name'];p=json.loads((cap/'process.json').read_bytes());req=json.loads((cap/'request.json').read_bytes())
 assert p['exit']==s['wanted_exit'] and p['terminal_observed'] is True and p['process_group_stopped'] is True and p['error'] is None
 assert type(p['pid']) is int and p['pid']>0 and req['argv']==s['argv'] and '--just-print' in req['argv']
 out=(cap/'stdout').read_text();err=(cap/'stderr').read_text();lines=[x for x in out.splitlines() if x.strip()]
 if s['wanted_exit']==0:
  assert err=='' and len(lines)==s['recipe_lines']
  assert shlex.split(lines[-1])==[s['python'],'-I','-S','-B','tests/test_linux_itimerspec64_valid_v1_native.py']+s['driver_args']
 else:
  assert out=='' and 'Set '+s['missing'] in err and 'Stop.' in err
 results.append({'name':s['name'],'expected_exit':s['wanted_exit'],'observed_exit':p['exit'],'pid':p['pid'],'elapsed_ns':p['elapsed_ns'],'recipe_lines':len(lines),'driver_argv':shlex.split(lines[-1]) if s['wanted_exit']==0 else None,'request':pin(cap/'request.json'),'process':pin(cap/'process.json'),'stdout':pin(cap/'stdout'),'stderr':pin(cap/'stderr')})
 names += ['captures-r2/'+s['name']+'/'+f for f in ('request.json','process.json','stdout','stderr')]
 names += ['requests/'+s['name']+'.json','requests-r2/'+s['name']+'.json']
for r in plan['source_files']:
 p=root/'worktree'/r['path'];a=pin(p)
 assert all(a[k]==r[k] for k in ('bytes','sha256','git_blob','mode'))
assert len(results)==11 and sum(r['recipe_lines'] for r in results)==14
report={'schema':'heptakernel.itimerspec64-valid.public-Make-checks.v1','status':'PASS','source_files':plan['source_files'],'Make_commands':11,'successful_renderings':4,'expected_missing_argument_refusals':7,'rendered_recipe_lines':14,'recipe_execution':0,'root_Makefile_parsed':False,'native_calls':0,'compilers':0,'decoders':0,'guests':0,'earlier_failed_Python_launches_before_Make':4,'commands':results,'make_executable':pin(Path('/usr/bin/make').resolve()),'full_linux_acceptance':'HOLD'}
members=[]
for name in names:
 p=root/name;members.append({'relative_path':name,**pin(p),'content_utf8':p.read_text()})
history={'schema':'heptakernel.itimerspec64-valid.public-Make-complete-files.v1','status':'PASS','member_count':len(members),'member_bytes':sum(r['bytes'] for r in members),'report':report,'members':members}
for filename,value in [('report.json',report),('complete-execution-files.json',history)]:
 p=root/filename
 with p.open('x') as f:f.write(json.dumps(value,sort_keys=True,indent=2)+'\n')
print(json.dumps({'status':report['status'],'Make_commands':11,'successful_renderings':4,'expected_refusals':7,'rendered_recipe_lines':14,'members':len(members),'files':[pin(root/'report.json'),pin(root/'complete-execution-files.json')]}))
