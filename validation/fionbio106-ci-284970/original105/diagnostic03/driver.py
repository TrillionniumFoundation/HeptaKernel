import hashlib,json,os,re,shutil,subprocess,time,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/native105-4b95e1d0c83c')
ROOT=D/'source';OUT=Path('/data/heptakernel-284970-build/native105-make-diagnostic03')
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def save(name,x):(OUT/name).write_text(json.dumps(x,indent=2,sort_keys=True)+'\n')
def command(name,argv,timeout=35):
 started=time.monotonic();wrapped=['bwrap','--die-with-parent','--ro-bind','/','/','--bind',str(OUT),str(OUT),'--chdir',str(ROOT),'--',*argv]
 row=dict(name=name,argv=argv,namespace_argv=wrapped,cwd=str(ROOT))
 with (OUT/(name+'.stdout')).open('xb') as out,(OUT/(name+'.stderr')).open('xb') as err:
  proc=subprocess.Popen(wrapped,stdin=subprocess.DEVNULL,stdout=out,stderr=err,env=dict(os.environ,PATH='/usr/sbin:/usr/bin:/sbin:/bin',TMPDIR=str(OUT/'tmp')));row['pid']=proc.pid
  try:row['exit_code']=proc.wait(timeout)
  except subprocess.TimeoutExpired:proc.kill();proc.wait();row.update(exit_code=124,timed_out=True)
 row.update(duration_seconds=time.monotonic()-started,stdout=identity(OUT/(name+'.stdout')),stderr=identity(OUT/(name+'.stderr')));save(name+'.json',row);return row
OUT.mkdir();(OUT/'tmp').mkdir()
report=dict(schema='heptakernel.make105-readonly-dryrun-diagnostic.v3',status='RUNNING',commands=[],native_compilations=0,guest_executions=0,old_files_modified=False)
try:
 status=D/'evidence/complete-gates01/02-extra-plan.status.json';freeze=D/'evidence/source-freeze-before.json'
 assert identity(status)['sha256']=='30770ab682421ce159becdb21834c8eb3ca11fbdc172a1e5267b2c92878b1b7d'
 assert identity(freeze)['sha256']=='1f4826a00c79b7df987da2fafec019d04755d804ca6380f564ce8e2155ecd6dc'
 original=json.loads(status.read_bytes());frozen=json.loads(freeze.read_bytes())
 prior=Path('/data/heptakernel-284970-build/native105-make-diagnostic01/report.json')
 assert identity(prior)['sha256']=='8c96699c0bb882426a5eb6d7ef5043f2fe36c45629c6c1dcd6b75dafd46e89f9'
 previous=json.loads(prior.read_bytes())
 assert previous['status']=='OBSERVED' and previous['source_files_unchanged'] is True and previous['no_recursive_recipes'] is True and not previous['parse_side_effects']
 assert previous['commands'][-1]['name']=='exact-original-dryrun' and previous['commands'][-1]['exit_code']==139
 report['previous_diagnostic']=identity(prior)
 report['original_failure_replayed_again']=False

 assert original['exit_code']==-11 and original['cwd']==str(ROOT)
 assert frozen['source_commit']=='4b95e1d0c83c5f56b354b31bd09b1ad672deb6be'
 argv=original['argv'];assert argv[:8]==['make','--dry-run','--trace','--no-print-directory','--no-print-directory','--output-sync=target','--keep-going','--jobs=3']
 assert argv[8]=='test-disk-init-nonblock-qualification'
 expected={'test-disk-init-nonblock-qualification':['test-disk-init-nonblock-binding','test-disk-init-nonblock-transport','test-disk-init-nonblock-runtime'],'test-disk-init-nonblock-binding':['disk-init-nonblock-runtime'],'test-disk-init-nonblock-transport':['disk-init-nonblock-runtime'],'test-disk-init-nonblock-runtime':['disk-init-nonblock-runtime'],'disk-init-nonblock-runtime':[]}
 sources={};definitions={};side_effects=[];phony=set()
 for name,wanted in frozen['all_files'].items():
  if name!='Makefile' and not name.endswith('.mk'):continue
  p=ROOT/name;actual=identity(p);assert all(actual[k]==wanted[k] for k in ('bytes','sha256','git_blob_sha1')),name;sources[name]=actual;current=None
  for number,line in enumerate(p.read_text().splitlines(),1):
   if not line.startswith('\t') and not line.lstrip().startswith('#') and re.search(r'\$[({](?:shell|file)\b|^\s*load\s|^[A-Za-z0-9_]+\s*!=',line):side_effects.append(dict(path=name,line=number,text=line))
   if line.startswith('.PHONY:'):phony.update(line.split(':',1)[1].split())
   if line and not line.startswith(('\t',' ','#')) and ':' in line:
    left,right=line.split(':',1)
    if left in expected:
     assert left not in definitions;definitions[left]=dict(path=name,line=number,prerequisites=right.strip().split(),recipes=[]);current=left
    else:current=None
   elif line.startswith('\t') and current:definitions[current]['recipes'].append(line)
   elif line and not line.startswith(('#','\t',' ')):current=None
 report.update(makefiles=sources,selected_graph=definitions,parse_side_effects=side_effects,original_status=identity(status))
 assert not side_effects,side_effects
 assert set(definitions)==set(expected)
 for name,deps in expected.items():
  assert definitions[name]['prerequisites']==deps and name in phony,name
  assert all('$(MAKE)' not in line and '${MAKE}' not in line and not line.lstrip().startswith('+') for line in definitions[name]['recipes'])
 assert not any(k in os.environ for k in ('MAKEFLAGS','MFLAGS','GNUMAKEFLAGS'))
 report.update(make=identity(Path(shutil.which('make')).resolve()),core_pattern=Path('/proc/sys/kernel/core_pattern').read_text(),no_recursive_recipes=True,
  scope='One C-locale unsynced dry-run, bound to original argv and two completed diagnostics; all original files read-only; no original cache/native/guest execution')

 assert report['make']==previous['make']
 assert sources==previous['makefiles'] and definitions==previous['selected_graph']
 report['previous_version_stdout']=previous['commands'][0]['stdout']
 assert identity(report['previous_version_stdout']['path'])==report['previous_version_stdout']

 prior2=Path('/data/heptakernel-284970-build/native105-make-diagnostic02/report.json')
 assert identity(prior2)['sha256']=='fa479122665c752c0f65b04404c32005930ab4dd95d0798dffbf9c43493e2930'
 two=json.loads(prior2.read_bytes());assert two['status']=='OBSERVED' and two['source_files_unchanged'] is True
 assert [row['exit_code'] for row in two['commands']]==[0,0]
 assert two['commands'][0]['stdout']['sha256']==two['commands'][1]['stdout']['sha256']
 report['flag_comparison_diagnostic']=identity(prior2)
 newargv=['/usr/bin/env','LC_ALL=C',*[v for v in argv if v!='--output-sync=target']]
 row=command('c-locale-unsynced-dryrun',newargv);report['commands'].append(row)
 assert row['exit_code']==0 and row['stderr']['bytes']==0
 text=(OUT/'c-locale-unsynced-dryrun.stdout').read_text();logical=[];buf=''
 for line in text.splitlines():
  buf+=line
  if buf.endswith('\\'):buf=buf[:-1]+' ';continue
  logical.append(buf);buf=''
 assert not buf
 current=None;expanded=[]
 for line in logical:
  marker=re.search(r": (?:update target|target) '([^']+)'",line)
  if marker:current=marker.group(1);continue
  if not line or line.startswith(('#','make[')):continue
  assert current is not None,line
  expanded.append(dict(target=current,command=line))
 assert [row['target'] for row in expanded]==['disk-init-nonblock-runtime','test-disk-init-nonblock-binding','test-disk-init-nonblock-transport','test-disk-init-nonblock-runtime']
 report['expanded_recipes']=expanded
 report['all_original_recipe_lines_printed']=True
 report['plan_only_changes']={'locale':'C','removed_argument':'--output-sync=target','actual_execution_make_argv_changed':False}
 report['source_files_unchanged']=all(identity(ROOT/name)==row for name,row in sources.items());assert report['source_files_unchanged']
 report['existing_core_metadata']=[dict(path=str(p),bytes=p.stat().st_size,modified_ns=p.stat().st_mtime_ns) for p in ROOT.glob('core*') if p.is_file() and not p.is_symlink()]
 report['status']='OBSERVED'
except BaseException as error:report.update(status='DIAGNOSTIC_ERROR',error=repr(error));traceback.print_exc()
finally:save('report.json',report);print(json.dumps({k:v for k,v in report.items() if k not in ('makefiles','selected_graph')},sort_keys=True),flush=True)
