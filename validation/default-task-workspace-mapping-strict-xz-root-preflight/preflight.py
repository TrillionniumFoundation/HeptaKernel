import ast,hashlib,json,pathlib,re,subprocess,sys,traceback
ROOT=pathlib.Path('/tmp/heptakernel-mapping-source');OUT=pathlib.Path('/tmp/heptakernel-mapping-host-preflight-xz');OUT.mkdir(exist_ok=False)
packet=json.loads(pathlib.Path('/tmp/heptakernel-mapping-host-inputs-xz.json').read_bytes());author=json.loads(pathlib.Path('/tmp/heptakernel-mapping-host-author-report.json').read_bytes())
built=json.loads(pathlib.Path('/tmp/heptakernel-mapping-native-json-stable/report.json').read_bytes())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def save():(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
report=dict(schema='heptakernel.workspace-mapping-host-root-preflight.v1',status='RUNNING',source_candidate=packet['candidate'],new_subject_calls=0,new_compiler_calls=0,new_guest_boots=0,ast_sources=[],unchanged_helpers=[],shells=[],embedded_python=[],static_steps=[])
save()
try:
 for row in packet['files']:
  p=ROOT/row['path'];b=p.read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256','git_blob')}
  if p.suffix=='.py':ast.parse(b,filename=str(p));report['ast_sources'].append(dict(path=row['path'],**ident(b)))
 for row in author['model_and_case_custody']['complete_dependency_identities']:
  p=ROOT/row['path'];b=p.read_bytes();assert len(b)==row['bytes'] and hashlib.sha256(b).hexdigest()==row['sha256']
  if p.suffix=='.py':ast.parse(b,filename=str(p));report['ast_sources'].append(dict(path=row['path'],**ident(b)))
 raw=(ROOT/'tests/test_default_task_workspace_mapping.py').read_bytes();matches=list(re.finditer(rb'(?m)^(?:def|class) (\w+)',raw));sections={}
 for i,m in enumerate(matches):
  end=matches[i+1].start() if i+1<len(matches) else len(raw)
  if end<0:end=len(raw)
  sections[m[1].decode()]=raw[m.start():end]
 for row in author['original_retained_host']['complete_top_level_segments']['exact']:
  if row['name'] in ('execute','replay'):continue
  expected={k if k!='git_blob_sha1' else 'git_blob':v for k,v in row['after'].items()};body=sections[row['name']]
  possibilities=[body,body.rstrip(),body.rstrip()+b'\n',body.rstrip()+b'\n\n',body.rstrip()+b'\n\n\n']
  found=[b for b in possibilities if ident(b)==expected];assert found,('whole helper',row['name'],ident(body),expected)
  report['unchanged_helpers'].append(dict(name=row['name'],**ident(found[0])))
 assert len(report['unchanged_helpers'])==20
 report['complete_xz_source_transform']=json.loads(pathlib.Path('/tmp/heptakernel-mapping-xz-root-transform.json').read_bytes())
 assert ident(raw)==report['complete_xz_source_transform']['final']
 wf=ROOT/'.github/workflows/native-default-task-workspace-mapping-behavior.yml';lines=wf.read_text().splitlines(keepends=True);blocks=[];i=0
 while i<len(lines):
  if lines[i]=='        run: |\n':
   i+=1;body=[]
   while i<len(lines) and (lines[i].startswith('          ') or not lines[i].strip()):body.append(lines[i][10:] if lines[i].startswith('          ') else '\n');i+=1
   blocks.append(''.join(body));continue
  i+=1
 for n,text in enumerate(blocks):
  p=OUT/f'{n:02d}.sh';p.write_text(text);cmd=['/bin/bash','--noprofile','--norc','-n',str(p)]
  r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  (OUT/f'{n:02d}.stdout').write_bytes(r.stdout);(OUT/f'{n:02d}.stderr').write_bytes(r.stderr)
  report['shells'].append(dict(command=cmd,returncode=r.returncode,source=ident(text.encode()),stdout=ident(r.stdout),stderr=ident(r.stderr)));assert r.returncode==0
  ls=text.splitlines(keepends=True);j=0
  while j<len(ls):
   m=re.search(r"python3\b[^\n]*<<['\"]?(PY[A-Z_]*)['\"]?\s*$",ls[j])
   if not m:j+=1;continue
   term=m[1];j+=1;body=[]
   while j<len(ls) and ls[j].rstrip('\n')!=term:body.append(ls[j]);j+=1
   assert j<len(ls);src=''.join(body);ast.parse(src,filename=f'{wf}:{n}:{term}')
   (OUT/f'{n:02d}-{len(report["embedded_python"]):02d}.py').write_text(src);report['embedded_python'].append(dict(shell=n,terminator=term,**ident(src.encode())));j+=1
 wfraw=wf.read_bytes();named=list(re.finditer(rb'(?m)^      - name: (.+)$',wfraw));complete_steps={}
 for n,m in enumerate(named):
  end=named[n+1].start() if n+1<len(named) else len(wfraw);complete_steps[m[1].decode()]=wfraw[m.start():end]
 for row in author['static_workflow']['retained_complete_static_blocks']:
  text=complete_steps[row['name']];assert len(text)==row['bytes'] and hashlib.sha256(text).hexdigest()==row['sha256'],(row['name'],ident(text),row)
  report['static_steps'].append(dict(name=row['name'],**ident(text)))
 assert len(report['static_steps'])==6
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import test_default_task_workspace_mapping as host
 host.verify_model_inputs();pins=host.object_pins()
 assert pins=={role:built[role]['object_sha256'] for role in host.native.LINK_ORDER}
 assert host.native.source_binding()==built['binding']
 paths=host.native.source_paths();assert {str(p.relative_to(ROOT)) for p in paths}==set(built['source_inputs']) and len(paths)==203
 host.native.verify_sources(built)
 report.update(status='SOURCE_PREFLIGHT_PASS',all_six_pins_match_complete_actual_static=True,native_sources_reread=203,host_source_paths=len(host.source_paths()),python=dict(path=sys.executable,version=sys.version))
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:save()
print(json.dumps(dict(status=report['status'],ast_sources=len(report['ast_sources']),unchanged_helpers=len(report['unchanged_helpers']),shells=len(report['shells']),embedded_python=len(report['embedded_python']),complete_static_steps=len(report['static_steps']),native_sources=report['native_sources_reread'],new_subject_calls=0),sort_keys=True),flush=True)
