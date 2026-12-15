import pathlib,json,hashlib,ast,re,subprocess,sys,os
old=pathlib.Path('/tmp/heptakernel-f5e805-transition-fe3f')
root=pathlib.Path('/tmp/heptakernel-f5e805-vm-stack-revision')
out=pathlib.Path('/tmp/heptakernel-vm-stack-revision-command')
assert old.is_dir() and not root.exists() and not out.exists()
packet=json.loads(pathlib.Path('/tmp/heptakernel-vm-stack-candidate-inputs.json').read_bytes())
tree={r['path']:r for r in json.loads(pathlib.Path('/tmp/heptakernel-transition-fe3f-inputs.json').read_bytes())['files']}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
for r in packet['source_recovery']:
 b=r['content'].encode();i=ident(b)
 assert all(i[k]==r[k] for k in ('bytes','sha256','git_blob'))
 p=old/r['path'];assert not p.exists(),r['path']
 assert tree[r['path']]['sha']==i['git_blob']
 p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);p.chmod(int(tree[r['path']]['mode'],8)&0o777)
mutations=[]
for r in packet['production']:
 p=old/r['path'];before=p.read_bytes();i=ident(before)
 assert tree[r['path']]['sha']==i['git_blob'],r['path']
 b=r['content'].encode();after=ident(b)
 assert after=={k:r[k] for k in ('bytes','sha256','git_blob')}
 p.write_bytes(b);assert p.read_bytes()==b
 tree[r['path']]={**tree[r['path']],'sha':after['git_blob'],'size':len(b)}
 mutations.append({'path':r['path'],'before':i,'after':after,'author_commit':r['commit']})
old.rename(root);out.mkdir()
(out/'materialization.json').write_text(json.dumps({'schema':'heptakernel.vm-stack-revision-materialization.v1','base_commit':packet['base_commit'],'source_branch_base':packet['source_base'],'base_materialization':'/tmp/heptakernel-transition-fe3f-local-command/materialization.json','recovered_source_count':len(packet['source_recovery']),'production_changes':mutations,'native_executions':0},indent=2,sort_keys=True)+'\n')
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_domain_vm_transition_build_support as native
rows=[]
for p in native.source_paths():
 raw=p.read_bytes();name=str(p.relative_to(root));i=ident(raw)
 assert tree[name]['sha']==i['git_blob'] and tree[name]['size']==len(raw),name
 if name.endswith('.py'):ast.parse(raw,filename=name)
 rows.append({'path':name,**i})
binding=native.source_binding()
workflows=[]
for kind in ('state','request','transition'):
 path=root/f'.github/workflows/native-default-task-domain-vm-{kind}-compile.yml'
 text=path.read_text();embedded=0;runs=[]
 for m in re.finditer(r"(?m)^          python3[^\n]*<<'([A-Za-z_][A-Za-z_0-9]*)'[^\n]*\n",text):
  stop=text.index('\n          '+m.group(1),m.end())
  body='\n'.join(line[10:] if line.startswith('          ') else line for line in text[m.end():stop].splitlines())
  ast.parse(body,filename=str(path)+'-embedded-'+str(embedded));embedded+=1
 for m in re.finditer(r'(?m)^        run: \|\n',text):
  end=re.search(r'(?m)^      - ',text[m.end():]);stop=m.end()+end.start() if end else len(text)
  body='\n'.join(line[10:] for line in text[m.end():stop].splitlines() if line.startswith('          '))+'\n'
  result=subprocess.run(['/bin/bash','-n'],input=body.encode(),capture_output=True)
  assert result.returncode==0,result.stderr.decode();runs.append(ident(body.encode()))
 workflows.append({'path':str(path.relative_to(root)),'embedded_python_blocks':embedded,'bash_syntax_blocks':runs})
report={'schema':'heptakernel.vm-stack-revision-candidate-preflight.v1','status':'PREPARED_NOT_NATIVE_EXECUTED','source_branch_base':packet['source_base'],'production_identities':mutations,'source_inputs':rows,'source_count':len(rows),'binding':binding,'workflows':workflows,'new_compiler_executions':0,'subject_entries':0,'guest_entries':0}
(out/'candidate-preflight.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
(out/'candidate-tree.json').write_text(json.dumps(list(tree.values()),sort_keys=True)+'\n')
print(json.dumps({'status':report['status'],'source_count':len(rows),'workflows':[{'path':w['path'],'embedded_python':w['embedded_python_blocks'],'bash_syntax':len(w['bash_syntax_blocks'])} for w in workflows],'binding_graph':binding['contract']['graph'],'root':str(root)},sort_keys=True))
