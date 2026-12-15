import pathlib,json,hashlib,ast,re,subprocess,sys,shutil
work=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace')
old=work/'source-r2';root=pathlib.Path('/tmp/heptakernel-r3-source');out=pathlib.Path('/tmp/heptakernel-r3-preflight')
assert old.is_dir() and not root.exists() and not out.exists()
packet=json.loads((work/'r3-candidate-inputs.json').read_bytes())
git=json.loads((work/'r3-base-tree.json').read_bytes())
tree={r['path']:r for r in git['tree'] if r['type']=='blob'}
assert git['sha']==packet['base_tree']
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
copied=[]
for p in sorted(old.rglob('*')):
 if not p.is_file() or p.is_relative_to(old/'build'):continue
 assert not p.is_symlink()
 rel=p.relative_to(old);name=rel.as_posix();raw=p.read_bytes();i=ident(raw)
 assert name in tree and tree[name]['sha']==i['git_blob'] and tree[name].get('size')==len(raw),name
 q=root/rel;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(raw);q.chmod(p.stat().st_mode&0o777)
 assert q.read_bytes()==raw
 copied.append(dict(path=name,**i,mode=oct(q.stat().st_mode&0o777)))
assert len(copied)==233
mutations=[]
for row in packet['rows']:
 p=root/row['path'];before=ident(p.read_bytes());raw=row['content'].encode();after=ident(raw)
 assert after=={k:row[k] for k in ('bytes','sha256','git_blob')}
 assert tree[row['path']]['sha']==before['git_blob']
 p.write_bytes(raw);assert p.read_bytes()==raw
 mutations.append(dict(path=row['path'],before=before,after=after,author_commit=row['commit']))
 tree[row['path']]={**tree[row['path']],'sha':after['git_blob'],'size':after['bytes']}
out.mkdir()
(out/'materialization.json').write_text(json.dumps(dict(schema='heptakernel.vm-map-path-materialization.v1',
 base_commit=packet['base_commit'],base_tree=packet['base_tree'],candidate_package=packet['package'],
 complete_copied_sources=copied,production_changes=mutations,producer_directories_copied=0,
 compiler_executions=0,subject_entries=0,guest_entries=0),indent=2,sort_keys=True)+'\n')
sys.path[:0]=[str(root/'tests'),str(root/'tools')]
import default_task_domain_vm_transition_build_support as native
inputs=[]
for p in native.source_paths():
 raw=p.read_bytes();name=p.relative_to(root).as_posix();i=ident(raw)
 assert tree[name]['sha']==i['git_blob'] and tree[name]['size']==len(raw),name
 if name.endswith('.py'):ast.parse(raw,filename=name)
 inputs.append(dict(path=name,**i))
assert len(inputs)==229
binding=native.source_binding()
workflows=[]
for kind in ('state','request','transition'):
 name=f'.github/workflows/native-default-task-domain-vm-{kind}-compile.yml';p=root/name;text=p.read_text()
 old_text=(old/name).read_text()
 def on(s):return s[s.index('on:\n'):s.index('\npermissions:')]
 assert on(text)==on(old_text),name
 embedded=0;runs=[]
 for m in re.finditer(r"(?m)^          python3[^\n]*<<'([A-Za-z_][A-Za-z_0-9]*)'[^\n]*\n",text):
  stop=text.index('\n          '+m.group(1),m.end())
  body='\n'.join(line[10:] if line.startswith('          ') else line for line in text[m.end():stop].splitlines())
  ast.parse(body,filename=name+'-embedded-'+str(embedded));embedded+=1
 for m in re.finditer(r'(?m)^        run: \|\n',text):
  end=re.search(r'(?m)^      - ',text[m.end():]);stop=m.end()+end.start() if end else len(text)
  body='\n'.join(line[10:] for line in text[m.end():stop].splitlines() if line.startswith('          '))+'\n'
  result=subprocess.run(['/bin/bash','-n'],input=body.encode(),capture_output=True)
  assert result.returncode==0,result.stderr.decode();runs.append(ident(body.encode()))
 assert embedded==6 and len(runs)==7,name
 workflows.append(dict(path=name,source=ident(p.read_bytes()),triggers_identical_to_current=True,embedded_python_blocks=embedded,bash_syntax_blocks=runs))
report=dict(schema='heptakernel.vm-map-path-preflight.v1',status='PREPARED_NOT_NATIVE_EXECUTED',
 base_commit=packet['base_commit'],candidate_package=packet['package'],production_identities=mutations,
 source_inputs=inputs,source_count=len(inputs),binding=binding,workflows=workflows,
 new_compiler_executions=0,native_gate_entries=0,subject_entries=0,guest_entries=0)
(out/'candidate-preflight.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
(out/'candidate-tree.json').write_text(json.dumps(list(tree.values()),sort_keys=True)+'\n')
print(json.dumps(dict(status=report['status'],source_count=len(inputs),root=str(root),output=str(out),
 graph=binding['contract']['graph'],workflows=[dict(path=w['path'],python=w['embedded_python_blocks'],shell=len(w['bash_syntax_blocks'])) for w in workflows]),sort_keys=True))
