from pathlib import Path
import ast,difflib,hashlib,json,subprocess,sys,yaml
root=Path('/tmp/heptakernel-a10c-llist-ci-increment-v1')
base_text=(root/'base-workflow.yml').read_text();candidate_text=(root/'workflow.yml').read_text()
base=yaml.safe_load(base_text);candidate=yaml.safe_load(candidate_text)
assert isinstance(candidate,dict) and set(base)==set(candidate)
for key in base:
    if key not in ('on','jobs'):assert base[key]==candidate[key]
assert base['on']['workflow_dispatch']==candidate['on']['workflow_dispatch']
assert base['on']['push']['branches']==candidate['on']['push']['branches']
old_paths=base['on']['push']['paths'];new_paths=candidate['on']['push']['paths']
expected_add=['src/linux_llist_v1.hepta','tools/author_linux_llist_v1.py','tools/build_linux_llist_v1.py',
    'tools/linux_llist_v1.mk','tests/test_linux_llist_v1.py','tests/linux_llist_native_v1/**',
    'tests/linux_reference/llist_v1_locked/**','compatibility/linux-llist-v1-abi.json']
assert len(new_paths)==len(old_paths)+8 and len(set(new_paths))==len(new_paths)
assert [p for p in new_paths if p not in expected_add]==old_paths
assert [p for p in new_paths if p in expected_add]==expected_add
assert list(base['jobs'])==list(candidate['jobs'])==['native-reference']
old_job=base['jobs']['native-reference'];new_job=candidate['jobs']['native-reference']
for key in old_job:
    if key!='steps':assert old_job[key]==new_job[key]
old_steps=old_job['steps'];new_steps=new_job['steps']
name='Compile and compare native Linux llist operations'
assert len(new_steps)==len(old_steps)+1 and sum(step['name']==name for step in new_steps)==1
fresh=next(step for step in new_steps if step['name']==name)
assert fresh['run']==(root/'added-step.sh').read_text()
required=json.loads((root/'required-source-paths.json').read_bytes())
line=' required += '+json.dumps(required,separators=(',',':'))+'\n'
preserved=[]
for old,new in zip(old_steps,[step for step in new_steps if step['name']!=name]):
    if old['name']=='Freeze exact current checkout before provider imports':
        fixed=dict(new);assert fixed['run'].count(line)==1
        fixed['run']=fixed['run'].replace(line,'')
        assert old==fixed
    else:assert old==new
    preserved.append(old['name'])
assert new_steps.index(fresh)==next(i for i,s in enumerate(new_steps) if s['name']=='Pack all original sources inputs outputs and modes')-1
assert new_steps[new_steps.index(fresh)-1]['name']=='Compile and compare native atomic bit operations'
shell=[];embedded=[];inline=[]
for number,step in enumerate(new_steps):
    if 'run' not in step:continue
    path=root/('structure-step-%02d.sh'%number);path.write_text(step['run'])
    argv=['bash','-n',str(path)];r=subprocess.run(argv,capture_output=True)
    assert r.returncode==0,(step['name'],r.stderr.decode())
    shell.append(dict(step=step['name'],argv=argv,exit_code=r.returncode))
    lines=step['run'].splitlines()
    for i,text in enumerate(lines):
        if "<<'PYCODE'" in text:
            end=next(j for j in range(i+1,len(lines)) if lines[j]=='PYCODE')
            source='\n'.join(lines[i+1:end])+'\n';ast.parse(source)
            embedded.append(dict(step=step['name'],bytes=len(source.encode()),sha256=hashlib.sha256(source.encode()).hexdigest()))
        marker="python3 -I -S -B -c '"
        if marker in text:
            source=text.split(marker,1)[1].split("'",1)[0];ast.parse(source)
            inline.append(dict(step=step['name'],source=source))
reader=(root/'llist-report-readback.py').read_bytes()
assert any(row['sha256']==hashlib.sha256(reader).hexdigest() for row in embedded)
assert len(required)==18 and len(set(required))==18
frozen=json.loads(Path('/tmp/heptakernel-a10c-linux-llist-native-local-v1/review-freeze-v2.json').read_bytes())
frozen_map={row['path']:row for row in frozen['files']}
assert set(required)==set(frozen_map)-{'controls/dropped-tail-link.hepta','controls/inverted-empty.hepta'}
current=[]
for name in required:
    raw=(Path(frozen['source'])/name).read_bytes()
    assert len(raw)==frozen_map[name]['bytes'] and hashlib.sha256(raw).hexdigest()==frozen_map[name]['sha256']
    current.append(dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob_sha1=frozen_map[name]['git_blob_sha1']))
guards=[]
for option in ('-O','-OO'):
    argv=[sys.executable,option,'-I','-S','-B',str(root/'llist-report-readback.py')]
    r=subprocess.run(argv,capture_output=True)
    assert r.returncode==1 and r.stdout==b'' and r.stderr==b'Linux llist CI readback requires assertions\n'
    tag='reader-optimized'+('-twice' if option=='-OO' else '')
    for channel in ('stdout','stderr'):(root/(tag+'.'+channel)).write_bytes(getattr(r,channel))
    (root/(tag+'.argv.json')).write_text(json.dumps(argv)+'\n')
    (root/(tag+'.exitcode')).write_text(str(r.returncode)+'\n')
    guards.append(dict(argv=argv,exit_code=r.returncode,new_native_calls=0,new_compiler_invocations=0))
diff=list(difflib.unified_diff(base_text.splitlines(keepends=True),candidate_text.splitlines(keepends=True)))
assert sum(line.startswith('@@') for line in diff)==3
report=dict(schema='heptakernel.llist-ci-increment-structure.v1',status='PASS',
    base=dict(bytes=len(base_text.encode()),git_blob_sha1='bca09b5c2e6c49ea8b1e825e88a4b2dab5f0b31d'),
    candidate=dict(bytes=len(candidate_text.encode()),sha256=hashlib.sha256(candidate_text.encode()).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(candidate_text.encode())).encode()+b'\0'+candidate_text.encode()).hexdigest()),
    diff_addition_regions=3,added_path_filters=expected_add,required_sources=current,
    unchanged_prior_steps=preserved,added_step='Compile and compare native Linux llist operations',shell_syntax_checks=shell,
    python_heredoc_syntax_checks=embedded,python_inline_syntax_checks=inline,reader_optimization_guards=guards,
    saved_original_native_reader_check=json.loads((root/'saved-native-readback-report.json').read_bytes()),
    hia_compiler_invocations=0,c_compiler_invocations=0,native_subject_calls=0,guest_executions=0,
    source_error_controls_executed=0,component_optimization_controls_executed=0,
    workflow_run_executed=False,refs_written=False)
(root/'structure-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status='PASS',prior_steps_preserved=len(preserved),bash_checks=len(shell),python_heredocs=len(embedded),python_inline=len(inline),actual_new_native_calls=0,candidate=report['candidate'])))
