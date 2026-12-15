python3 -I -S -B - <<'PYCODE'
import ast,json,os,platform,shutil,subprocess,sys
from pathlib import Path
assert not sys.flags.optimize and not any(k.startswith('HEPTA_HIA_') for k in os.environ)
assert sys.platform=='linux' and platform.machine()=='x86_64'
sys.path[:0]=[str(Path('tests').resolve()),str(Path('tools').resolve())]
import default_task_domain_vm_transition_build_support as native
import bootstrap_hia as core
import bootstrap_hia_kernel as kernel
def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
source=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
assert source==os.environ['GITHUB_SHA']
assert Path('build/default-task-domain-vm-transition-source-state/source-commit.txt').read_text().strip()==source
assert subprocess.check_output(['git','status','--porcelain','--untracked-files=all'])==b''
core_lock=json.loads(core.LOCK.read_bytes());kernel_lock=json.loads(kernel.LOCK.read_bytes())
assert core_lock['commit']=='f33d8da316de8fdf27b504371f1a5310997ff548'
assert kernel_lock['commit']=='565ee9bb13c06e6aaf748611747617379b76c4c2'
upstream=dict(core=core.source_identity(Path('.toolchain/hepta-core').resolve(),core_lock),
    kernel=kernel.source_identity(Path('.toolchain/hepta-kernel').resolve(),kernel_lock['commit']))
binding=native.source_binding()
inputs={str(p.relative_to(native.ROOT)):native.identity(p) for p in native.source_paths()}
ci_paths=[Path('.github/workflows/native-default-task-domain-vm-transition-compile.yml'),
    Path('docs/native-default-task-domain-vm-transition-compile.md'),Path('.gitignore'),
    *(Path('tools')/name for name in ('bootstrap_hia.py','bootstrap_hia_kernel.py',
        'bootstrap_hia_link_views.py','bootstrap_hia_link_subviews.py','bootstrap_hia_link_disjoint.py'))]
ci_inputs={str(p):native.identity(p.resolve()) for p in ci_paths}
for name,row in {**inputs,**ci_inputs}.items():
    raw=Path(name).read_bytes();assert native.sha(raw)==row['sha256'] and len(raw)==row['bytes']
    if name.endswith('.py'):ast.parse(raw,filename=name)
    target=Path('build/default-task-domain-vm-transition-source-state/inputs')/name
    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
tools=dict(python=native.identity(Path(sys.executable).resolve()))
for name in ('git','gcc','as','ld','nm','objdump','readelf'):
    path=shutil.which(name);assert path,name
    tools[name]=native.identity(Path(path).resolve())
value=dict(schema='heptakernel.default-task-domain-vm-transition-compile-preflight.v1',status='PREPARED',
    source_commit=source,source_inputs=inputs,ci_inputs=ci_inputs,tools=tools,upstream=upstream,
    source_binding=binding,new_subject_entries=0,guest_executions=0,runtime_qualified=False)
write('build/default-task-domain-vm-transition-preflight/report.json',value)
write('build/default-task-domain-vm-transition-environment/identity.json',
    dict(python=sys.version,platform=platform.platform(),tools=tools,upstream=upstream))
print(json.dumps(dict(status='PREPARED',source_commit=source,source_inputs=len(inputs),
    ci_inputs=len(ci_inputs),new_subject_entries=0,guest_executions=0),sort_keys=True))
PYCODE
