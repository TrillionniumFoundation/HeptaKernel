
import importlib.util,json,sys
from pathlib import Path
tree,support,qemu,mode=map(str,sys.argv[1:])
tree=Path(tree);support=Path(support)
sys.path[:0]=[str(tree/"tools"),str(tree/"tests")]
def exact(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
if mode.endswith("cached"):
    prior=exact("test_x86_owner_current_frame_qemu",tree/"tests/test_x86_owner_current_frame_qemu.py")
    prior.load(tree)
driver=exact("frozen_lifecycle",tree/"tests/test_x86_owner_lifecycle_qemu.py")
if mode.startswith("original"):
    driver.load(tree,support)
else:
    entry=exact("future_lifecycle_entry",tree/"tools/run_x86_owner_lifecycle.py")
    entry.configure(driver,tree,support,source_root=tree)
qualification=json.loads(Path(qemu).read_bytes())
selected={name:str(Path(getattr(driver,name).__file__).resolve()) for name in
          ("cases","owner","original","qmp","trace_support","runtime","evidence")}
print(json.dumps(dict(mode=mode,selected=selected,
    runtime_qualification_source_matches=driver.identity(driver.runtime.__file__)==qualification["source"],
    source_inputs=driver.source_inputs(tree),new_guest_executions=0,new_native_executions=0),sort_keys=True))
