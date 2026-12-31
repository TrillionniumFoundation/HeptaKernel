from pathlib import Path
import importlib.util,json,shutil,subprocess,sys
source=Path('/workspace/scratch/532aafcf81d1/runtime105-source/tools/replay_disk_init_user_entry_image_static_v1.py')
spec=importlib.util.spec_from_file_location('diagnostic_observer_check',source)
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
output=Path('/dev/shm/heptakernel-105-observer-532aafcf');output.mkdir(exist_ok=False)
expected={name:module.identity(shutil.which(name)) for name in ('nm','objdump')}
records,blocked,streams=module.observe_readonly_tools(expected,output)
argv=[expected['nm']['path'],'-u',str(Path(sys.executable).resolve())]
completed=subprocess.run(argv,capture_output=True,check=True)
assert len(records)==len(streams)==1 and not blocked
assert streams[0]['argv']==argv and streams[0]['exit']==completed.returncode==0
assert Path(streams[0]['stdout']['path']).read_bytes()==completed.stdout
assert Path(streams[0]['stderr']['path']).read_bytes()==completed.stderr
assert sys.getprofile() is None
result=dict(schema='heptakernel.runtime105-static-diagnostic-observer-check.v1',status='PASS',source=module.identity(source),tools=expected,python=module.identity(sys.executable),argv=argv,streams=streams,records=records,readonly_tool_invocations=1,historical_kernel_images_read=0,new_hia_compilers=0,new_native_subject_calls=0,new_guest_executions=0,full_composition_replayed=False,four_stack_proofs_replayed=False)
module.save(output/'report.json',result)
print(json.dumps(result,sort_keys=True))
