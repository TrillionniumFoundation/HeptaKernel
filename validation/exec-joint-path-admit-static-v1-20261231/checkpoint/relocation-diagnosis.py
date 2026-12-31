from pathlib import Path
import hashlib,importlib.util,json,sys
root=Path("/tmp/HeptaKernel-joint-admit-static-532aafcf-v1")
source=root/"source";toolchains=root/"restored-ai395-18/toolchains"
blocked=[]
def audit(event,args):
 if event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.posix_spawnp","ctypes.dlopen","ctypes.dlsym","mmap.__new__") or event.startswith("socket."):
  blocked.append(event);raise RuntimeError("Only read-only original qualification")
sys.addaudithook(audit)
spec=importlib.util.spec_from_file_location("relocation_diagnosis_builder",source/"tools/build_disk_init_exec_joint_path_admit_static_v1.py")
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
selected=module.capture.selected
receipt=json.loads((toolchains/"report.json").read_bytes())
catalog,_=selected.base.load_catalog()
core=selected.base.checked_json(selected.base.read_regular(selected.CORE_CATALOG,selected.CORE_CATALOG_ID))
selected.check_sources(catalog,core)
selected.base.verify_tree(toolchains,receipt["selected_inventory"],report_allowed=True)
observed=selected.qualify(toolchains,catalog,core,list(module.capture.PROFILES))
diffs=[]
def compare(old,new,path):
 if type(old)!=type(new):diffs.append(dict(path=path,before=old,after=new,kind="type"))
 elif isinstance(old,dict):
  if set(old)!=set(new):diffs.append(dict(path=path,before=sorted(old),after=sorted(new),kind="keys"))
  else:
   for key in old:compare(old[key],new[key],path+"/"+key)
 elif isinstance(old,list):
  if len(old)!=len(new):diffs.append(dict(path=path,before=len(old),after=len(new),kind="length"))
  else:
   for i,(a,b) in enumerate(zip(old,new)):compare(a,b,path+"/"+str(i))
 elif old!=new:diffs.append(dict(path=path,before=old,after=new,kind="value"))
for key,value in observed.items():compare(receipt[key],value,key)
assert not blocked and not module.FOREIGN_TRANSPORT_ACCESS
for name,value in (("original-selected-receipt.json",receipt),("current-original-qualification.json",observed),("selected-relocation-diff.json",diffs)):
 (root/"provenance"/name).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
print(json.dumps(dict(status="ORIGINAL_VALIDATORS_PASS_RECEIPT_LOCATION_DIFF",differences=diffs,compiler_invocations=0,subject_executions=0),sort_keys=True))
