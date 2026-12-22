import ctypes,hashlib,json,os,subprocess,sys,traceback
from pathlib import Path
BASE=Path('/home/qq/.heptakernel-active-6caa')
ROOT=BASE/'directory-workspace327-retirement-native-r2/HeptaKernel'
OUT=BASE/'directory-retirement-dependency-open-audit-r1';OUT.mkdir(exist_ok=False)
opened={};phase='imports'
def audit(event,args):
 if event!='open' or not args or not isinstance(args[0],(str,bytes,os.PathLike)):return
 try:
  p=Path(os.fsdecode(args[0])).resolve()
  if p.is_relative_to(ROOT) and p.is_file():opened.setdefault(p.relative_to(ROOT).as_posix(),set()).add(phase)
 except (OSError,ValueError):pass
def blocked(*a,**k):raise AssertionError('dependency audit forbids compiler/native/guest execution')
ctypes.CDLL=blocked;ctypes.PyDLL=blocked;subprocess.Popen=blocked;os.system=blocked
sys.addaudithook(audit);sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
result={'schema':'heptakernel.directory327-retirement-dependency-open-audit.v1','status':'FAIL','new_hia_compiler_processes':0,'new_native_gate_calls':0,'new_subject_calls':0,'new_guest_executions':0}
try:
 import directory_workspace327_retirement_runtime_support as runtime
 import test_directory_workspace327_retirement as runner
 phase='declared-source-inventories';declared={p.relative_to(ROOT).as_posix() for p in runtime.source_paths()};native={p.relative_to(ROOT).as_posix() for p in runtime.native.source_paths()}
 phase='complete-native-source-binding';runtime.native.source_binding()
 phase='complete-observer-binding';runtime.source_binding()
 phase='all-independent-model-transitions';count=0
 for case in runtime.cases.cases():runtime.cases.expected(case);count+=1
 assert count==2401
 phase='loaded-project-modules';loaded={}
 for name,module in list(sys.modules.items()):
  f=getattr(module,'__file__',None)
  if not f:continue
  p=Path(f).resolve()
  if p.is_relative_to(ROOT) and p.is_file():loaded[name]=p.relative_to(ROOT).as_posix()
 observed=set(opened);missing=sorted((observed|set(loaded.values()))-declared);observed_rows={}
 phase='audit-identities'
 for name in sorted(observed):
  raw=(ROOT/name).read_bytes();observed_rows[name]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'observed_phases':sorted(opened[name])}
 result.update(status='PASS' if not missing else 'MISSING_DECLARED_INPUTS',declared_native=len(native),declared_observer=len(declared),model_cases=count,observed_read_files=len(observed),loaded_project_modules=len(loaded),missing_declared_inputs=missing,observed=observed_rows,loaded=loaded)
except BaseException as error:
 result.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 (OUT/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
 print(json.dumps({k:v for k,v in result.items() if k not in ('observed','loaded','traceback')},sort_keys=True))
