import sys,os,json,subprocess,hashlib,traceback
from pathlib import Path
BASE=Path('/home/qian-qi/heptakernel-284970-build');DATA=Path('/data/heptakernel-284970-build')
OUT=DATA/'tls98-source-inventory-context-diagnosis-01';TMP=OUT/'tmp'
assert not OUT.exists();OUT.mkdir();TMP.mkdir()
PYROOT=DATA/'python312-original-release-001/root'
child="import sys,runpy,json,hashlib,inspect,types\nfrom pathlib import Path\nroot=Path('/home/qian-qi/heptakernel-284970-build/work98-runtime')\nreport=Path('/data/heptakernel-284970-build/verify98-build04/runtime/revisions/20261217T083227Z-ee0c1dfe2c07/build/report.json')\nmode=sys.argv[1]\nif mode=='standalone':\n sys.path[:0]=[str(root/'tools')]\n import build_disk_init_runtime as runtime\nelse:\n runpy.run_path(str(root/'tests'/mode),run_name='diagnostic_import_only')\n runtime=sys.modules['build_disk_init_runtime']\nnative=runtime.native\nbuilt=json.loads(report.read_bytes())['native']\noriginal=native.read_preserved_runtime(built)\ncomponent_sources=native.component_sources(built['tls_frame'])\ncurrent_paths=list(native.source_paths())\nlive={str(p):native.identity(p) for p in current_paths}\nexpected={**original['source_inputs'],**component_sources,**live}\nactual=built['source_inputs']\nresult=dict(context=mode,python=dict(path=sys.executable,sha256=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()),\n runtime_module=dict(file=runtime.__file__,root=str(runtime.ROOT)),native_module=dict(file=native.__file__,root=str(native.ROOT)),\n actual_count=len(actual),expected_count=len(expected),native_source_paths_count=len(current_paths),\n missing_from_actual={k:expected[k] for k in sorted(set(expected)-set(actual))},\n extra_in_actual={k:actual[k] for k in sorted(set(actual)-set(expected))},\n changed_rows={k:dict(actual=actual[k],expected=expected[k]) for k in sorted(set(actual)&set(expected)) if actual[k]!=expected[k]},\n component_source_count=len(component_sources),original_source_count=len(original['source_inputs']),\n equality=actual==expected,sys_path=sys.path,modules={},source_path_functions=[])\nfor name,m in sorted(sys.modules.items()):\n f=getattr(m,'__file__',None)\n if f and str(root) in str(f):\n  result['modules'][name]=dict(file=str(f),root=str(getattr(m,'ROOT','')))\nseen=set()\ndef walk(m,label):\n if id(m) in seen:return\n seen.add(id(m))\n f=getattr(m,'source_paths',None)\n if f:\n  try:src=inspect.getsource(f)\n  except Exception as e:src=repr(e)\n  result['source_path_functions'].append(dict(label=label,module=m.__name__,file=m.__file__,source=src))\n for n in ('base','component','owner','snapshot','terminal','native','unified','disk'):\n  v=getattr(m,n,None)\n  if isinstance(v,types.ModuleType) and str(root) in str(getattr(v,'__file__','')):walk(v,label+'.'+n)\nwalk(native,'native')\nprint(json.dumps(result,sort_keys=True,indent=2))\n"
prefix=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--bind',str(OUT),str(OUT),'--bind',str(TMP),str(TMP),'--bind',str(TMP),'/tmp',
 '--ro-bind',str(PYROOT/'usr/bin/python3.12'),'/usr/bin/python3.12','--ro-bind',str(PYROOT/'usr/lib/python3.12'),'/usr/lib/python3.12','--','/usr/bin/python3','-I','-S','-B','-c',child]
env=dict(os.environ,PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',TMPDIR=str(TMP),TMP=str(TMP),TEMP=str(TMP));env.pop('LD_LIBRARY_PATH',None)
def ident(p):
 b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
summary=dict(schema='heptakernel.tls98-source-inventory-context-diagnosis.v1',status='FAIL',runtime_report=ident(DATA/'verify98-build04/runtime/revisions/20261217T083227Z-ee0c1dfe2c07/build/report.json'),contexts=[])
try:
 for index,mode in enumerate(('standalone','test_disk_init_tls_set_runtime.py','test_disk_init_tls_frame_runtime_binding.py')):
  process=subprocess.run(prefix+[mode],cwd=BASE/'work98-runtime',env=env,capture_output=True,timeout=180)
  out=OUT/f'context-{index}.stdout.json';err=OUT/f'context-{index}.stderr';out.write_bytes(process.stdout);err.write_bytes(process.stderr)
  row=dict(context=mode,returncode=process.returncode,stdout=ident(out),stderr=ident(err))
  if process.returncode==0:
   value=json.loads(process.stdout)
   for key in ('actual_count','expected_count','native_source_paths_count','equality','missing_from_actual','extra_in_actual','changed_rows','runtime_module','native_module'):
    row[key]=value[key]
  summary['contexts'].append(row);print(json.dumps(row),flush=True)
 boot=BASE/'work98-runtime/runtime/disk_init_boot.S'
 if not boot.exists():
  candidates=list((BASE/'work98-runtime').rglob('disk_init_boot.S'));assert len(candidates)==1;boot=candidates[0]
 lines=boot.read_text().splitlines();start=next(i for i,l in enumerate(lines) if l=='syscall_callback:');end=next(i for i,l in enumerate(lines) if l=='bridge_arguments_site:')
 (OUT/'production-callback-prefix.txt').write_text('\n'.join(f'{i+1}: {lines[i]}' for i in range(start,end+1))+'\n')
 summary['production_callback_prefix']=ident(OUT/'production-callback-prefix.txt')
 summary['status']='DIAGNOSED' if all(x['returncode']==0 for x in summary['contexts']) else 'CONTEXT_IMPORT_FAILURE'
except BaseException as e:summary.update(error=repr(e),traceback=traceback.format_exc());raise
finally:
 (OUT/'report.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(json.dumps(dict(status=summary['status'],report=ident(OUT/'report.json'))),flush=True)
