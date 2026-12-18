import hashlib,json,os,sys,traceback
from pathlib import Path
HERE=Path(__file__).resolve().parent
SOURCE=Path('/workspace/scratch/284970d60e09/root-waitid-admission-88/src/task_waitid_admit.hepta')
for key in tuple(os.environ):
 if key.startswith('HEPTA_'):del os.environ[key]
sys.path.insert(0,str(HERE))
raw=SOURCE.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='a4e93090823cbc9863747d485e7afd39c4b1be54722d28e8580f6d2ed4ace8f4'
result=dict(schema='heptakernel.waitid-primary-core-source-diagnostic.v1',
 source_sha256=hashlib.sha256(raw).hexdigest(),
 upstream_commit='f33d8da316de8fdf27b504371f1a5310997ff548',
 method='pinned Python source checker over explicit Core-v8 projection; not released-disjoint compiler qualification',
 compiler_runs=0,component_native_entries=0,guest_executions=0,checks=[])
try:
 from hepta.hia_agent_assembly import _parse_assembly_document
 from hepta.hia_program import verify_program,HIAProgramRejected
 projected=raw.replace(b'hepta.hia.program.disjoint.v1',b'hepta.hia.program.v8',1)
 doc=_parse_assembly_document(projected)
 for name,subject in [('Core-v8-header-with-exports',doc),('Core-v8-body-without-public-exports',{k:v for k,v in doc.items() if k!='exports'})]:
  row=dict(name=name)
  try:
   checked=verify_program(subject)
   row.update(status='SOURCE_ACCEPTED',result_type=type(checked).__name__)
  except HIAProgramRejected as error:row.update(status='SOURCE_REJECTED',error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
  except BaseException as error:row.update(status='DIAGNOSTIC_ERROR',error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
  result['checks'].append(row)
except BaseException as error:
 result.update(status='DIAGNOSTIC_ERROR',error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
else:result['status']='DIAGNOSTIC_COMPLETE'
result['sources_unchanged']=SOURCE.read_bytes()==raw
(HERE/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps(result,indent=2,sort_keys=True))
