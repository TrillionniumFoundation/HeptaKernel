from pathlib import Path
import hashlib,json,lzma,shutil
root=Path('/tmp/HeptaKernel-joint-admit-static-532aafcf-v2');base=root/'capsule-stack-v1'
def identity(p):
 h=hashlib.sha256();n=0
 with p.open('rb') as f:
  for data in iter(lambda:f.read(65536),b''):h.update(data);n+=len(data)
 return {'bytes':n,'sha256':h.hexdigest()}
rows=[]
for relative,name in (('stack-attempt-01/stack-65536/report.json','report-65536.json.xz'),('stack-attempt-01/stack-262144/report.json','report-262144.json.xz'),('stack-controls-attempt-01/report.json','controls-report.json.xz')):
 source=root/relative;target=base/name
 before=identity(source)
 with source.open('rb') as src,lzma.open(target,'xb',format=lzma.FORMAT_XZ,preset=6) as dest:shutil.copyfileobj(src,dest,65536)
 assert identity(source)==before
 rows.append({'source_member':relative,'source_identity':before,'compressed':{'path':name,**identity(target)}})
out={'schema':'heptakernel.exec-joint-admit-stack-direct-reports.v1','status':'COMPLETE_REPORT_BYTES_RETAINED','reports':rows,'complete_case_evidence_archive':'SEPARATE_CAPSULE','subject_executions':0}
(base/'direct-report-index.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
print(json.dumps(out,sort_keys=True))
