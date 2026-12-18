import hashlib,json,zipfile,stat
from pathlib import Path
p=Path("/workspace/scratch/8180d1087e74/boot101-original-zip-custody-02")
zpath=p/'original-artifact.zip'
raw=zpath.read_bytes()
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
want={'bytes':6052767,'sha256':'6ce31dd16521dbee493201c53a98a40221391105ca3de599b076f546d0b4f1bc','git_blob':'e9f5684f6b5dc3147995ccf4bdc47f6d86e3a163'}
assert ident(raw)==want
rows=[]
with zipfile.ZipFile(zpath) as z:
 assert z.testzip() is None
 names=set()
 for i in z.infolist():
  assert not i.is_dir() and i.filename not in names
  names.add(i.filename)
  assert not i.filename.startswith('/') and '..' not in i.filename.split('/')
  mode=(i.external_attr>>16)&0xffff
  assert not stat.S_ISLNK(mode)
  b=z.read(i)
  rows.append({'path':i.filename,'archive_mode':mode,'mode':mode&0o777,'compression':i.compress_type,**ident(b)})
 assert len(rows)==172
 report={'schema':'heptakernel.boot101-original-failure-zip-custody.v1','status':'COMPLETE_ORIGINAL_ZIP_AND_172_MEMBERS_CHECKED','original_run_id':50261991063,'original_job_id':155022684873,'original_artifact_id':17212472425,'original_ci_conclusion':'failure','zip':want,'members':rows,'member_count':len(rows),'payload_bytes':sum(r['bytes'] for r in rows),'duplicate_members':False,'all_crc_checked':True,'subject_commands':0,'new_download_workflow_artifact_calls':0,'source_reference_file_id':'file_0000000079b48212a376e8544b609659'}
(p/'fresh-zip-custody.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({'zip':want,'members':len(rows),'payload':report['payload_bytes'],'custody':ident((p/'fresh-zip-custody.json').read_bytes()),'modes':sorted(set(r['mode'] for r in rows))}))
