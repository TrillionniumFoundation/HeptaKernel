from pathlib import Path
import hashlib,json,lzma,shutil
root=Path('/tmp/HeptaKernel-joint-admit-static-532aafcf-v2');base=root/'capsule-stack-v1'
source=Path('/dev/shm/HeptaKernel-joint-admit-stack-532aafcf-v1-restored.readback.json')
report=json.loads(source.read_bytes())
assert report['status']=='PASS' and report['member_count']==17328 and report['payload_bytes']==456709837
assert report['complete_byte_and_mode_readback'] and report['complete_single_xz_stream']
assert report['archive_sha256']=='f439537a9b11e9a3cbab472ed28a44641a1c811955cfd7e8449cea66b65b9cfa'
def identity(path):
 h=hashlib.sha256();n=0
 with path.open('rb') as f:
  for data in iter(lambda:f.read(65536),b''):h.update(data);n+=len(data)
 return {'bytes':n,'sha256':h.hexdigest()}
target=base/'restore-readback.json.xz'
before=identity(source)
with source.open('rb') as src,lzma.open(target,'xb',format=lzma.FORMAT_XZ,preset=6) as dst:shutil.copyfileobj(src,dst,65536)
assert identity(source)==before
metadata={'schema':'heptakernel.exec-joint-admit-stack-restore-readback-compression.v1','original_readback':before,'compressed_readback':dict(path=target.name,**identity(target)),'status':'PASS','member_count':17328,'payload_bytes':456709837,'complete_byte_and_mode_readback':True,'published_parts_only':True,'subject_executions':0}
(base/'restore-readback-compression.json').write_text(json.dumps(metadata,sort_keys=True,indent=2)+'\n')
summary=json.loads((base/'summary.json').read_bytes())
summary.update(complete_restore_readback='PASS',published_parts_only_restore=True,restored_member_count=17328,restored_payload_bytes=456709837,decompressed_tar_bytes=report['decompressed_tar_bytes'],decompressed_tar_sha256=report['decompressed_tar_sha256'],compressed_manifest=json.loads((base/'manifest-compression.json').read_bytes())['compressed_manifest'],manifest_uncompressed={'bytes':4719240,'sha256':'4bf2c504b90df869e2f9cecb0fe428e520e4d1354269e5e523eed94f39b110fd'})
(base/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps(metadata,sort_keys=True))
