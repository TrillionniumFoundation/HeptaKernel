from pathlib import Path
import hashlib,json,lzma,shutil
ROOT=Path('/tmp/HeptaKernel-joint-admit-static-532aafcf-v2')
base=ROOT/'capsule-stack-v1'
def digest(path):
 h=hashlib.sha256();n=0
 with path.open('rb') as f:
  for block in iter(lambda:f.read(65536),b''):h.update(block);n+=len(block)
 return {'bytes':n,'sha256':h.hexdigest()}
source=base/'manifest.json';target=base/'manifest.json.xz'
with source.open('rb') as stream,lzma.open(target,'xb',format=lzma.FORMAT_XZ,preset=6) as sink:
 shutil.copyfileobj(stream,sink,65536)
raw=digest(source);compressed=digest(target)
row={'schema':'heptakernel.exec-joint-admit-stack-manifest-compression.v1','manifest':raw,'compressed_manifest':dict(path=target.name,**compressed),'buffer_bound_bytes':65536,'external_processes':0}
(base/'manifest-compression.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
print(json.dumps(row,sort_keys=True))
