import base64,gzip,hashlib,json
from pathlib import Path
root=Path('/tmp/heptakernel-284970-stage05-retention')
payload=json.loads((root/'download.json').read_bytes())
parts=[];offset=0
for row in payload['chunks']:
    assert row['offset']==offset and row['version']==payload['info']['version']
    value=base64.b64decode(row['data_base64'],validate=True)
    assert hashlib.sha256(value).hexdigest()==row['chunk_sha256']
    assert row['next_offset']==offset+len(value)
    offset=row['next_offset'];parts.append(value)
compressed=b''.join(parts)
assert len(compressed)==payload['info']['size']==299010
assert hashlib.sha256(compressed).hexdigest()==payload['info']['sha256']
raw=gzip.decompress(compressed)
report=payload['report']
def ident(value):
    return dict(bytes=len(value),sha256=hashlib.sha256(value).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(value)).encode()+b'\0'+value).hexdigest())
for label,value in [('toolroot_inputs',raw),('toolroot_inputs_gzip',compressed)]:
    actual=ident(value)
    assert all(report[label][key]==part for key,part in actual.items())
manifest=json.loads(raw)
assert manifest['execution_python_binding']==report['execution_python_binding']
assert len(manifest['frozen_runtime_files'])==3037
assert len(manifest['published_sources'])==4
assert len(manifest['actual_imported_runtime_modules'])==271
assert len(manifest['collector_source_inventory'])==283
(root/'toolroot-inputs.json').write_bytes(raw)
(root/'toolroot-inputs.json.gz').write_bytes(compressed)
receipt=dict(status='PASS',compression='gzip original bytes',toolroot_inputs=ident(raw),
 toolroot_inputs_gzip=ident(compressed),chunks=len(parts),frozen_files=3037,imports=271,inventory=283,
 preserved_raw_original_bytes=True,new_native_executions=0,new_guest_executions=0)
(root/'download-roundtrip.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True))
