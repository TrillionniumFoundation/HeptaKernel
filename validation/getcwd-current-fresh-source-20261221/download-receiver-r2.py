import base64,hashlib,json,os,pathlib,sys,tty
tty.setraw(sys.stdin.fileno())
root=pathlib.Path('/tmp/heptakernel-279157f5dc56/delivery-fresh102-r1');root.mkdir(parents=True,exist_ok=True)
args=pathlib.Path('/proc/self/cmdline').read_bytes().split(b'\0')
(root/'download-receiver-r2.py').write_bytes(args[args.index(b'-c')+1])
target=root/'fresh-current102-source-transport-evidence.tar.xz'
partial=target.with_name(target.name+'.partial')
expected_size=18590916
expected_sha='c3c87afe2dde9638f4d7ed74dcb62c50b314b77934fc4ffd56375c25080ce71a'
version='66306:42378191:18590916:1797884919744260464:1797884919744260464'
h=hashlib.sha256();offset=0;count=0
with partial.open('xb') as out,(root/'chunk-readback.jsonl').open('x') as journal:
 print(json.dumps({'ready':True,'destination':str(target)}),flush=True)
 for line in sys.stdin:
  item=json.loads(line)
  if item.get('finalize'):
   assert offset==expected_size and h.hexdigest()==expected_sha,(offset,h.hexdigest())
   out.flush();os.fsync(out.fileno());journal.flush();os.fsync(journal.fileno())
   break
  rows=item['chunks']
  for row in rows:
   assert row['path']=='/home/qian-qi/heptakernel-279157f5dc56/evidence-build-r1/fresh-current102-source-transport-evidence.tar.xz'
   assert row['version']==version and row['offset']==offset and row['size']==expected_size
   data=base64.b64decode(row['data_base64'],validate=True)
   assert row['next_offset']==offset+len(data) and hashlib.sha256(data).hexdigest()==row['chunk_sha256']
   assert row['eof'] is (row['next_offset']==expected_size)
   out.write(data);h.update(data)
   record={k:v for k,v in row.items() if k!='data_base64'}
   record.update(requested_expected_version=None if count==0 else version,host='rog',local_chunk_sha256=hashlib.sha256(data).hexdigest())
   journal.write(json.dumps(record,sort_keys=True)+'\n')
   offset+=len(data);count+=1
  out.flush();journal.flush()
  print(json.dumps({'received':offset,'chunks':count}),flush=True)
 else:raise RuntimeError('Input ended before finalization')
assert not target.exists()
partial.replace(target)
receipt=dict(schema='heptakernel.fixed-version-chunk-transfer.v1',status='PASS',host='rog',source=record['path'],
 version=version,bytes=offset,sha256=h.hexdigest(),chunks=count,chunk_bytes=65535,destination=str(target),
 fresh_compiler_invocations=0,fresh_guest_executions=0)
(root/'download-receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print(json.dumps(receipt,sort_keys=True),flush=True)
