#!/usr/bin/env python3
"""Verify original published normalized test diagnostics, classifications, and receipt bindings."""
import hashlib,io,json,re,tarfile
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def main(root):
 r=json.loads((root/'report.json').read_bytes())
 archive=(root/'normalized-test-logs.tar.xz').read_bytes()
 if sha(archive)!=r['normalized_log_archive_sha256']:raise ValueError('normalized archive differs')
 with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
  if [x.name for x in t.getmembers()]!=['cold.log','initial.log']:raise ValueError('normalized roster differs')
  logs={x.name:t.extractfile(x).read() for x in t.getmembers()}
 for name,raw in logs.items():
  if sha(raw)!=r['normalized_archived_logs'][name]:raise ValueError('normalized log mismatch')
  text=raw.decode()
  nodes=list(re.finditer(r'^.*?scripts/kconfig/tests/(.+?)/__init__\.py::(\S+) \[command\]$',text,re.M))
  if len(nodes)!=21 or text.count('\nPASSED\n')!=21:raise ValueError('original test denominator mismatch')
  expected=next(x['cases'] for x in r['original_two_test_witnesses'] if x['name']==name.split('.')[0])
  for i,node in enumerate(nodes):
   block=text[node.end():nodes[i+1].start() if i+1<len(nodes) else len(text)]
   modes=re.findall(r'(?m)^.*?/scripts/kconfig/conf (.+ Kconfig)$',block)
   returns=[int(x) for x in re.findall(r'\[retcode\]\n(-?\d+)\n',block)]
   diag=[line for line in block.splitlines() if re.search(r'Kconfig\.inc[123]',line)]
   if (node.group(1)+'::'+node.group(2),modes,returns,diag)!=(expected[i]['node'],expected[i]['conf_modes'],expected[i]['return_codes'],expected[i]['include_diagnostics']):raise ValueError('fixture diagnostic differs')
  if sum(len(x['return_codes']) for x in expected)!=50:raise ValueError('conf invocation count differs')
 if len(r['source_rows'])!=42 or sum(r['counts'].values())!=42 or r['structural_root_include_union_unchanged']!=1901:raise ValueError('classification denominator differs')
 print('PASS 42 classified source roles, 2 x 21 upstream cases, 2 x 50 actual conf invocations; no file-open claim')
if __name__=='__main__':main(Path(__file__).resolve().parent)
