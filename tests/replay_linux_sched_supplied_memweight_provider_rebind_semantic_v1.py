#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Cold replay exact fixed semantic stage, excluding only already measured cost."""
import argparse,ast,hashlib,json,sys
from pathlib import Path
HEAD='3123ca643f3cd92539258041d8e92673ef238034'
SCRIPT='tests/test_linux_sched_supplied_memweight_provider_rebind_v1.py'
SCRIPT_SHA='b3a7222871b1704b64294d3439ac722cda3e64ce7988da946aa0f416783ab70d'
SCRIPT_BLOB='e92b25d99bc622bb719b319f2163f468d89a03d3'
EVID='validation/native-linux-sched-supplied-memweight-provider-rebind-v1-20261225'
ORIGINAL_RECEIPT='a6d5d940d28af914d92de07f2a3d75178ae427842594534ca867e4145dcce58a'
ORIGINAL_SEMANTIC='5819cc285a14cb2f5406bbe50d93434c99b26484d429e1532543580efad837a1'
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def serialized(obj):return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
def main():
 p=argparse.ArgumentParser()
 for n in ('cold-input','compiler','qemu-i386','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.cold_input.resolve();records=json.loads((root/'remote-inputs.json').read_bytes());assert len(records)==42
 for r in records:
  d=(root/r['folder']/r['path']).read_bytes();assert (len(d),sha(d),blob(d))==(r['bytes'],r['sha256'],r['blob'])
 src=root/'rebind'/SCRIPT;raw=src.read_bytes();assert sha(raw)==SCRIPT_SHA and blob(raw)==SCRIPT_BLOB
 hist=root/'rebind'/EVID;receipt=json.loads((hist/'receipt.json').read_bytes());combined={}
 for name,digest in receipt['report_parts'].items():
  x=(hist/name).read_bytes();assert sha(x)==digest;v=json.loads(x);assert not combined.keys()&v.keys();combined.update(v)
 assert sha(serialized(combined))==receipt['full_report_sha256']==ORIGINAL_RECEIPT
 non_timing={k:v for k,v in combined.items() if not (k.startswith('timing_') or k=='matched_timed_calls')}
 assert sha(serialized(non_timing))==receipt['semantic_receipt_sha256']==ORIGINAL_SEMANTIC
 tree=ast.parse(raw,filename=str(src));fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
 # Preserve the complete 70 original semantic statements and definitions.
 # The only omitted ten statements begin after atomic semantic.json write
 # and its gate, with bench source construction and timed subprocesses.
 assert len(fn.body)==80
 last_sem=ast.get_source_segment(raw.decode(),fn.body[68]);assert 'semantic.json' in last_sem and 'write_text' in last_sem
 assert 'if not complete' in ast.get_source_segment(raw.decode(),fn.body[69])
 first_cost=ast.get_source_segment(raw.decode(),fn.body[70]);assert first_cost.startswith('prefix=cp.read_text()')
 prefix_ast=ast.dump(ast.Module(body=fn.body[:70],type_ignores=[]),include_attributes=False)
 fn.body=fn.body[:70]
 # Original top-level main guard is left intact. Only safe fixed arguments,
 # no worker request; all compiler/resource checks remain original.
 sys.argv=[str(src),'--remote-input',str(root/'original'),'--provider-root',str(root/'provider'),'--compiler',str(a.compiler.resolve()),'--qemu-i386',str(a.qemu_i386.resolve()),'--resource-root',str(a.resource_root.resolve()),'--build',str(a.build.resolve())]
 exec(compile(tree,str(src),'exec'),{'__name__':'__main__','__file__':str(src)})
 b=a.build.resolve();actual=(b/'semantic.json').read_bytes();report=json.loads(actual);assert report['status']=='PASS' and report['strict_first']
 assert not (b/'bench.so').exists() and not (b/'receipt.json').exists()
 assert actual==serialized(non_timing)
 output=dict(status='PASS',fixed_head=HEAD,test_sha256=SCRIPT_SHA,original_semantic_statements_executed=70,timing_statements_omitted=10,semantic_prefix_ast_sha256=sha(prefix_ast.encode()),original_full_receipt_sha256=ORIGINAL_RECEIPT,original_semantic_sha256=ORIGINAL_SEMANTIC,replayed_semantic_sha256=sha(actual),all_historical_semantic_fields_equal=len(non_timing),timing_repeated=False)
 (b/'cold-replay.json').write_bytes(serialized(output));print(json.dumps(output))
if __name__=='__main__':main()
