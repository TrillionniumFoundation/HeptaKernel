import hashlib,json,lzma,os,pathlib,subprocess,time
root=pathlib.Path('/home/qq/heptakernel-hia-8fc1-20261218');repo=root/'HeptaKernel-paging-activate'
output=root/'setup/runtime94-final-observation.json';compressed=root/'setup/runtime94-qualification-report.json.xz'
assert not output.exists() and not compressed.exists()
def identity(path):
 h=hashlib.sha256();size=0
 with path.open('rb') as stream:
  for raw in iter(lambda:stream.read(1048576),b''):h.update(raw);size+=len(raw)
 return {'path':str(path.resolve()),'bytes':size,'sha256':h.hexdigest()}
receipt_path=root/'setup/runtime94-campaign-binutils44-receipt.json';receipt_identity=identity(receipt_path);receipt=json.loads(receipt_path.read_bytes())
assert receipt['status']=='PASS' and receipt['source_commit']=='78e406b69b839ae5133cd40a5f8eed0489d45afe' and receipt['native_objects']==94
setup_path=pathlib.Path(receipt['setup']['path']);assert identity(setup_path)==receipt['setup'];setup=json.loads(setup_path.read_bytes());assert setup['status']=='PASS' and setup['source_commit']==receipt['source_commit']
ci_path=pathlib.Path(receipt['qualification']['path']);ci_identity=identity(ci_path);assert ci_identity==receipt['qualification']
ci=json.loads(ci_path.read_bytes());assert ci['status']=='PASS' and len(ci['reports'])==17
assert ci['complete_runtime_matrix_qualified'] is False and ci['full_hia_rewrite_complete'] is False and ci['full_linux_acceptance']=='HOLD'
reports={}
for name,row in ci['reports'].items():
 path=pathlib.Path(row['receipt']['path']);assert identity(path)==row['receipt']
 report=json.loads(path.read_bytes());assert report==row['report'] and report['status']=='PASS'
 counts={key:value for key,value in report.items() if isinstance(value,(int,float,bool)) or key in ('status','full_linux_acceptance')}
 results=[]
 for item in report.get('results',[]):
  value={'status':item.get('status')}
  for key in ('name','case','fixture'):
   if isinstance(item.get(key),str):value[key]=item[key]
  machine=item.get('machine')
  if isinstance(machine,str):value['machine']=machine
  elif isinstance(machine,dict):
   argv=machine.get('command',[])
   if '-machine' in argv:value['machine']=argv[argv.index('-machine')+1]
  results.append(value)
 reports[name]={'receipt':row['receipt'],'counts_and_flags':counts,'result_count':len(results),'results':results}
runtime_path=pathlib.Path(ci['runtime']['path']);assert identity(runtime_path)==ci['runtime'];runtime=json.loads(runtime_path.read_bytes())
assert runtime['status']=='BUILT' and runtime['native_linked_object_count']==94
for key in ('image','linked'):assert identity(pathlib.Path(runtime['executable'][key]['path']))==runtime['executable'][key]
stacks={}
for key in ('boot','fault','syscall_exit','callback_finish'):
 proof=ci['stacks'][key]
 stacks[key]={name:proof.get(name) for name in ('status','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','minimum_capacity_multiple','additional_reserve_bytes','fatal_path_kind','candidate_only')}
aggregate=ci['bootcall_aggregate'];aggregate_summary={key:aggregate[key] for key in ('schema','metadata_bytes','metadata_records','external_call_sites','contributing_objects','object_inventory_count')}
with ci_path.open('rb') as source,lzma.open(compressed,'xb',preset=6) as dest:
 for raw in iter(lambda:source.read(1048576),b''):dest.write(raw)
h=hashlib.sha256();size=0
with lzma.open(compressed,'rb') as stream:
 for raw in iter(lambda:stream.read(1048576),b''):h.update(raw);size+=len(raw)
assert size==ci_identity['bytes'] and h.hexdigest()==ci_identity['sha256']
assert identity(ci_path)==ci_identity and identity(receipt_path)==receipt_identity and identity(runtime_path)==ci['runtime']
commit=subprocess.check_output(['/usr/bin/git','rev-parse','HEAD'],cwd=repo,text=True).strip();assert commit==receipt['source_commit']
assert not subprocess.check_output(['/usr/bin/git','status','--porcelain','--untracked-files=no'],cwd=repo,text=True).strip()
out={'schema':'heptakernel.remote-runtime94-final-observation.v1','status':'PASS','observed_unix':time.time(),'source_commit':commit,'source_tree':receipt['source_tree'],'completed_campaign':receipt_identity,'worktree_setup':identity(setup_path),'qualification':ci_identity,'compressed_qualification':identity(compressed),'compressed_qualification_roundtrip_verified':True,'runtime':ci['runtime'],'native_objects':94,'assembly_call_sites':ci['assembly_call_sites'],'source_inputs':len(runtime['source_inputs']),'image':runtime['executable']['image'],'linked':runtime['executable']['linked'],'bootcall_aggregate':aggregate_summary,'stacks':stacks,'reports':reports,'compiler_receipt':setup['compiler_receipt'],'qemu_receipt':setup['qemu_receipt'],'binutils_compatibility':setup['binutils_compatibility'],'environment':receipt['environment'],'limits':receipt['limits'],'peak_child_rss_kib':receipt['peak_child_rss_kib'],'proofs_reexecuted_by_this_observer':False,'new_guest_executions_by_this_observer':0,'complete_runtime_matrix_qualified':False,'full_hia_rewrite_complete':False,'full_linux_acceptance':'HOLD'}
with output.open('x') as stream:json.dump(out,stream,sort_keys=True,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
print(json.dumps({'status':'PASS','source_commit':commit,'summary':identity(output),'qualification':ci_identity,'compressed_qualification':identity(compressed),'campaigns':len(reports),'reports':{key:value['counts_and_flags'] for key,value in reports.items()},'full_linux_acceptance':'HOLD'},sort_keys=True),flush=True)
