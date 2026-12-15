import pathlib,json,hashlib,zipfile,re,stat
base=pathlib.Path('/tmp/heptakernel-tls-c36-cancelled');out=pathlib.Path('/tmp/heptakernel-tls-c36-evidence');out.mkdir(exist_ok=False)
prefix='build/tls-owner-runtime-static/runtime/';runtime=base/prefix
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def shape(x):
 if isinstance(x,dict):return {k:({'type':type(v).__name__,'count':len(v)} if isinstance(v,(dict,list)) else v) for k,v in x.items()}
 if isinstance(x,list):return {'type':'list','count':len(x)}
 return x
reports={n:json.loads((runtime/n).read_bytes()) for n in ['mixed-prelink/report.json','native/report.json','link-report.json','physical-binding.json','report.json']}
original={n:ident((runtime/n).read_bytes()) for n in reports}
inventory=[]
with zipfile.ZipFile(base/'original.zip') as z:
 for m in z.infolist():
  h=hashlib.sha256();g=hashlib.sha1(b'blob '+str(m.file_size).encode()+b'\0');size=0
  with z.open(m) as f:
   while True:
    b=f.read(1024*1024)
    if not b:break
    h.update(b);g.update(b);size+=len(b)
  assert size==m.file_size
  inventory.append({'path':m.filename,'bytes':size,'sha256':h.hexdigest(),'git_blob':g.hexdigest(),'zip_date_time':list(m.date_time),'mode':oct((m.external_attr>>16)&0o777),'crc32':f'{m.CRC:08x}'})
by_path={r['path']:r for r in inventory}
def source_file(row):
 p=row['path'];rel=p.removeprefix('/__w/HeptaKernel/HeptaKernel/')
 want=by_path[rel]
 assert row['sha256']==want['sha256'] and row['bytes']==want['bytes']
 return {'record':row,'original_zip_member':want}
top=reports['report.json'];native=reports['native/report.json'];link=reports['link-report.json'];physical=reports['physical-binding.json'];gate=reports['mixed-prelink/report.json']
top_projection={'original':original['report.json'],'all_top_level_keys':list(top),'complete_values_except_explicit_omissions':{k:v for k,v in top.items() if k not in ('native','native_mixed_prelink','source_inputs')},'explicit_omitted_keys':['native','native_mixed_prelink','source_inputs'],'omitted_shapes':{k:shape(top[k]) for k in ('native','native_mixed_prelink','source_inputs')}}
native_keys=['tools','object_paths','object_sha256','preserved_tls_dispatch_runtime_report','tls_timer_irq_report','source_inputs','compiler_identities','source_inputs','tls_timer_all_metadata_inventory','tls_all_metadata_inventory']
native_projection={'original':original['native/report.json'],'all_top_level_keys':list(native),'fields':{k:native[k] for k in native_keys},'source_input_count':len(native['source_inputs']),'source_input_total_bytes':sum(v['bytes'] for v in native['source_inputs'].values()),'all_103_object_original_zip_identities':[by_path[p.removeprefix('/__w/HeptaKernel/HeptaKernel/')] for p in native['object_paths']]}
assert len(native['object_paths'])==len(native['object_sha256'])==103
for p,h in zip(native['object_paths'],native['object_sha256'],strict=True):assert by_path[p.removeprefix('/__w/HeptaKernel/HeptaKernel/')]['sha256']==h
link_projection={'original':original['link-report.json'],'all_top_level_keys':list(link),'fields':{k:v for k,v in link.items() if k!='executable_binding'},'executable_binding_top_level_shape':shape(link['executable_binding']),'linked_original':source_file(link['linked']),'image_original':source_file(link['image'])}
physical_projection={'original':original['physical-binding.json'],'all_top_level_keys':list(physical),'complete_physical_binding':physical}
gate_projection={'original':original['mixed-prelink/report.json'],'all_top_level_keys':list(gate),'fields':{k:v for k,v in gate.items() if k!='compiled_gate'},'compiled_gate_top_level_shape':shape(gate['compiled_gate']),'compiled_gate_stack_fields':{k:v for k,v in gate['compiled_gate'].items() if 'stack' in k}}
late=[r for r in inventory if r['path'].startswith('build/tls-owner-runtime-static/') and r['zip_date_time']>[2026,12,15,7,18,40]]
receipt={'schema':'heptakernel.cancelled-tls-original-static-evidence.v1','source_commit':'c36d164c28c5a20becf5682b4963ba997ad7384a','artifact_id':16856898305,'original_zip':ident((base/'original.zip').read_bytes()),'all_zip_members_crc_read_and_full_sha256':True,'member_count':len(inventory),'expanded_bytes':sum(r['bytes'] for r in inventory),'selected_reports':[{**original[n],'path':n,'zip_member':by_path[prefix+n]} for n in reports],'runtime_artifacts_manifest_present':prefix+'artifacts.json' in by_path,'all_runtime_or_build_members_later_than_physical_binding':late,'new_native_executions':0,'new_compiler_executions':0,'new_subject_calls':0,'new_guest_entries':0,'full_linux_acceptance':'HOLD','static_completion_not_inferred_from_partial_reports':True}
for name,value in [('receipt.json',receipt),('original-member-inventory.json',inventory),('runtime-fields.json',top_projection),('native-fields.json',native_projection),('link-fields.json',link_projection),('physical-fields.json',physical_projection),('gate-fields.json',gate_projection)]:
 (out/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
files=[]
for p in sorted(out.iterdir()):files.append({'path':p.name,'local_path':str(p),**ident(p.read_bytes())})
(base/'evidence-delivery.json').write_text(json.dumps(files,indent=2,sort_keys=True)+'\n')
print(json.dumps({'members':len(inventory),'expanded_bytes':receipt['expanded_bytes'],'late_files_count':len(late),'late_files':[{k:r[k] for k in ('path','bytes','zip_date_time')} for r in late],'reports':[{k:r[k] for k in ('path','bytes','sha256')} for r in receipt['selected_reports']],'delivery':files},sort_keys=True),flush=True)
