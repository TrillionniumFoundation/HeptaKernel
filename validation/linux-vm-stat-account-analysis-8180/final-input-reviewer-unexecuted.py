from pathlib import Path
import ast,hashlib,json,struct
base=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
compiled=base/'vm-stat-account-compile-run-01/original-run'
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
ledger={}
def take(p,sha=None):
 if not p.is_file() or p.is_symlink():raise ValueError('not regular '+str(p))
 b=p.read_bytes();v=ident(b)
 if sha is not None and v['sha256']!=sha:raise ValueError('identity '+str(p))
 ledger[str(p)]=(b,v)
 return b
source=take(base/'vm-account-analysis-work/tools/check_disk_init_vm_account_analysis.py','07e3f12e58221bbc848d7ecafa9e7feed9eb1865352862592cabcef30b67a3d7')
draft=take(base/'vm-account-analysis-work/tools/check_disk_init_vm_account_analysis.py.in','6762d86d2421460052cd50cbb6aef7cfeb796e28e8fcefe753f3bf2fd1ece336')
changes=[
 ('de055254c58f597ad719fa50d5e3b91f5688935c144b62e686480e4556b793ad','__UNFROZEN_ACCOUNTING_COMPILE_REPORT__'),
 ('c84b2be9ef83a34fc2668c4e5a971fbdfc9afa46a8d1338e52ff829918eae8ca','__UNFROZEN_ACCOUNTING_COMPILE_REVIEW__'),
 ('e34d64c8e895ff805659440eb635fa98bbddd233a145dd6fe0070b6becce657b','__UNFROZEN_DISABLED_OBJECT__'),
 ('8963d4b436b9943d8e44a79f7e040d3017f879c651f1d1223a33365552db5480','__UNFROZEN_ENABLED_OBJECT__')]
restored=source
for old,new in changes:
 if restored.count(old.encode())!=1:raise ValueError('four delta site')
 restored=restored.replace(old.encode(),new.encode())
if restored!=draft or b'__UNFROZEN_'in source:raise ValueError('inverse4 bytes')
def functions(raw):
 return {n.name:ast.dump(n,include_attributes=False)for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)}
if functions(source)!=functions(draft):raise ValueError('function AST changed')
graph_raw=take(base/'brk-mlock-analysis-01/report.json','f1efe0450d0ff249ac4dfca9f58602a7a0938c73cfdcddbba8c654690895bf71')
graph_review_raw=take(base/'brk-mlock-analysis-seal/independent-review.json','bf7c30a12724f97cf3c7fc9ac5e883e6cc178e9374d64c92944573b648928154')
compile_raw=take(compiled/'report.json','de055254c58f597ad719fa50d5e3b91f5688935c144b62e686480e4556b793ad')
compile_review_raw=take(base/'vm-stat-account-compile-independent-review/independent-review.json','c84b2be9ef83a34fc2668c4e5a971fbdfc9afa46a8d1338e52ff829918eae8ca')
reader=take(base/'shared-frame-graph-work/tools/check_disk_init_shared_frame_graph.py','20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f')
scalar=take(base/'restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py','a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7')
linker=take(Path('/usr/bin/x86_64-linux-gnu-ld.bfd'),'d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b')
g,gr,c,cr=map(json.loads,(graph_raw,graph_review_raw,compile_raw,compile_review_raw))
if not(g['status']=='PASS'and g['candidate_object_count']==96 and g['unique_exports']==107 and g['import_record_count']==93 and g['actual_external_CALL_relocations']==130):raise ValueError('parent graph counts')
if not(gr['status']=='PASS'and gr['blocking_findings']==[]and gr['original_report']==ident(graph_raw)and gr['candidate_objects']==96 and gr['unique_exports']==107 and gr['typed_import_records']==93 and gr['external_CALL_relocations']==130):raise ValueError('parent graph review')
if not(c['status']=='PASS'and c['actual_original_compiler_calls']==4 and c['scope']['subject_entries']==c['scope']['linker_calls']==0):raise ValueError('actual compile')
if not(cr['status']=='PASS'and cr['blocking_findings']==[]and cr['original_report']==ident(compile_raw)and cr['confirmed_original_compiler_invocations']==4):raise ValueError('actual compile review')
names=set();old_bytes=0
for row in g['candidate_objects']:
 b=take(base/'brk-mlock-analysis-01/objects'/(row['label']+'.o'),row['identity']['sha256'])
 if ident(b)!=row['identity'] or names&set(row['exports']):raise ValueError('old bytes/duplicate')
 old_bytes+=len(b);names.update(row['exports'])
objects={}
for profile,sha in [('disabled','e34d64c8e895ff805659440eb635fa98bbddd233a145dd6fe0070b6becce657b'),('enabled','8963d4b436b9943d8e44a79f7e040d3017f879c651f1d1223a33365552db5480')]:
 b=take(compiled/profile/'original.o',sha);v=ident(b)
 if not(v==c['profiles'][profile]['object']==cr['independently_checked_objects'][profile]['object']and c['profiles'][profile]['complete_outputs_identical']is True):raise ValueError('actual object identity')
 h=struct.unpack_from('<16sHHIQQQIHHHHHH',b)
 if not(h[0]==b'\x7fELF\x02\x01\x01'+bytes(9)and h[1:4]==(1,62,1)and h[4]==0 and h[12]==8 and h[6]+512==len(b)):raise ValueError('ELF')
 rows=[struct.unpack_from('<IIQQQQIIQQ',b,h[6]+64*i)for i in range(8)]
 if not(rows[1][4]==64 and rows[1][5]==5970 and rows[2][5]==72 and rows[6][5]==0 and rows[7][5]==352):raise ValueError('object section geometry')
 text=b[rows[1][4]:rows[1][4]+rows[1][5]];meta=b[rows[7][4]:rows[7][4]+rows[7][5]]
 name='native_linux_vm_stat_account_shadow_'+profile
 if name in names:raise ValueError('new export duplicate')
 names.add(name)
 expected=(b'HIALVW01'+struct.pack('<3Q',1,1,320)+struct.pack('<5Q',2,len(name),2,3,14)+struct.pack('<16Q',6,7,*([0]*14))+name.encode().ljust(128,b'\0')+struct.pack('<3Q',2,0,1))
 if meta!=expected:raise ValueError('complete352 metadata')
 independent=cr['independently_checked_objects'][profile]
 if not(ident(text)==independent['text']and ident(meta)==independent['metadata']and independent['imports']==[]and independent['relocations']==0):raise ValueError('independent complete text/metadata')
 for index in (1,2):
  out=take(compiled/profile/('compile-'+str(index)+'.stdout'))
  err=take(compiled/profile/('compile-'+str(index)+'.stderr'))
  if out!=b or err:raise ValueError('original stdout/stderr')
 objects[profile]={'object':v,'text':ident(text),'metadata':ident(meta),'export':name,'no_imports_or_relocations':True,'complete352_metadata_equal':True,'both_original_stdout_equal_object':True,'both_original_stderr_empty':True}
if len(names)!=109:raise ValueError('109 union exports')
for path,(raw,value)in ledger.items():
 if Path(path).read_bytes()!=raw:raise ValueError('final full readback '+path)
report={'schema':'heptakernel.vm-account-analysis-final-input-static-review.v1','status':'STATIC_FINAL_SOURCE_AND_INPUT_REVIEW_PASS','reviewer':'/root/hia_toolchain_audit','subject':ident(source),'previous_draft':ident(draft),'complete_inverse_four_constant_replacements':True,'all_function_ASTs_unchanged_from_reviewed_draft':True,'base_graph':ident(graph_raw),'base_graph_review':ident(graph_review_raw),'actual_compile_report':ident(compile_raw),'actual_compile_review':ident(compile_review_raw),'prior96_objects_complete_byte_bound':True,'prior96_object_bytes':old_bytes,'appended_objects':objects,'prospective_graph_counts':{'objects':98,'retained_prior':96,'exports':109,'typed_import_records':93,'external_CALL_relocations':130},'all_input_files_complete_readback':True,'input_files':{p:v for p,(b,v)in ledger.items()},'review_input_count':len(ledger),'graph_direct_input_count':106,'additional_review_inputs':{'original_draft':1,'original_compiler_streams':8},'blocking_findings':[],'execution_in_this_review':{'graph_or_helper_imports':0,'graph_invocations':0,'compiler_invocations':0,'linker_invocations':0,'objdump_invocations':0,'native_prelink_entries':0,'HIA_source_model_calls':0,'subject_entries':0,'provider_entries':0,'native_library_loads':0,'guest_executions':0},'limits':['Actual98-object graph generation and one original ld invocation have not been performed by this reviewer.','The original graph PROFILE/effects/TERMINALS remain unchanged; HIALNK scalar classifier objects are excluded.','The independent original compile review is exact frozen data; this review adds full object/text/metadata/stream readback without another compiler.','All new addresses and complete linked-text/130CALL bindings must be checked from the actual new image. No old linked addresses are assumed.','This is source and input readiness, not runtime, caller, stack, physical-transaction or current-task/MM authority qualification.']}
print(json.dumps(report,indent=2,sort_keys=True))
