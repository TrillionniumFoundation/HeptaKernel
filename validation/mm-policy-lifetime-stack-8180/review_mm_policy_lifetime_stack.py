import ast,hashlib,json,re,struct
from pathlib import Path

base=Path('/tmp/heptakernel-8180/results/mm-policy-lifetime-stack-v1')
raw=(base/'report.json').read_bytes(); report=json.loads(raw)
def identity(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def check(b,row):
 assert all(identity(b)[k]==row[k] for k in ('bytes','sha256','git_blob'))
for row in report['input_tool_output_inventory']:check(Path(row['path']).read_bytes(),row)
assert len(report['input_tool_output_inventory'])==92
checker=Path(report['checker']['path']).read_bytes();check(checker,report['checker'])
tree=ast.parse(checker);profile_call=next(n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='PROFILE' for t in n.targets))
assert isinstance(profile_call,ast.Call) and isinstance(profile_call.args[0],ast.Constant)
profile=json.loads(profile_call.args[0].value)
object_bytes=Path('/tmp/heptakernel-8180/results/task-mm-policy-lifetime-compile-v1/original.o').read_bytes()
check(object_bytes,profile['object_identity']); text=object_bytes[64:64+profile['text_bytes']]
assert text.hex()==report['original_complete_text_hex'] and hashlib.sha256(text).hexdigest()==profile['text_sha256']
decoded=json.loads(Path(report['disassembly']['decoded_instructions']['path']).read_bytes())
assert len(decoded)==5770
insns={};pos=0
for row in decoded:
 b=bytes.fromhex(row['raw_hex']);assert row['address']==pos and text[pos:pos+len(b)]==b
 insns[pos]=dict(row,raw=b,end=pos+len(b));pos+=len(b)
assert pos==len(text)==36914
functions=report['stack']['functions']; starts=[f['text_start'] for f in functions]
assert starts==profile['function_starts'] and len(starts)==23
by_start={f['text_start']:f for f in functions}
def owner(at):
 found=[s for s in starts if s<=at<by_start[s]['text_end']];assert len(found)==1;return found[0]
calls=[];branches=[]
for at,row in insns.items():
 b=row['raw'];op=row['operation'];target=None
 if b[0]==0xe8:
  assert op=='call' and len(b)==5;target=at+5+struct.unpack('<i',b[1:])[0]
  assert target in starts[:20];calls.append((at,owner(at),target))
 elif b[0] in (0xe9,0xeb):
  assert op=='jmp';target=at+len(b)+int.from_bytes(b[1:],'little',signed=True)
 elif 0x70<=b[0]<=0x7f or (b[0]==0x0f and len(b)>1 and 0x80<=b[1]<=0x8f):
  assert op.startswith('j'); target=at+len(b)+int.from_bytes(b[1:] if b[0]!=0x0f else b[2:],'little',signed=True)
 else:assert op!='call' and not op.startswith('j')
 if target is not None:
  assert target in insns
  if op!='call':assert owner(at)==owner(target);branches.append((at,target))
assert len(calls)==148 and len(branches)==180
source=Path('/tmp/heptakernel-8180/results/task-mm-policy-lifetime-compile-v1/inputs/source/src/task_mm_policy_lifetime.hepta').read_text()
names=re.findall(r'^fn (\w+)\(',source,re.M); assert names==profile['source_function_names']
graph={n:[] for n in names}; current=None
for line in source.splitlines():
 if line.startswith('fn '):current=re.match(r'fn (\w+)',line)[1]
 if ' = call(' in line:graph[current].append(json.loads(line[line.index('{'):])['function'])
for i,start in enumerate(starts[:20]):
 assert [names[starts.index(t)] for _,s,t in calls if s==start]==graph[names[i]]
assert sum(map(len,graph.values()))==145
frames={}
for f in functions:
 lo,hi=f['text_start'],f['text_end']; assert text[lo:lo+4]==b'\x55\x48\x89\xe5'
 assert hashlib.sha256(text[lo:hi]).hexdigest()==f['text_sha256']
 local=[r for a,r in insns.items() if lo<=a<hi]
 assert len(local)==f['instructions'] and all(r['end']<=hi for r in local)
 allocations=[]
 for row in local:
  b=row['raw'];op=row['operation'];operands=row['operands']
  if op=='push':assert row['address']==lo and b==b'\x55'
  if op=='sub' and operands.startswith('rsp,'):
   assert b[:3]==b'\x48\x81\xec' and len(b)==7
   n=struct.unpack('<I',b[3:])[0];assert n>0 and n%16==0;allocations.append((row['address'],n))
  elif operands.split(',')[0].strip()=='rsp':
   assert op=='mov' and b==b'\x48\x89\xec' and text[row['end']:row['end']+2]==b'\x5d\xc3'
  if op=='pop':assert b==b'\x5d' and text[row['address']-3:row['address']]==b'\x48\x89\xec' and text[row['end']]==0xc3
  if op=='leave':assert b==b'\xc9' and text[row['end']]==0xc3
  if op=='ret':assert b==b'\xc3' and (text[row['address']-1:row['address']]==b'\xc9' or text[row['address']-4:row['address']]==b'\x48\x89\xec\x5d')
 assert allocations==[(r['address'],r['bytes']) for r in f['allocation_chunks']]
 frames[lo]=8+sum(n for _,n in allocations);assert frames[lo]==f['own_frame_bytes']
edges={s:[t for _,a,t in calls if a==s] for s in starts};bounds={};pending=set()
def bound(s):
 if s in bounds:return bounds[s]
 assert s not in pending;pending.add(s)
 value=max([frames[s]]+[frames[s]+8+bound(t) for t in edges[s]])
 pending.remove(s);bounds[s]=value;assert value==by_start[s]['bytes'];return value
for s in starts:bound(s)
reported=report['stack']['calls'];assert [(r['address'],r['caller'],r['target']) for r in reported]==calls
for row in reported:
 assert row['caller_debt']==frames[row['caller']] and row['child_bound_bytes']==bounds[row['target']]
 assert row['bound']==frames[row['caller']]+8+bounds[row['target']]
covered=set();summaries=[]
for entry in report['stack']['entries']:
 root=entry['wrapper_start'];closure=set();work=[root]
 while work:
  x=work.pop()
  if x in closure:continue
  closure.add(x);work+=edges[x]
 assert sorted(closure)==entry['reachable_function_starts'] and len(closure)==entry['reachable_functions']
 assert sum(by_start[s]['instructions'] for s in closure)==entry['reachable_instructions']
 inclusive=bounds[root]+8;required=3*inclusive+4096
 assert inclusive==entry['incoming_call_inclusive_bytes'] and required==entry['required_standalone_capacity_bytes']
 assert not entry['actual_external_caller_debt_included'] and not entry['exception_entry_stack_included']
 covered|=closure;summaries.append({'export':entry['export'],'incoming_inclusive':inclusive,'policy_required':required})
assert covered==set(starts)
result={'schema':'heptakernel.task-mm-policy-lifetime-stack-independent-root-review.v1','status':'PASS',
 'checker':identity(checker),'report':identity(raw),'ledger_files_completely_reread':92,
 'complete_original_text_bytes':36914,'all_decoded_instruction_bytes_checked':5770,
 'source_calls_order_and_multiplicity_checked':145,'wrapper_calls':3,'all_call_equations_checked':148,
 'all_function_frame_equations_recomputed':23,'all_direct_branch_encodings_checked':180,
 'three_separate_export_closures_checked':True,'entries':summaries,
 'reviewer_imports_checker_or_analyzer':False,'reviewer_objdump_compiler_linker_subject_library_guest_calls':0,
 'remaining_trust':'Recorded instruction boundaries and ordinary operand rendering; original selected Analyzer for CFG semantics.',
 'reviewer_revision':'An initial reviewer assertion expected an explicit MOV/POP epilogue; inspection confirmed original C9 LEAVE plus C3 RET. Only this independent reader was corrected; checker, original object and report were unchanged.',
 'full_runtime_stack_qualified':False,'runtime_activation':False,'blocking_findings':[]}
out=Path('/tmp/heptakernel-8180/mm-policy-lifetime-stack-root-review.json');out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps({'status':'PASS','output':str(out),'identity':identity(out.read_bytes()),'entries':summaries}))
