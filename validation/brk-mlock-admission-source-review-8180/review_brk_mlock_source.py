#!/usr/bin/env python3
"""Independent source/AST/data inspection; no candidate or HIA code is executed."""
import ast
import collections
import hashlib
import json
from pathlib import Path
import re

VIEWT={"readbuf","mutbuf"}
INTS={"u8":8,"u16":16,"u32":32,"u64":64,"usize":64}

def need(v,m):
 if not v:raise ValueError(m)


def identity(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),
  git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())


def parse_params(text,typed=True):
 if not text:return []
 rows=text.split(",")
 return [tuple(x.split(":")) for x in rows] if typed else rows


def funcs(raw):
 found=list(re.finditer(rb"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n",raw))
 need(len(found)==len({m[1] for m in found}),"unique function names")
 return {m[1].decode():m[0] for m in found}


def program(raw):
 text=raw.decode("ascii")
 need(text.endswith("\n") and "\r" not in text and "\0" not in text
      and all(x.strip() for x in text.splitlines()),"canonical HIA text")
 bodies=funcs(raw)
 signatures={}
 imports=[]
 for line in text.splitlines():
  if line.startswith("import "):
   m=re.fullmatch(r"import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)",line)
   need(m is not None,"import syntax")
   name,params,result,eff=m.groups()
   need(name not in signatures,"unique import")
   signatures[name]=(parse_params(params,False),result,set(filter(None,eff.split(","))))
   imports.append(name)
 for name,body in bodies.items():
  line=body.decode().splitlines()[0]
  m=re.fullmatch(r"fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)",line)
  need(m is not None and m[1]==name,"function signature")
  signatures[name]=([t for _,t in parse_params(m[2])],m[3],set(filter(None,m[4].split(","))))
 exports=text.splitlines()[1]
 need(exports.startswith("exports(") and exports.endswith(")"),"export syntax")
 exports=exports[8:-1].split(",")
 need(set(exports)<=set(bodies) and len(exports)==len(set(exports)),"unique defined exports")
 counters=collections.Counter(functions=len(bodies),imports=len(imports),exports=len(exports))
 operation_counts=collections.Counter()
 per_fn={}
 external_calls=collections.Counter()
 full_calls=[]
 for name,body in bodies.items():
  lines=body.decode().splitlines();head=re.fullmatch(
   r"fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)",lines[0])
  blocks={}
  for line in lines[1:-1]:
   if line.startswith("block "):
    m=re.fullmatch(r"block (\w+)\(([^)]*)\)",line);need(m is not None,"block syntax")
    label=m[1];need(label not in blocks,"unique block")
    blocks[label]=(parse_params(m[2]),[])
   else:
    need(line.startswith("  ") and blocks,"instruction within block")
    blocks[label][1].append(line.strip())
  need(head[5] in blocks,"entry exists")
  need([t for _,t in blocks[head[5]][0]]==signatures[name][0],"entry typed parameters")
  local_counts=collections.Counter(blocks=len(blocks))
  for label,(params,stmts) in blocks.items():
   env=dict(params);need(len(env)==len(params),"unique block parameters")
   need(stmts,"nonempty block")
   def types(args):
    need(all(a in env for a in args),"defined operands "+name+":"+label+" "+str(args))
    return [env[a] for a in args]
   for line in stmts[:-1]:
    m=re.fullmatch(r"(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
    need(m is not None,"SSA instruction syntax: "+line)
    dest,result,discard,op,argtext,attrs=m.groups()
    args=argtext.split(",") if argtext else []
    ts=types(args);attr=json.loads(attrs) if attrs else {}
    declared="unit" if discard else result
    if dest:need(dest not in env,"SSA definition unique in block")
    local_counts["unit_discards" if discard else "value_instructions"]+=1
    operation_counts[op]+=1
    if op=="const":
     need(not args and set(attr)=={"value"},"constant form")
     v=attr["value"]
     if declared=="bool":need(type(v) is bool,"bool constant")
     else:need(declared in INTS and type(v) is int and 0<=v<(1<<INTS[declared]),"integer literal width")
    elif op=="call":
     need(set(attr)=={"function"} and attr["function"] in signatures,"declared call target")
     target=attr["function"];sig=signatures[target]
     need(ts==sig[0] and declared==sig[1],"typed call "+name+" -> "+target)
     need(sig[2]<=signatures[name][2],"callee effects in caller declaration")
     local_counts["calls"]+=1;full_calls.append((name,label,target))
     if target in imports:external_calls[target]+=1
    elif op.startswith("compare."):
     need(op in {"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
          and len(ts)==2 and ts[0]==ts[1] and declared=="bool","comparison types")
    elif op in {"bool.and","bool.or"}:need(ts==["bool","bool"] and declared=="bool","boolean binary")
    elif op=="bool.not":need(ts==["bool"] and declared=="bool","boolean negate")
    elif op in {"bit.and","bit.or","bit.xor","int.add.wrap","int.sub.wrap","int.mul.wrap",
               "int.shl.checked","int.shr.checked"}:
     need(len(ts)==2 and ts[0]==ts[1]==declared and declared in INTS,"integer operation types")
    elif op=="int.cast":need(len(ts)==1 and ts[0] in INTS and declared in INTS
                            and attr=={"mode":"wrap"},"explicit integral cast")
    elif op=="select":need(len(ts)==3 and ts[0]=="bool" and ts[1]==ts[2]==declared,"select types")
    elif op=="buffer.len":need(len(ts)==1 and ts[0] in VIEWT and declared=="usize","buffer length")
    elif op=="buffer.load":need(len(ts)==2 and ts[0] in VIEWT and ts[1]=="usize" and declared=="u8","byte load")
    elif op=="buffer.store":need(ts==["mutbuf","usize","u8"] and declared=="unit","byte store")
    elif op=="borrow.read":need(ts==["mutbuf"] and declared=="readbuf","read borrow")
    elif op=="borrow.read_range":need(len(ts)==3 and ts[0] in VIEWT and ts[1:]==["usize","usize"]
                                    and declared=="readbuf","readonly slice")
    elif op=="borrow.mut_range":need(ts==["mutbuf","usize","usize"] and declared=="mutbuf","mutable slice")
    elif op=="loan.end":need(len(ts)==1 and ts[0] in VIEWT and declared=="unit","loan end")
    else:raise ValueError("unreviewed operator "+op)
    if op=="buffer.store":local_counts["buffer_stores"]+=1
    if dest:env[dest]=declared
   tail=stmts[-1]
   m=re.fullmatch(r"ret\(([^)]*)\)",tail)
   if m:
    need(types(m[1].split(",") if m[1] else [])==[signatures[name][1]],"full typed return")
    continue
   m=re.fullmatch(r"jump (\w+)\(([^)]*)\)",tail)
   if m:edges=[(m[1],m[2])]
   else:
    m=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",tail)
    need(m is not None and types([m[1]])==["bool"],"boolean branch")
    edges=[(m[2],m[3]),(m[4],m[5])]
   for target,argtext in edges:
    need(target in blocks,"declared target block")
    args=argtext.split(",") if argtext else []
    need(types(args)==[t for _,t in blocks[target][0]],"typed CFG edge "+name+":"+label+" -> "+target)
    local_counts["edges"]+=1
  counters.update(local_counts)
  per_fn[name]=dict(identity=identity(body),counts=dict(local_counts),
                    effects=sorted(signatures[name][2]),parameters=signatures[name][0],result=signatures[name][1])
 counters["external_call_sites"]=sum(external_calls.values())
 return dict(signatures=signatures,bodies=bodies,exports=exports,imports=imports,
             counts=dict(counters),operations=dict(operation_counts),
             external_calls=dict(external_calls),functions=per_fn,calls=full_calls)


def consts(body):
 return {m[1]:json.loads(m[2])["value"] for m in re.finditer(rb"(?m)^  (\w+):\w+ = const\(\) (\{.*\})$",body)}

BASE=Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
ROOT=BASE/'brk-mlock-admission-source-work'
OUT=BASE/'independent-brk-mlock-source-review'
SOURCE='src/disk_init_brk_mlock_admission.hepta'
AUTHOR='tools/author_disk_init_brk_mlock_admission.py'
ABI='compatibility/disk-init-brk-mlock-admission-abi.json'
PROOF='compatibility/disk-init-brk-mlock-admission-source-proof.json'
DOC='docs/disk-init-brk-mlock-admission.md'
EXPORT='native_disk_init_brk_mlock_admission'
MANIFEST='e9d577d918ff9a8736c91bf307bde9dfc1f24320'
EXPECTED_SOURCE='9d3349e18edee9ef43a46003c986a101791727c8'
PRIOR_PARSER='8289951f9710ff5e76f32ecd821aa35da93ccae7'
PLAN_NAMES=('brk_decision','brk_target','brk_page_end','brk_span','brk_plan_word','brk_match_plan')

def literal_fstring(node, bindings):
 """Render only the reviewed author's fixed text and literal dictionary projections."""
 def value(n):
  if isinstance(n,ast.Constant):return n.value
  if isinstance(n,ast.Name):
   need(n.id in bindings,'allowed documentation binding');return bindings[n.id]
  if isinstance(n,ast.Subscript):return value(n.value)[value(n.slice)]
  raise ValueError('unreviewed documentation expression')
 need(isinstance(node,ast.JoinedStr),'literal documentation template')
 parts=[]
 for n in node.values:
  if isinstance(n,ast.Constant):parts.append(n.value)
  else:
   need(isinstance(n,ast.FormattedValue) and n.conversion==-1 and n.format_spec is None,
        'simple literal documentation projection')
   parts.append(str(value(n.value)))
 return ''.join(parts).encode()

def main():
 observed={};raws={}
 def take(path,expected=None):
  path=Path(path);need(path.is_file() and not path.is_symlink(),'regular input '+str(path))
  raw=path.read_bytes();ident=identity(raw)
  if expected is not None:need(ident==expected,'exact input identity '+str(path))
  observed[str(path)]=ident;raws[str(path)]=raw
  return raw
 own=take(Path(__file__))
 old_parser=take(BASE/'independent-brk-admission-review/review_brk_admission_source.py')
 need(identity(old_parser)['git_blob']==PRIOR_PARSER,'reviewer-owned lexical parser lineage')
 own_tree=ast.parse(own);old_tree=ast.parse(old_parser)
 own_defs={n.name:n for n in own_tree.body if isinstance(n,ast.FunctionDef)}
 old_defs={n.name:n for n in old_tree.body if isinstance(n,ast.FunctionDef)}
 reused=['need','identity','parse_params','funcs','program','consts']
 for name in reused:
  need(ast.dump(own_defs[name],include_attributes=False)==ast.dump(old_defs[name],include_attributes=False),
       'unchanged independent lexical parser '+name)
 manifest_raw=take(ROOT/'source-delivery-manifest.json')
 need(identity(manifest_raw)['git_blob']==MANIFEST,'exact frozen delivery')
 manifest=json.loads(manifest_raw);files={}
 need(len(manifest['tree_entries'])==12,'complete 12 delivery paths')
 for row in manifest['tree_entries']:
  raw=take(row['local_path'],dict(bytes=row['bytes'],sha256=row['sha256'],git_blob=row['sha']))
  need(row['path'] not in files,'unique delivered path');files[row['path']]=raw
 author=files[AUTHOR];tree=ast.parse(author)
 assigns={n.targets[0].id:n.value for n in tree.body if isinstance(n,ast.Assign)
          and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
 author_defs={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
 pins=ast.literal_eval(assigns['PINS'])
 need(len(pins)==18 and pins==json.loads(files['validation/brk-mlock-admission-source-8180/input-manifest.json']),
      'complete 18 fixed inputs')
 inputs={name:take(ROOT/'inputs'/name,ident) for name,ident in pins.items()}
 raw=files[SOURCE];need(identity(raw)['git_blob']==EXPECTED_SOURCE,'frozen new source')
 p=program(raw);bodies=p['bodies']
 header=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+EXPORT.encode()+b')\n'
 need(raw==header+b''.join(bodies.values()),'whole canonical function partition')
 need(p['exports']==[EXPORT] and not p['imports'],'one closed export')
 need(p['signatures'][EXPORT]==(['readbuf','readbuf','u64'],'u32',{'read','trap'}),
      'full public types and effects')
 need(p['counts']['functions']==19 and p['counts']['blocks']==112 and p['counts']['calls']==105
      and p['counts']['value_instructions']==504 and p['counts'].get('unit_discards',0)==0,
      'independent source structural inventory')
 need(not set(p['operations'])&{'buffer.store','borrow.read','borrow.mut','borrow.read_range',
      'borrow.mut_range','loan.end'},'entire source has zero stores and loans')
 need(all(sig[2]<={'read','trap'} for sig in p['signatures'].values()),'no hidden write/privilege effects')
 need(all(sum(2 if t in VIEWT else 1 for t in sig[0])<=6 for sig in p['signatures'].values()),
      'all declared internal signatures fit six machine words')
 structure=dict(functions=p['counts']['functions'],blocks=p['counts']['blocks'],
                statements=p['counts']['value_instructions']+p['counts']['blocks'],imports=0,
                internal_call_sites=p['counts']['calls'],operations=sorted(p['operations']))
 abi=json.loads(files[ABI]);proof=json.loads(files[PROOF])
 need(abi['source_structure']==proof['source_structure']==manifest['structure']==structure,'all structure claims')
 need(abi['source_sha256']==identity(raw)['sha256'] and proof['source']==identity(raw)
      and proof['abi']==identity(files[ABI]),'complete source/ABI proof binding')
 need(abi['source_inputs']==pins,'exact ABI source input set')
 prefix_raw=inputs['src/disk_init_brk_data_admission.hepta'];prefix=funcs(prefix_raw)
 plan_raw=inputs['src/disk_init_brk_plan.hepta'];plan=funcs(plan_raw)
 scalar_raw=inputs['src/linux_mlock_future.hepta'];scalar=funcs(scalar_raw)
 need(len(prefix)==9 and list(prefix)==proof['prefix_functions_unchanged'],'all nine original prefix functions')
 for name,body in prefix.items():need(bodies[name]==body,'entire unchanged prefix body '+name)
 need(prefix_raw==prefix_raw[:prefix_raw.index(b'fn ')]+b''.join(bodies[n] for n in prefix),
      'whole original prefix reconstructed exactly')
 need(prefix['brk_read_word']==plan['brk_read_word'],'same original byte reader')
 need(bodies['native_linux_mlock_future_ok']==scalar['native_linux_mlock_future_ok'],'whole mlock scalar unchanged')
 need(abi['retained_data_prefix']==identity(prefix_raw) and abi['retained_mlock_scalar']==identity(scalar_raw),
      'full predecessor source identities')
 adaptations={}
 for name in PLAN_NAMES:
  new='mlock_'+name;body=bodies[new];expected=plan[name].replace(('fn '+name+'(').encode(),('fn '+new+'(').encode(),1)
  for target in PLAN_NAMES:
   expected=expected.replace(('{"function":"'+target+'"}').encode(),('{"function":"mlock_'+target+'"}').encode())
  reader='mlock_plan_word_read' if name=='brk_match_plan' else 'mlock_state_word'
  expected=expected.replace(b'{"function":"brk_read_word"}',('{"function":"'+reader+'"}').encode())
  need(body==expected,'only declared readonly symbol substitutions '+name)
  inverse=body.replace(('fn '+new+'(').encode(),('fn '+name+'(').encode(),1)
  for target in PLAN_NAMES:
   inverse=inverse.replace(('{"function":"mlock_'+target+'"}').encode(),('{"function":"'+target+'"}').encode())
  inverse=inverse.replace(('{"function":"'+reader+'"}').encode(),b'{"function":"brk_read_word"}')
  need(inverse==plan[name],'whole inverse original planner body '+name)
  adaptations[name]=dict(original=identity(plan[name]),adapted=identity(body),new_name=new,reader=reader)
 need(abi['plan_readonly_symbol_adaptation']==proof['plan_adaptations']==adaptations,'all adapted body identities')
 readers=ast.literal_eval(assigns['READERS']).encode();entry=ast.literal_eval(assigns['ENTRY']).encode()
 need(readers==bodies['mlock_state_word']+bodies['mlock_plan_word_read'] and entry==bodies[EXPORT],
      'author fixed reader and public literals')
 expected_whole=(header+b''.join(prefix.values())+b''.join(bodies['mlock_'+n] for n in PLAN_NAMES)
                 +scalar['native_linux_mlock_future_ok']+readers+entry)
 need(expected_whole==raw,'complete independent source composition')
 need(consts(bodies['mlock_state_word'])=={b'mlock_state_bias':752}
      and consts(bodies['mlock_plan_word_read'])=={b'mlock_plan_bias':816},'fixed reader base additions')
 for n,bias in [('mlock_state_word',752),('mlock_plan_word_read',816)]:
  need(b'int.add.wrap(at,' in bodies[n] and bodies[n].count(b'{"function":"brk_read_word"}')==1,
       'single fixed additive reader '+n)
 match=bodies['mlock_brk_match_plan'];mc=consts(match)
 need({k:mc[k] for k in [b'match_first',b'match_words',b'match_width',b'match_one']}==
      {b'match_first':0,b'match_words':16,b'match_width':8,b'match_one':1},'bounded complete 16-word loop')
 need(b'compare.lt(loop_index,match_words)' in match and b'int.add.wrap(word_index,match_one)' in match
      and b'compare.eq(match_actual,match_expected)' in match,'full-u64 match and bounded increment')
 need(b'call(word_plan,match_at) {"function":"mlock_plan_word_read"}' in match
      and b'call(word_state,word_requested,word_index) {"function":"mlock_brk_plan_word"}' in match,
      'separate exact plan/state reader roles')
 wc=consts(bodies['mlock_brk_plan_word'])
 need(wc[b'word_state_begin']==10 and wc[b'word_state_bias']==8 and wc[b'word_width']==8
      and wc[b'word_old_at']==32 and wc[b'expected_plan_version']==1
      and wc[b'expected_plan_magic']==int.from_bytes(b'HIABRP01','little'),'plan word selection constants')
 pc=consts(bodies['mlock_brk_decision'])
 need([pc[k] for k in [b'decision_minimum_at',b'decision_limit_at',b'decision_current_at',b'decision_epoch_at']]
      ==[24,40,32,16] and pc[b'decision_epoch_max']==(1<<64)-1,'original state field and exhaustion reads')
 state_offsets=sorted({16,24,32,40}|{(i-8)*8 for i in range(10,16)})
 plan_offsets=[i*8 for i in range(16)]
 need(max(state_offsets)+7<64 and max(plan_offsets)+7<128 and 816+max(plan_offsets)+7<40960,
      'all new byte reads inside fixed complete root; no additive wrap')
 ec=consts(entry)
 expected_constants={b'mlock_admit_zero':0,b'mlock_admit_requested_at':400,b'mlock_admit_decision_at':840,
  b'mlock_admit_growth':2,b'mlock_admit_bytes_at':880,b'mlock_admit_locked_at':184,b'mlock_admit_pages_at':176,
  b'mlock_admit_limit_at':128,b'mlock_admit_one':1,b'mlock_admit_permitted':0,b'mlock_admit_denied':2,
  b'mlock_admit_stale':138}
 need(ec==expected_constants,'complete new entry constants and statuses')
 required=[
  b'call(policy,context) {"function":"native_disk_init_brk_data_admission"}',
  b'branch mlock_admit_data_ok plan(policy,context,cap_ipc_lock) preserve(mlock_admit_data)',
  b'call(plan_context,plan_context,mlock_admit_requested) {"function":"mlock_brk_match_plan"}',
  b'branch mlock_admit_exact decision(plan_policy,plan_context,plan_cap) stale_plan()',
  b'compare.eq(mlock_admit_decision,mlock_admit_growth)',
  b'branch mlock_admit_is_growth locking(decision_policy,decision_context,decision_cap) permitted()',
  b'call(mlock_admit_locked,locking_cap,mlock_admit_bytes,mlock_admit_pages,mlock_admit_limit) {"function":"native_linux_mlock_future_ok"}',
  b'compare.eq(mlock_admit_allowed,mlock_admit_one)',
  b'branch mlock_admit_budget_ok permitted() denied()',b'ret(preserved_status)']
 need(all(x in entry for x in required),'ordered exact public route, full-width scalar argument/result')
 need(entry.count(b'{"function":"native_linux_mlock_future_ok"}')==1,'only one scalar site behind growth guard')
 need(b'int.cast(' not in entry,'no public scalar/status truncation')
 sc=consts(scalar['native_linux_mlock_future_ok'])
 need(sc[b'page_shift']==12 and sc[b'encoding_one']==sc[b'cap_one']==sc[b'allowed_result']==1
      and sc[b'locked_zero']==sc[b'denied_result']==0,'original scalar exact constants')
 need(b'int.add.wrap(requested_pages,budget_locked_pages)' in scalar['native_linux_mlock_future_ok']
      and b'compare.le(total_locked_pages,limit_pages)' in scalar['native_linux_mlock_future_ok'],
      'original unsigned wrap and compare; no overflow/infinity replacement')
 need(abi['metadata']==dict(magic='HIALVW01',version=1,records=1,stride=320,bytes=352,kind=2,
       arity=3,parameter_types=[6,6,1],result_type=3,effects=10,call_sites=0,contract_word=1),
      'predicted exact public views ABI, not a compiled observation')
 need(abi['machine_argument_words']==5 and abi['root_bytes']==[192,40960]
      and abi['state_range']==[752,64] and abi['plan_range']==[816,128] and abi['requested_at']==400,
      'public extents and fixed subranges')
 fields={f['name']:f['offset'] for f in json.loads(inputs['compatibility/disk-init-mm-policy-payload-abi.json'])['payload']['fields']}
 need(fields['locked_vm_pages']==176 and fields['default_locked']==184 and fields['memlock_soft']==128,
      'same payload page/byte/Boolean units')
 need(abi['mlock_inputs']==[
  dict(value='default_locked',root='policy',offset=184,units='Boolean0/1'),
  dict(value='cap_ipc_lock',root='scalar',units='Boolean0/1'),
  dict(value='growth_span',root='context',offset=880,units='bytes'),
  dict(value='locked_vm',root='policy',offset=176,units='pages'),
  dict(value='memlock_soft',root='policy',offset=128,units='bytes')],'exact five mlock argument roles')
 vm=funcs(inputs['src/disk_init_brk_data_vm_frame.hepta']);route=vm['native_disk_init_brk_syscall']
 need(route.index(b'{"function":"bc_receipt_begin"}')<route.index(b'{"function":"bc_plan"}')
      <route.index(b'compare.eq(route_v655,route_v656)')<route.index(b'block decision(')
      <route.index(b'{"function":"bc_receipt_plan"}')<route.index(b'block epoch('),
      'actual existing full-u64 planner-success insertion edge')
 need(b'route_v656:u64 = const() {"value":0}' in route
      and b'branch route_v657 decision(' in route,'original planner status zero guard')
 for x in [b'"value":752',b'"value":64',b'"value":816',b'"value":128',b'"function":"native_disk_init_brk_plan"']:
  need(x in vm['bc_plan'],'original bounded planner wrapper '+x.decode())
 receipt_constants=consts(vm['bc_receipt_begin'])
 receipt_offsets=[receipt_constants[m[1]] for m in re.finditer(rb'call\(context,(\w+),\w+\) \{"function":"ac_write"\}',vm['bc_receipt_begin'])]
 need(receipt_offsets==list(range(976,1168,8)),'existing earlier 192-byte private receipt writes')
 linux=inputs['tests/linux_reference/brk_locked/mm/mmap.c'];ll=linux.decode().splitlines()
 slices={f'{lo}-{hi}':'\n'.join(ll[lo-1:hi])+'\n' for lo,hi in [(103,115),(132,215),(231,245)]}
 lbrk=slices['132-215'];llimits=slices['103-115'];lmlock=slices['231-245']
 need(lbrk.index('brk < min_brk')<lbrk.index('check_data_rlimit(')<lbrk.index('newbrk = PAGE_ALIGN(brk)')
      <lbrk.index('oldbrk == newbrk')<lbrk.index('brk <= mm->brk')<lbrk.index('check_brk_limits('),
      'pinned Linux raw DATA before align/same-page/shrink/growth limits')
 need(llimits.index('get_unmapped_area(')<llimits.index('mlock_future_ok(')
      and 'MAP_FIXED' in llimits and 'return origbrk;' in lbrk,'Linux placement prerequisite and failure old break')
 need('bytes >> PAGE_SHIFT' in lmlock and 'locked_pages += mm->locked_vm' in lmlock
      and 'rlimit(RLIMIT_MEMLOCK)' in lmlock and 'limit_pages >>= PAGE_SHIFT' in lmlock,
      'Linux original page/byte units and unsigned relation')
 need(abi['runtime_activation'] is False and abi['conditional_insertion']['runtime_hook_added'] is False
      and proof['active_or_composed_route_changed'] is False and abi['read_only_roots_may_alias'] is True,
      'inactive readonly conditional contract')
 need(abi['conditional_insertion']['existing_private_writes']==[[976,192],[816,128]],
      'no whole-coordinator zero-write overclaim')
 need(abi['conditional_insertion']['fixed_heap_is_not_Linux_get_unmapped_area'] is True
      and abi['conditional_insertion']['planner_actual_success_required_from_trusted_caller'] is True,
      'caller history and Linux placement remain explicit preconditions')
 for key in ['model_calls_by_author','compiler_calls','linker_calls','native_entries','provider_calls','guest_runs']:
  need(proof[key]==0,'source-stage zero execution '+key)
 need(abi['full_linux_acceptance']==proof['full_linux_acceptance']=='HOLD','full Linux boundary')
 docret=author_defs['documentation'].body[0]
 need(isinstance(docret,ast.Return) and isinstance(docret.value,ast.Call)
      and isinstance(docret.value.func,ast.Attribute) and docret.value.func.attr=='encode'
      and not docret.value.args and not docret.value.keywords,'literal documentation encoding')
 need(literal_fstring(docret.value.func.value,{'source_id':identity(raw),'structure':structure})==files[DOC],
      'complete documentation literal/formula byte equality without executing author')
 calls=[ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n,ast.Call)]
 imports={a.name for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
 need(not imports&{'subprocess','ctypes','importlib'} and 'module.parse_program' in calls
      and not any(x in calls for x in ['module.invoke','module.run','module.execute']),
      'author source parsing only, no candidate model/native path')
 need(b"need(identity(core) == PINS['tools/check_mm_policy_source_model.py']" in author
      and b"exec(compile(core, str(core_path), 'exec'), module.__dict__)" in author,
      'same preverified parser source bytes loaded; no cached source substitution')
 receipts={}
 for mode,check in [('write',False),('check',True)]:
  name=f'validation/brk-mlock-admission-source-8180/author-{mode}-receipt.json';r=json.loads(files[name])
  need(r['status']=='PASS' and r['check'] is check and r['author']==identity(author) and r['inputs']==pins,
       'original author receipt attribution')
  need(r['outputs']=={k:identity(files[k]) for k in [SOURCE,ABI,PROOF,DOC]}
       and r['all_inputs_outputs_reread'] is True and r['source_parser_only'] is True,'complete original output identities')
  need(all(r[k]==0 for k in ['HIA_model_calls','compiler_calls','linker_calls','provider_calls','native_subject_calls','guest_runs']),
       'original author zero entry counters')
  need(files[name]==files[f'validation/brk-mlock-admission-source-8180/author-{mode}.stdout']
       and files[f'validation/brk-mlock-admission-source-8180/author-{mode}.stderr']==b'',
       'original raw author streams')
  receipts[mode]=identity(files[name])
 graph={n:[] for n in bodies}
 for caller,block,callee in p['calls']:graph[caller].append(callee)
 visited=set();active=set()
 def visit(n):
  need(n not in active,'acyclic internal call graph')
  if n in visited:return
  active.add(n)
  for child in graph[n]:visit(child)
  active.remove(n);visited.add(n)
 visit(EXPORT)
 need(visited==set(bodies),'all nineteen functions are public-reachable and closed')
 report=dict(schema='heptakernel.brk-mlock-admission-independent-source-review.v1',
  status='STATIC_SOURCE_REVIEW_PASS',findings=[],source=identity(raw),delivery=identity(manifest_raw),
  author=identity(author),abi=identity(files[ABI]),proof=identity(files[PROOF]),documentation=identity(files[DOC]),
  method='Independent file/AST/SSA/type/effect/CFG and complete-body/data comparison; no author, model, compiler, linker, or subject invocation.',
  reviewer=identity(own),reviewer_parser_lineage=dict(source=identity(old_parser),unchanged_functions=reused),
  input_count=len(pins),delivered_paths=len(files),source_structure=structure,independent_counts=p['counts'],
  functions=p['functions'],calls=p['calls'],operations=p['operations'],public_reachable_functions=sorted(visited),
  entire_prefix_original=identity(prefix_raw),entire_original_mlock=identity(scalar_raw),
  entire_source_composition_verified=True,plan_adaptations=adaptations,
  plan=dict(words=16,word_bytes=8,state_relative_word_offsets=state_offsets,plan_relative_word_offsets=plan_offsets,
   state_base=752,plan_base=816,state_last_byte=815,plan_last_byte=943,
   meanings=abi['plan_word_meanings'],all_words_full_u64_compared=True,no_new_numeric_or_CFG_changes_in_six_helpers=True),
  order=['original DATA/policy status returned unchanged','all16 original plan words matched','growth decision2 only','original mlock predicate'],
  mlock=dict(actual_argument_roles=abi['mlock_inputs'],scalar_return_compared_full_u64_to_one=True,
   cap_validation_only_when_growth_scalar_is_called=True,non_growth_skip_includes_original_refusal4=True,
   uint64_addition_wrap_retained=True,no_infinity_shortcut=True,checked_shift_literal=12),
  predicted_metadata=abi['metadata'],metadata_observed_from_compiler=False,
  existing_VM_insertion=dict(source=identity(inputs['src/disk_init_brk_data_vm_frame.hepta']),
   route=identity(route),edge=abi['conditional_insertion']['edge'],full_u64_zero_guard=True,
   preceding_private_write_ranges=[[976,192],[816,128]],route_changed=False,VM_or_provider_interpreted=False),
  pinned_linux=dict(source=identity(linux),commit=abi['linux_basis']['commit'],excerpts=slices,
   get_unmapped_area_before_mlock=True,raw_DATA_before_align_samepage_shrink=True,failed_brk_returns_origbrk=True),
  author_original_receipts=receipts,all_input_bytes_reread=True,
  source_input_inventory=observed,input_paths_reread=len(observed),
  reviewer_execution=dict(candidate_author=0,HIA_parser_or_model=0,HIA_entries=0,compiler=0,linker=0,
                          native_subject=0,provider=0,library_load=0,prelink=0,guest=0),
  scope=dict(component_stores=0,readonly_aliasing_allowed=True,actual_planner_call_history_authenticated=False,
   actual_live_MM_or_capability_producer_authenticated=False,Linux_MAP_FIXED_placement_qualified=False,
   real_locked_vm_accounting_implemented=False,VM_flags_or_physical_effects_qualified=False,
   whole_coordinator_prior_scratch_unchanged_claim=False,active_runtime_route_changed=False,
   full_linux_acceptance='HOLD'))
 def reread():
  for name,b in raws.items():need(Path(name).read_bytes()==b,'final complete byte readback '+name)
 reread()
 dest=OUT/'review.json';created=False
 try:
  data=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
  with dest.open('xb') as stream:created=True;stream.write(data)
  dest.chmod(0o600);need(dest.read_bytes()==data,'complete review byte readback');reread()
 except BaseException:
  if created:dest.unlink(missing_ok=True)
  raise
 print(json.dumps(dict(status=report['status'],report=identity(data),inputs=len(observed),
                       source_counts=p['counts'],HIA_entries=0,compiler=0,linker=0)))

if __name__=='__main__':main()


