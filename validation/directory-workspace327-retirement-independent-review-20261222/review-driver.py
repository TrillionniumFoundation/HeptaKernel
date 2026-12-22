import ast,hashlib,importlib.util,json,re,struct,subprocess,sys,time
from pathlib import Path
BASE=Path('/home/qq/.heptakernel-active-6caa/directory-workspace327-retirement-native-r1')
ROOT=BASE/'HeptaKernel';REPORT=BASE/'closed-graph-r1/report.json'
OUT=Path('/home/qq/.heptakernel-active-6caa/directory-workspace327-retirement-abi-review-r1')/'linked-static-r4'
OUT.mkdir(exist_ok=False)
READS={}
def read(path):
 p=Path(path).resolve();b=p.read_bytes()
 row=dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
 if str(p) in READS:assert READS[str(p)]==row,str(p)
 READS[str(p)]=row
 return b
def sh(raw):return hashlib.sha256(raw).hexdigest()
def require(ok,msg):
 if not ok:raise ValueError(msg)
def parse(raw):
 require(raw[:6]==b'\x7fELF\x02\x01','ELF64 LE')
 require(struct.unpack_from('<HHI',raw,16)[1:]==(62,1),'x86_64 version')
 at=struct.unpack_from('<Q',raw,40)[0]
 size,count,names=struct.unpack_from('<HHH',raw,58)
 require(size==64 and at+size*count<=len(raw),'section extent')
 headers=[struct.unpack_from('<IIQQQQIIQQ',raw,at+i*64) for i in range(count)]
 nh=headers[names];strings=raw[nh[4]:nh[4]+nh[5]]
 def cstr(b,n):
  e=b.index(0,n);return b[n:e].decode()
 secs={}
 for i,h in enumerate(headers):
  if h[1]!=8:require(h[4]+h[5]<=len(raw),'section bytes')
  name=cstr(strings,h[0]);require(name not in secs,'duplicate section name')
  secs[name]=dict(index=i,type=h[1],flags=h[2],address=h[3],offset=h[4],size=h[5],link=h[6],alignment=h[8],entsize=h[9],data=raw[h[4]:h[4]+h[5]])
 sym=secs['.symtab'];strings_h=headers[sym['link']];ss=raw[strings_h[4]:strings_h[4]+strings_h[5]]
 require(sym['entsize']==24 and sym['size']%24==0,'symbols')
 symbols=[];byname={}
 for at in range(0,sym['size'],24):
  n,info,other,section,value,size=struct.unpack_from('<IBBHQQ',sym['data'],at)
  name=cstr(ss,n);row=dict(name=name,info=info,section=section,value=value,size=size)
  symbols.append(row)
  if name:
   if name in byname:require(byname[name]==row,'duplicate symbol')
   byname[name]=row
 return dict(sections=secs,symbols=symbols,named=byname,etype=struct.unpack_from('<H',raw,16)[0])
def metadata(raw):
 require(raw[:8]==b'HIALVW01','ABI magic')
 version,count,size=struct.unpack_from('<3Q',raw,8)
 require(version==1 and size==320 and len(raw)==32+count*size,'ABI complete extent')
 rows=[]
 for i in range(count):
  r=raw[32+320*i:32+320*(i+1)]
  kind,n,arity,result,effects=struct.unpack_from('<5Q',r)
  require(kind in (1,2) and 0<n<=128 and arity<=16,'ABI dimensions')
  params=list(struct.unpack_from('<'+'Q'*arity,r,40))
  name=r[168:168+n].decode()
  symbol,calls,contract=struct.unpack_from('<3Q',r,296)
  rows.append(dict(kind=kind,name=name,parameters=params,result=result,effects=effects,
   register_words=sum(2 if x in (6,7) else 1 for x in params),symbol=symbol,calls=calls,contract=contract))
 return rows
types={'u64':1,'u32':3,'readbuf':6,'mutbuf':7}
effects={'read':2,'write':4,'trap':8,'privilege':16}
def signature(parameters,result,eff,decl=False):
 ps=parameters.split(',') if parameters else []
 if decl:ps=[x.split(':',1)[1] for x in ps]
 return dict(parameters=[types[x] for x in ps],result=types[result],
  effects=sum(effects[x] for x in eff.split(',') if x))
def write(name,value):
 (OUT/name).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
result=dict(schema='heptakernel.directory-workspace327-retirement-readonly-abi-review.v1',
 status='FAIL',new_hia_compilations=0,new_native_gate_calls=0,new_subject_calls=0,new_guest_executions=0,
 original_r1_source_inventory_limitation=['src/disk_init_workspace_claim.hepta','src/default_task_workspace_activation.hepta','compatibility/disk-init-workspace-claim-abi.json'],
 source_inventory_limitation_names_not_yet_asserted=False,
 previous_review_attempts=['linked-static-r1 audit parser KeyError u32 before decoder','second script SyntaxError before script execution/file operations','linked-static-r3 audit parser lacked u32 import type; no decoder or subject execution'])
try:
 rb=read(REPORT);require(sh(rb)=='64d43465e0b8ee837124eb7a2446a4060015b3203430738a9c6678a63fa2cc04','report pin')
 j=json.loads(rb);spec=j['declared_composition'];roles=spec['roles']
 require(spec['objects']==8 and spec['records']==22 and spec['relocations']==8 and spec['exports']==15,'composition')
 result['original_report']=dict(path=str(REPORT),bytes=len(rb),sha256=sh(rb))
 # Bind every declared source and its frozen snapshot, without repairing the R1 inventory.
 for name,row in j['source_inputs'].items():
  b=read(ROOT/name);snap=read(REPORT.parent/'inputs'/name)
  require(b==snap and len(b)==row['bytes'] and sh(b)==row['sha256'],'source:'+name)
 result['declared_source_inputs_checked']=len(j['source_inputs'])
 # Recheck the complete fixed copied admission/text/stack algorithms by AST source segments.
 original=read(ROOT/'tests/default_task_workspace_memory_build_support.py')
 current=read(ROOT/'tests/directory_workspace327_retirement_build_support.py')
 require(sh(current)=='f0787921155b746fbb18c06ff2295999d21ef00717ae14c528a2417d0889259a','R1 builder pin')
 def fbytes(raw,name):
  s=raw.decode();ns=[n for n in ast.parse(s).body if isinstance(n,ast.FunctionDef) and n.name==name]
  require(len(ns)==1,'function uniqueness');return ast.get_source_segment(s,ns[0]).encode()
 generic=('inspect_object','compile_source','text_bindings','admit_and_link_static','measure_stack',
  'snapshot_sources','verify_sources','output_files','verify_outputs','verify_environment','verify_compiles','bind_graph','verify_graph')
 for name in generic:require(fbytes(original,name)==fbytes(current,name),'generic body:'+name)
 result['whole_copied_functions']=list(generic)
 linked=read(j['shared_library']['path'])
 require(len(linked)==j['shared_library']['bytes'] and sh(linked)==j['shared_library']['sha256'],'linked identity')
 final=parse(linked);require(final['etype']==3,'shared ELF')
 finaltext=final['sections']['.text'];providers={};objects={};intervals=[];metas=[];edges=[]
 for role in roles:
  row=j[role];path=Path(row['path']);raw=read(path);sraw=read(path.with_suffix('.hepta'))
  require(sh(raw)==row['object_sha256'] and sh(sraw)==row['source_sha256'],'object/source:'+role)
  for n in range(2):
   require(read(path.with_name(path.stem+f'.compile-{n}.stdout'))==raw,'compile stdout')
   require(read(path.with_name(path.stem+f'.compile-{n}.stderr'))==b'','compile stderr')
  obj=parse(raw);require(obj['etype']==1,'ET_REL')
  text=obj['sections']['.text'];require(len(text['data'])==row['text_bytes'] and sh(text['data'])==row['text_sha256'],'object text')
  recs=metadata(obj['sections']['.hia.abi']['data']);require(recs==row['abi'],'metadata report')
  source=sraw.decode()
  names=re.fullmatch(r'exports\(([^)]*)\)',source.splitlines()[1]).group(1).split(',')
  imports={m[1]:signature(m[2],m[3],m[4]) for m in re.finditer(r'^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$',source,re.M)}
  funcs={m[1]:signature(m[2],m[3],m[4],True) for m in re.finditer(r'^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)$',source,re.M) if m[1] in names}
  exports={n:s for n,s in obj['named'].items() if s['info']==18 and s['section']==text['index']}
  require(set(exports)==set(names),'source global exports')
  require({r['name'] for r in recs if r['kind']==1}==set(imports),'source imports')
  require({r['name'] for r in recs if r['kind']==2}==set(names),'source ABI exports')
  for record in recs:
   sig=(funcs if record['kind']==2 else imports)[record['name']]
   require(all(record[k]==sig[k] for k in sig),'signature:'+record['name'])
   require(record['contract']==1 and record['register_words']<=6,'ordinary six-word ABI')
   if record['kind']==1:
    actual=len(re.findall(r'\{"function":"'+re.escape(record['name'])+r'"\}',source))
    require(actual==record['calls'],'HIA external call count')
   else:
    require(record['name'] not in providers,'duplicate provider')
    providers[record['name']]=(role,record)
  undefined={n for n,s in obj['named'].items() if s['section']==0}
  require(undefined==set(imports),'undefined actual imports')
  bases={final['named'][n]['value']-s['value'] for n,s in exports.items()}
  require(len(bases)==1,'single contiguous object placement');base=bases.pop()
  expected=bytearray(text['data']);rel=obj['sections'].get('.rela.text',{'data':b''})['data']
  require(len(rel)%24==0,'relocation size')
  sites=[]
  for at in range(0,len(rel),24):
   off,info,add=struct.unpack_from('<QQq',rel,at)
   require(info&0xffffffff==4 and add==-4 and 0<off and off+4<=len(expected),'rel32 type/extent')
   require(expected[off-1]==0xe8 and expected[off:off+4]==b'\0'*4,'rel32 original bytes')
   name=obj['symbols'][info>>32]['name'];require(name in imports,'rel32 target name')
   dst=final['named'][name]['value'];disp=dst+add-base-off
   require(-(1<<31)<=disp<(1<<31),'signed32');struct.pack_into('<i',expected,off,disp)
   require(base+off+4+struct.unpack_from('<i',expected,off)[0]==dst,'true call target')
   sites.append(off);edges.append(dict(caller=role,target=name,site=base+off-1,address=dst))
  require(len(sites)==len(set(sites)) and len(sites)==sum(r['calls'] for r in recs if r['kind']==1),'all rel32s')
  for sec in obj['sections'].values():
   if sec['type'] in (4,9):require(sec['data']==rel or sec['size']==0,'extra relocation sections')
  pos=base-finaltext['address'];require(pos>=0 and pos+len(expected)<=len(finaltext['data']),'final text extent')
  require(finaltext['data'][pos:pos+len(expected)]==expected,'full final text')
  for n,s in exports.items():
   f=final['named'][n];require(f['info']==18 and f['size']==s['size'] and f['section']==finaltext['index'],'export shape')
  intervals.append((base,base+len(expected),role));metas.append(obj['sections']['.hia.abi']['data'])
  objects[role]=dict(path=str(path),source_sha256=sh(sraw),object_sha256=sh(raw),text_base=base,text_bytes=len(expected),
   exports=list(exports),imports=imports,metadata_records=len(recs),relocation_count=len(sites),parsed_records=recs)
 require(len(providers)==15 and len(edges)==8,'graph dimensions')
 require(final['sections']['.hia.abi']['data']==b''.join(metas) and len(b''.join(metas))==7296,'whole concatenated metadata')
 require(not {n for n,s in final['named'].items() if s['section']==0},'no undefined final')
 require({n for n,s in final['named'].items() if s['info']==18 and s['section']==finaltext['index']}==set(providers),'all final providers')
 intervals.sort();require(all(x[1]<=y[0] for x,y in zip(intervals,intervals[1:])),'disjoint object text')
 for role,o in objects.items():
  for r in o['parsed_records']:
   if r['kind']==1:
    prole,p=providers[r['name']]
    require(all(r[k]==p[k] for k in ('parameters','result','effects','register_words','contract')),'provider exact signature')
 for e in edges:e['provider']=providers[e['target']][0]
 result.update(objects=objects,actual_import_edges=edges,full_text_object_count=8,metadata_bytes=7296)
 # Save a fresh, explicit read-only objdump stream and run the unchanged checker on it.
 checker=ROOT/'tools/check_disk_init_boot_stack.py';cb=read(checker)
 require(sh(cb)==j['stack']['checker']['sha256'],'checker exact bytes')
 policy=read(ROOT/'compatibility/disk-init-boot-stack-abi.json')
 require(sh(policy)==j['stack']['policy']['sha256'],'policy exact bytes')
 decoder=Path(j['stack']['decoder']['path']);db=read(decoder)
 require(sh(db)==j['stack']['decoder']['sha256'],'decoder exact bytes')
 textpath=OUT/'linked-text.bin';textpath.write_bytes(finaltext['data'])
 argv=[str(decoder),'-D','-z','-w','-b','binary','-m','i386:x86-64','-M','intel','--insn-width=16',
  '--adjust-vma='+str(finaltext['address']),str(textpath)]
 t=time.monotonic();run=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
 (OUT/'objdump.stdout').write_bytes(run.stdout);(OUT/'objdump.stderr').write_bytes(run.stderr)
 write('objdump-command.json',dict(argv=argv,returncode=run.returncode,elapsed_seconds=time.monotonic()-t,
  stdout=dict(bytes=len(run.stdout),sha256=sh(run.stdout)),stderr=dict(bytes=len(run.stderr),sha256=sh(run.stderr))))
 require(run.returncode==0 and not run.stderr.strip(),'decoder success')
 require(textpath.read_bytes()==finaltext['data'],'immutable decode input')
 sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
 specm=importlib.util.spec_from_file_location('_abi_retirement_stack_review',checker);module=importlib.util.module_from_spec(specm)
 sys.modules[specm.name]=module;specm.loader.exec_module(module)
 instructions={};cursor=finaltext['address']
 for line in run.stdout.decode().splitlines():
  m=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
  if not m:continue
  address=int(m[1],16);octets=bytes.fromhex(m[2]);rendered=m[3].split('#',1)[0].strip();parts=rendered.split(None,1)
  require(address==cursor and 0<len(octets)<=15 and bool(parts),'complete decoder addresses')
  require(finaltext['data'][address-finaltext['address']:address-finaltext['address']+len(octets)]==octets,'complete decoder bytes')
  instructions[address]=module.Instruction(address,octets,parts[0],parts[1] if len(parts)>1 else '')
  cursor+=len(octets)
 require(cursor==finaltext['address']+len(finaltext['data']),'total decoder coverage')
 symbols={n:s['value'] for n,s in final['named'].items()}
 stacks={};wrapper_streams={};functions={}
 for name in providers:
  analyzer=module.Analyzer(instructions,[(finaltext['address'],cursor)],symbols,-1,65536)
  bound=analyzer.function(symbols[name]);require(bound['return_sites']>0 and not analyzer.handoff_sites,'complete normal exports')
  row=dict(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=bound['bytes']+8,
   required_stack_bytes=3*(bound['bytes']+8)+4096,reachable_functions=len(analyzer.functions),critical_chain=bound['chain'])
  expected=j['stack']['exports'][name]
  require(all(expected[k]==v for k,v in row.items()),'stack report reproduced:'+name)
  require(row['required_stack_bytes']<=65536,'new stack policy')
  stacks[name]=row
  for (address,mode),f in analyzer.functions.items():
   key=hex(address)+':'+mode
   if key in functions:require(functions[key]==f,'function analysis consistency')
   functions[key]=f
  entry=final['named'][name];start=entry['value'];end=start+entry['size']
  wrapper_streams[name]=[dict(address=i.address,raw=i.raw.hex(),operation=i.operation,operands=i.operands) for at,i in instructions.items() if start<=at<end]
 maximum=max(stacks,key=lambda n:stacks[n]['required_stack_bytes'])
 require(stacks[maximum]['required_stack_bytes']==63808,'R1 bound')
 write('function-graphs.json',functions);write('export-wrappers.json',wrapper_streams)
 result.update(stack_exports=stacks,maximum_export=maximum,required_stack_bytes=63808,
  standalone_policy_headroom_bytes=65536-63808,original_analyzer_functions=len(functions),
  decoded_text_bytes=len(finaltext['data']),decoded_instruction_count=len(instructions),
  source_inputs_not_promoted_to_full_R2=True,subject_stack_invocation_count=0,
  analysis_uses_fresh_decoder_stdout=True,full_image_stack_qualification=False)
 # Re-read every original byte stream and enumerate the original output tree.
 for p,ident in READS.items():
  b=Path(p).read_bytes();require(len(b)==ident['bytes'] and sh(b)==ident['sha256'],'final reread:'+p)
 actual={str(p.relative_to(REPORT.parent)) for p in REPORT.parent.rglob('*') if p.is_file() and p!=REPORT}
 require(actual==set(j['output_files']),'original output path inventory')
 result.update(status='PASS',original_report_and_sources_unchanged=True,original_output_manifest_paths_unchanged=True)
except BaseException as error:
 result['error']=repr(error)
 raise
finally:
 result['reads']=READS
 write('report.json',result)
 print(json.dumps({k:v for k,v in result.items() if k not in ('reads','objects','stack_exports')},sort_keys=True))
