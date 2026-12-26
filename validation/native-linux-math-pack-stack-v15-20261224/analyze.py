#!/usr/bin/env python3
"""Narrow ordinary v15 fixed-frame x86-64 static stack/call analysis."""
import hashlib,json,pathlib,re,subprocess,sys
P=pathlib.Path
pack,closure,checkout,external=map(P,sys.argv[1:5]);lib=pack/'ordinary_math_v15.so'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
raw=(closure/'receipt.json').read_bytes();assert blob(raw)=="61849f43657bfaab738e8995b6a48b46ba0611f7"
r=json.loads(raw);assert r['checkout']=="2c849f7913840d7b34e8757671a2030caa0ac7f7"
paths=(closure/'paths.txt').read_text().splitlines();assert len(paths)==91
allfn=0
for path in paths+['external/pr434/src/linux_bit_scan_v1.hepta']:
 p=external if path.startswith('external/') else checkout/path;b=p.read_bytes();assert blob(b)==r['sources'][path]['blob'];allfn+=len(re.findall(r'^fn ',b.decode(),re.M))
def run(*a):return subprocess.check_output([str(v) for v in a],text=True)
textline=re.search(r'^\s*\[\s*\d+\]\s+\.text\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)',run('readelf','-SW',lib),re.M)
assert textline
textstart,size=(int(x,16) for x in textline.groups())
stackline=next(l for l in run('readelf','-Wl',lib).splitlines() if 'GNU_STACK' in l);assert re.search(r'\bRW\b',stackline) and 'RWE' not in stackline
assert not run('nm','-u',lib).strip() and 'NEEDED' not in run('readelf','-Wd',lib)
dis=run('objdump','-d','-w','-z',lib);ins=[]
for line in dis.splitlines():
 m=re.match(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} +)+)\s*\t(\S+)(?:\s+(.*))?$',line)
 if not m:
  assert not re.match(r'^\s*[0-9a-f]+:',line),line
  continue
 addr=int(m[1],16);nb=len(m[2].split());ins.append((addr,nb,m[3],(m[4] or '').strip()))
assert ins[0][0]==textstart and ins[-1][0]+ins[-1][1]==textstart+size
assert all(a[0]+a[1]==b[0] for a,b in zip(ins,ins[1:]))
allowed={'add','and','call','cmp','cqto','cs','div','idiv','imul','jb','je','jmp','jne','lea','leave','mov','movabs','movslq','movzbl','nop','nopl','nopw','or','push','ret','sar','seta','setae','setb','setbe','sete','setg','setl','setle','setne','shl','shr','sub','test','ud2','xchg','xor'}
assert {x[2] for x in ins}<=allowed
starts=[i for i,x in enumerate(ins) if x[2:]==('push','%rbp')];assert len(starts)==allfn+r['exports']==573
byaddr={ins[i][0]:j for j,i in enumerate(starts)};frames=[];slot_count=0;probes=0;returns=0;branch_count=0
for j,i in enumerate(starts):
 end=starts[j+1] if j+1<len(starts) else len(ins)
 assert ins[i+1][2:]==('mov','%rsp,%rbp')
 k=i+2;allocated=0;chunks=[]
 while k<end:
  a,nb,m,o=ins[k]
  if m=='sub' and re.fullmatch(r'\$0x[0-9a-f]+,%rsp',o):
   v=int(o.split(',')[0][1:],16);allocated+=v;chunks.append(v);k+=1
  elif (m,o)==('mov','(%rsp),%rax'):
   assert allocated>0;probes+=1;k+=1
  else:break
 assert allocated>0 and allocated%16==0 and chunks
 body=ins[k:end];last=len(body)-1
 while body[last][2] in ('nop','nopl','nopw','cs','xchg'):
  if body[last][2]=='cs':assert body[last][3].startswith('nop')
  if body[last][2]=='xchg':assert body[last][3]=='%ax,%ax'
  last-=1
 assert body[last][2]=='ret'
 bodyaddr={v[0]:v[2] for v in body[:last+1]};calls=[];retcount=0
 for q,(a,nb,m,o) in enumerate(body):
  if m=='call':
   target=int(o.split()[0],16);assert target in byaddr;calls.append(byaddr[target])
  if m.startswith('j'):
   target=int(o.split()[0],16);assert target in bodyaddr and bodyaddr[target]!='ret';branch_count+=1
  if m=='ret':assert not o and q>0 and body[q-1][2]=='leave';retcount+=1
  if m=='leave':assert q+1<len(body) and body[q+1][2]=='ret'
  assert m!='push' and not o.endswith('%rsp') and not o.endswith('%rbp') and '(%rsp' not in o and '(%rbp,' not in o
  direct=re.sub(r'(-?0x[0-9a-f]+)?\(%rbp\)','',o);assert '%rbp' not in direct and '%rsp' not in direct
  for offset in re.findall(r'(-?0x[0-9a-f]+)?\(%rbp\)',o):
   disp=int(offset,16) if offset else 0
   assert -allocated<=disp<=-8
   slot_count+=1
 assert retcount>0;returns+=retcount
 frames.append({'ordinal':j,'frame_bytes':allocated,'allocation_chunks':chunks,'calls':calls,'return_sites':retcount})
assert sum(len(v['calls']) for v in frames)==1220
# A branch cannot enter a foreign frame or a frame prologue. All explicit SP
# changes are the fixed prologue, immediate page probes, and leave/ret pairs.
# The call graph is acyclic; per-frame allocation includes caller return word
# and saved rbp. The longest sum is a conservative stack-pointer excursion
# across actual direct calls. It does not account for external interrupt,
# signal or libc callback stacks, or prove arbitrary pointer data accesses.
cache={};visiting=set()
def bound(i):
 if i in cache:return cache[i]
 assert i not in visiting,"recursive frame cycle";visiting.add(i)
 child=max((bound(x) for x in frames[i]['calls']),default=(0,0,[]),key=lambda x:x[0])
 out=(16+frames[i]['frame_bytes']+child[0],1+child[1],[i]+child[2])
 cache[i]=out;visiting.remove(i);return out
def depth(i,chain):
 assert i not in chain
 return 1+max((depth(c,chain+[i]) for c in set(frames[i]['calls'])),default=0)
names={int(l.split()[0],16):l.split()[2] for l in run('nm','-n',lib).splitlines() if len(l.split())==3 and l.split()[1]=='T'}
assert len(names)==221 and set(names.values())=={x for p in r['sources'].values() for x in p['exports']}
exports={}
for addr,n in names.items():
 assert addr in byaddr;i=byaddr[addr];b,h,path=bound(i)
 exports[n]={'conservative_call_stack_bytes':b,'max_depth_frames':depth(i,[]),'max_byte_path_depth':h,'max_byte_path_frame_ordinals':path}
assert len(cache)==len(frames)
worst=max(exports,key=lambda n:exports[n]['conservative_call_stack_bytes']);maximum=exports[worst]['conservative_call_stack_bytes']
print(json.dumps({'library_sha256':sha(lib.read_bytes()),'closure_receipt_blob':blob(raw),'decoded_text_bytes':size,'decoded_instructions':len(ins),'source_hia_function_count':allfn,'actual_export_wrappers':len(names),'actual_frame_count':len(frames),'actual_return_sites':returns,'actual_direct_branch_sites':branch_count,'actual_direct_call_sites':sum(len(f['calls']) for f in frames),'qualified_original_typed_cross_object_sites':r['actual_plt32_sites'],'additional_direct_internal_call_sites':1220-r['actual_plt32_sites'],'direct_rbp_slot_references_in_frame':slot_count,'fixed_prologue_stack_probes':probes,'maximum_single_frame_bytes':max(f['frame_bytes'] for f in frames),'maximum_conservative_call_stack_bytes':maximum,'maximum_path_depth_frames_any_export':max(v['max_depth_frames'] for v in exports.values()),'worst_export':worst,'actual_exports':exports,'frame_graph_sha256':sha(json.dumps(frames,sort_keys=True).encode()),'scope':'Conservative stack-pointer excursion for the exact ordinary userspace x86-64 ELF fixed frame/direct call subset, all text bytes decoded, direct stack slot offsets, no recursion or unclassified SP modifications. Not arbitrary pointer provenance/memory safety, interrupt/signal/libc stack theorem, kernel stack qualification or actual production.'},indent=2,sort_keys=True))
