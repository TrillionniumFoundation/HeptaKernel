from pathlib import Path
import hashlib,json,struct
r=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01/unit")
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
prep=json.loads((r/'preparation.json').read_bytes())
for pin in prep['inputs']:
 assert ident((r/pin['path']).read_bytes())=={k:pin[k] for k in ['bytes','sha256','git_blob']}
assert ident(Path(prep['compiler']['path']).read_bytes())=={k:prep['compiler'][k] for k in ['bytes','sha256','git_blob']}
assert (r/'compile.stdout').read_bytes()==b'' and (r/'compile.stderr').read_bytes()==b''
def elf(raw,kind):
 assert 64<=len(raw)<=4*1024*1024
 h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
 assert h[0][:7]==b'\x7fELF\x02\x01\x01' and h[1]==kind and h[2]==62 and h[3]==1 and h[8]==64 and h[11]==64
 at,count,names=h[6],h[12],h[13]
 assert 0<count<=128 and names<count and at+count*64<=len(raw)
 rows=[struct.unpack_from('<IIQQQQIIQQ',raw,at+i*64) for i in range(count)]
 def data(row):
  assert row[4]+row[5]<=len(raw)
  return raw[row[4]:row[4]+row[5]]
 namesraw=data(rows[names])
 def cstring(buf,offset):
  assert 0<=offset<len(buf)
  end=buf.index(0,offset)
  return buf[offset:end].decode('ascii')
 result={}
 for index,row in enumerate(rows):
  if row[1]!=8:assert row[4]+row[5]<=len(raw)
  name=cstring(namesraw,row[0])
  assert name not in result
  result[name]=(index,row,data(row) if row[1]!=8 else None)
 return result,rows,data,cstring

candidate=(r/'candidate.o').read_bytes()
image=(r/'ready-claim-selector-unit').read_bytes()
assert ident(candidate)==json.loads("{\"bytes\":3152,\"sha256\":\"f131aad2ebcac4bca986f2a995fa21cdc8298552c0cf5aabefa0553d839866f6\",\"git_blob\":\"e7eea477796762ee50412cdb36cf23cf17bc5493\"}")
cs,cr,cd,cc=elf(candidate,1)
es,er,ed,ec=elf(image,2)
ct=cs['.text'][2];cm=cs['.hia.abi'][2]
assert ident(ct)==json.loads("{\"bytes\":2067,\"git_blob\":\"2dd119d37c0edcfc536d448c3e87339eda0554b6\",\"sha256\":\"5df679833551a46e31fc1ab0c695a73455c5d8b8b335799c4f4f76afdd7b027e\"}")
assert ident(cm)==json.loads("{\"bytes\":352,\"git_blob\":\"0532d290859a649c4a2673c1d5269492782545d6\",\"sha256\":\"96af9c80b9fa523708f2142c4296f2e09c37bf29371f287ea29573ccbcb40021\"}")
assert cs['.rela.text'][2]==b''
text_index,text_row,text_bytes=es['.text']
assert text_row[1]==1 and text_row[2]&6==6
symindex,symrow,symdata=es['.symtab']
assert symrow[1]==2 and symrow[9]==24 and len(symdata)%24==0
strings=ed(er[symrow[6]])
symbols=[]
for at in range(0,len(symdata),24):
 name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symdata,at)
 symbols.append({'name':ec(strings,name),'info':info,'other':other,'section':section,'value':value,'size':size})
found=[s for s in symbols if s['name']=='f2']
assert len(found)==1
anchor=found[0]
assert anchor['info']==18 and anchor['other']==0 and anchor['section']==text_index and anchor['size']==69
module_start=anchor['value']-text_row[3]-1998
assert 0<=module_start and module_start+len(ct)<=len(text_bytes)
observed=text_bytes[module_start:module_start+len(ct)]
assert observed==ct
assert text_bytes.find(ct)==module_start and text_bytes.find(ct,module_start+1)==-1
assert es['.hia.abi'][2]==cm
h=struct.unpack_from('<16sHHIQQQIHHHHHH',image)
assert h[9]==56 and 0<h[10]<=128 and h[5]+h[10]*56<=len(image)
programs=[struct.unpack_from('<IIQQQQQQ',image,h[5]+i*56) for i in range(h[10])]
stack=[p for p in programs if p[0]==0x6474e551]
assert len(stack)==1 and stack[0][1]&1==0
record={'schema':'heptakernel.ready-claim-selector-linked-byte-review.v1','status':'PASS_COMPLETE_SAVED_PURE_SELECTOR_TEXT_AND_ABI','candidate':ident(candidate),'executable':ident(image),'complete_HIA_text':ident(ct),'complete_HIA_metadata':ident(cm),'module_text_bytes':len(ct),'metadata_bytes':len(cm),'module_text_section_offset':module_start,'module_text_address':text_row[3]+module_start,'export_anchor':anchor,'external_relocations':0,'nonexecutable_stack':True,'whole_text_and_metadata_equal':True,'all_staged_inputs_and_gcc_driver_unchanged':True,'unit_runs_at_this_review':0,'whole_kernel_caller_compiled':False,'atomic_claim_executed':False,'runtime_memory_snapshot':False,'old_stopped_paths_resumed':False}
raw=(json.dumps(record,indent=2)+'\n').encode()
with (r/'linked-byte-review.json').open('xb') as f:f.write(raw)
assert (r/'linked-byte-review.json').read_bytes()==raw
print(json.dumps({'report':ident(raw),'status':record['status'],'executable':record['executable'],'text_bytes':len(ct),'metadata_bytes':len(cm),'export_anchor':anchor}))
