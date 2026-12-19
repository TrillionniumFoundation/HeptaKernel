from pathlib import Path
import hashlib,json,struct,stat
r=Path('/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-01')
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
prep=json.loads((r/'preparation.json').read_bytes())
for pin in prep['inputs']:
 assert ident((r/pin['path']).read_bytes())=={k:pin[k] for k in ('bytes','sha256','git_blob')}
assert ident(Path(prep['compiler']['path']).read_bytes())=={k:prep['compiler'][k] for k in ('bytes','sha256','git_blob')}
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
provider=(r/'provider.o').read_bytes()
image=(r/'ready-bit-scan-unit').read_bytes()
cs,cr,cd,cc=elf(candidate,1)
ps,pr,pd,pc=elf(provider,1)
es,er,ed,ec=elf(image,2)
ct=cs['.text'][2];pt=ps['.text'][2]
cm=cs['.hia.abi'][2];pm=ps['.hia.abi'][2]
assert ident(ct)=={'bytes':1597,'sha256':'5c44bb260f3d05fe1f322633fe82ba29bcd3e516697a19ca9f15c6d522f7b8df','git_blob':'45764398884841dfd500eb82836a62f6fb523357'}
assert ident(pt)=={'bytes':1607,'sha256':'298abda64d533b9138f27e0a37c67ec9e36ac86615c2a8214e0d991b50216988','git_blob':'701654d50a3b451fdf9355c7485b7ebbca84da9e'}
assert ident(cm)=={'bytes':672,'sha256':'cae4205ef6bae36f17cc3faa68b19bb7af3a5153cbf14cdbfbae11233243648c','git_blob':'6592a24477500955da70f19a47492abe1dae0c4d'}
assert ident(pm)=={'bytes':992,'sha256':'5ff6ae282cc7e4ec0b0cd1ea99a26ffbbccaf208cd70e960ecae5c9a1adf1bce','git_blob':'07de068b40fa6ae477efb805a9fc3ca6f0c0488c'}
assert len(cs['.rela.text'][2])==24
assert struct.unpack('<QQq',cs['.rela.text'][2])==(1374,(3<<32)|4,-4)
assert ct[1373:1378]==b'\xe8\0\0\0\0' and ps['.rela.text'][2]==b''
text_index,text_row,text_bytes=es['.text']
assert text_row[1]==1 and text_row[2]&6==6
symindex,symrow,symdata=es['.symtab']
assert symrow[1]==2 and symrow[9]==24 and len(symdata)%24==0
strings=ed(er[symrow[6]])
symbols=[]
for at in range(0,len(symdata),24):
 name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symdata,at)
 symbols.append({'name':ec(strings,name),'info':info,'other':other,'section':section,'value':value,'size':size})
def function(name,size):
 found=[s for s in symbols if s['name']==name]
 assert len(found)==1
 s=found[0]
 assert s['info']==18 and s['other']==0 and s['section']==text_index and s['size']==size
 return s
ready_symbol=function('native_x86_ready_choose_bit_scan',69)
ready_start=ready_symbol['value']-text_row[3]-1528
provider_start=text_bytes.find(pt)
assert provider_start>=0 and text_bytes.find(pt,provider_start+1)==-1
assert ready_start>=0 and ready_start+len(ct)<=provider_start
assert text_bytes[provider_start:provider_start+len(pt)]==pt
anchors=[ready_symbol]
for name,offset,size in [('native_linux_ffs',1450,53),('native_linux_fls',1503,53),('native_linux_fls64',1556,51)]:
 s=function(name,size)
 assert s['value']==text_row[3]+provider_start+offset
 anchors.append(s)
target=anchors[-1]['value']
displacement=target-(text_row[3]+ready_start+1374+4)
assert -(1<<31)<=displacement<(1<<31)
expected=bytearray(ct)
struct.pack_into('<i',expected,1374,displacement)
observed=text_bytes[ready_start:ready_start+len(ct)]
assert observed==expected
assert es['.hia.abi'][2]==cm+pm
record={'schema':'heptakernel.ready-bit-scan-linked-byte-review.v1','status':'PASS_COMPLETE_TWO_OBJECT_TEXT_AND_METADATA_WITH_ONE_RESOLVED_CALL','candidate':ident(candidate),'provider':ident(provider),'executable':ident(image),'original_ready_text':ident(ct),'linked_ready_text':ident(observed),'complete_provider_text':ident(pt),'complete_concatenated_metadata':ident(cm+pm),'module_text_bytes':len(ct)+len(pt),'metadata_bytes':len(cm)+len(pm),'ready_text_section_offset':ready_start,'provider_text_section_offset':provider_start,'resolved_relocation':{'offset':1374,'type':4,'symbol_index':3,'addend':-4,'target':'native_linux_fls64','target_address':target,'signed_displacement':displacement,'bytes':4},'all_other_ready_text_bytes_equal':True,'all_provider_text_bytes_equal':True,'all_metadata_bytes_equal':True,'exports':anchors,'all_nine_staged_inputs_and_gcc_driver_unchanged':True,'compiler_stdout_bytes':0,'compiler_stderr_bytes':0,'unit_runs_at_this_review':0,'runtime_memory_inspection':False,'old_native_path_resumed':False}
raw=(json.dumps(record,indent=2)+'\n').encode()
with (r/'linked-byte-review.json').open('xb') as f:f.write(raw)
assert (r/'linked-byte-review.json').read_bytes()==raw
print(json.dumps(record))
