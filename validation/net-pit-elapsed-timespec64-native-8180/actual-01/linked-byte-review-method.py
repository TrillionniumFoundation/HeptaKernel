from pathlib import Path
import hashlib,json,struct,stat
r=Path('/workspace/scratch/8180d1087e74/source-review-02/pit-elapsed-unit-01')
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
candidate=(r/'pit-elapsed-timespec64.o').read_bytes()
provider=(r/'ns-time-pair.o').read_bytes()
image=(r/'pit-elapsed-lower-unit').read_bytes()
cs,cr,cd,cc=elf(candidate,1)
ps,pr,pd,pc=elf(provider,1)
es,er,ed,ec=elf(image,2)
ct=cs['.text'][2];pt=ps['.text'][2]
cm=cs['.hia.abi'][2];pm=ps['.hia.abi'][2]
assert ident(ct)=={'bytes':1540,'sha256':'c88220f974be0e3d70efb2ffd9360fbf1c410fd1472379dcf63b870e3ae0cc66','git_blob':'0669636d4d3d6ba5f10158915cf18dda9ad719ea'}
assert ident(pt)=={'bytes':2476,'sha256':'49ffb7525f1b868cfa55a814bc6882aad95e69f07a6c1f356609cdffed545179','git_blob':'2646b2b85334c05bc1540c38b26e1ac86781d3ee'}
assert ident(cm)=={'bytes':672,'sha256':'2fbc152dd343ca55ed68ea6ed9a2a86a1f60e94f5d0d3f950cc9cde0cd4ecfa5','git_blob':'e4c18e9c7704306285fc24a16ca98b540dc6d62d'}
assert ident(pm)=={'bytes':672,'sha256':'579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22','git_blob':'a66b14c3c955e3ccc75d9468ba04e13068a8fb63'}
assert len(cs['.rela.text'][2])==24
assert struct.unpack('<QQq',cs['.rela.text'][2])==(1333,(3<<32)|4,-4)
assert ct[1332:1337]==b'\xe8\0\0\0\0' and ps['.rela.text'][2]==b''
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
candidate_symbol=function('native_pit_epoch_elapsed_lower_timespec64',91)
candidate_start=candidate_symbol['value']-text_row[3]-1449
provider_start=text_bytes.find(pt)
assert provider_start>=0 and text_bytes.find(pt,provider_start+1)==-1
assert candidate_start>=0 and candidate_start+len(ct)<=provider_start
assert text_bytes[provider_start:provider_start+len(pt)]==pt
anchors=[candidate_symbol]
for name,offset,size in [('native_linux_ns_to_timespec64',2334,71),('native_linux_ns_to_kernel_old_timeval64',2405,71)]:
 s=function(name,size)
 assert s['value']==text_row[3]+provider_start+offset
 anchors.append(s)
target=anchors[1]['value']
displacement=target-(text_row[3]+candidate_start+1333+4)
assert -(1<<31)<=displacement<(1<<31)
expected=bytearray(ct)
struct.pack_into('<i',expected,1333,displacement)
observed=text_bytes[candidate_start:candidate_start+len(ct)]
assert observed==expected
assert es['.hia.abi'][2]==cm+pm
record={'schema':'heptakernel.pit-elapsed-linked-byte-review.v1','status':'PASS_COMPLETE_TWO_OBJECT_TEXT_AND_METADATA_WITH_ONE_RESOLVED_CALL','candidate':ident(candidate),'provider':ident(provider),'executable':ident(image),'original_candidate_text':ident(ct),'linked_candidate_text':ident(observed),'complete_provider_text':ident(pt),'complete_concatenated_metadata':ident(cm+pm),'module_text_bytes':len(ct)+len(pt),'metadata_bytes':len(cm)+len(pm),'candidate_text_section_offset':candidate_start,'provider_text_section_offset':provider_start,'resolved_relocation':{'offset':1333,'type':4,'symbol_index':3,'addend':-4,'target':'native_linux_ns_to_timespec64','target_address':target,'signed_displacement':displacement,'bytes':4},'all_other_candidate_text_bytes_equal':True,'all_provider_text_bytes_equal':True,'all_metadata_bytes_equal':True,'exports':anchors,'all_nine_staged_inputs_and_gcc_driver_unchanged':True,'compiler_stdout_bytes':0,'compiler_stderr_bytes':0,'unit_runs_at_this_review':0,'runtime_memory_inspection':False,'old_native_path_resumed':False}
raw=(json.dumps(record,indent=2)+'\n').encode()
with (r/'linked-byte-review.json').open('xb') as f:f.write(raw)
assert (r/'linked-byte-review.json').read_bytes()==raw
print(json.dumps(record))
