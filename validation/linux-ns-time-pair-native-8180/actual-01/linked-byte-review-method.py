from pathlib import Path
import hashlib,json,struct,stat
r=Path('/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01')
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
obj=(r/'candidate.o').read_bytes()
image=(r/'ns-time-unit').read_bytes()
assert stat.S_ISREG((r/'ns-time-unit').lstat().st_mode) and (r/'ns-time-unit').stat().st_mode&stat.S_IXUSR
os_,orows,odata,ocstr=elf(obj,1)
es,erows,edata,ecstr=elf(image,2)
ot=os_['.text'][2];om=os_['.hia.abi'][2]
assert ident(ot)=={'bytes':2476,'sha256':'49ffb7525f1b868cfa55a814bc6882aad95e69f07a6c1f356609cdffed545179','git_blob':'2646b2b85334c05bc1540c38b26e1ac86781d3ee'}
assert ident(om)=={'bytes':672,'sha256':'579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22','git_blob':'a66b14c3c955e3ccc75d9468ba04e13068a8fb63'}
text_index,text_row,text_bytes=es['.text']
assert text_row[1]==1 and text_row[2]&6==6
start=text_bytes.find(ot)
assert start>=0 and text_bytes.find(ot,start+1)==-1 and text_bytes[start:start+len(ot)]==ot
assert es['.hia.abi'][2]==om
symindex,symrow,symdata=es['.symtab']
assert symrow[1]==2 and symrow[9]==24 and len(symdata)%24==0 and symrow[6]<len(erows)
strings=edata(erows[symrow[6]])
symbols=[]
for at in range(0,len(symdata),24):
 name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',symdata,at)
 symbols.append({'name':ecstr(strings,name),'info':info,'other':other,'section':section,'value':value,'size':size})
anchors=[]
for name,offset in [('native_linux_ns_to_timespec64',2334),('native_linux_ns_to_kernel_old_timeval64',2405)]:
 selected=[s for s in symbols if s['name']==name]
 assert len(selected)==1
 s=selected[0]
 assert s['info']==18 and s['other']==0 and s['section']==text_index and s['value']==text_row[3]+start+offset and s['size']==71
 anchors.append(s)
record={'schema':'heptakernel.ns-time-ordinary-unit-linked-bytes.v1','status':'PASS_COMPLETE_STANDALONE_OBJECT_BYTES_IN_LINKED_UNIT','object':ident(obj),'executable':ident(image),'complete_HIA_text':ident(ot),'complete_HIA_metadata':ident(om),'whole_text_occurrences_in_executable_text':1,'HIA_text_executable_section_offset':start,'HIA_text_virtual_address':text_row[3]+start,'exports':anchors,'all_four_staged_inputs_unchanged':True,'gcc_driver_unchanged':True,'compiler_stdout_bytes':0,'compiler_stderr_bytes':0,'object_external_relocations':0,'object_external_relocations_evidence':'98d7c36bbcd135f8a339372a6b811928a63204f2','native_unit_runs_at_this_review':0,'runtime_memory_inspection':False,'old_native_path_resumed':False}
out=(json.dumps(record,indent=2)+'\n').encode()
with (r/'linked-byte-review.json').open('xb') as f:f.write(out)
assert (r/'linked-byte-review.json').read_bytes()==out
print(json.dumps(record))
