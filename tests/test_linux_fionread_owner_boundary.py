#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare retained native FIONREAD integer boundaries with raw pinned Linux.

Only the legacy four-byte output location is used here. This does not qualify
owned pointers; it establishes whether the original arithmetic can be retained.
"""
import argparse,ctypes as C,gzip,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
import linux_owned_fionread_reference as reference
sha,identity=reference.sha,reference.identity
def words(*values):return struct.pack('<'+'Q'*len(values),*(v&reference.U64 for v in values))
def state(size,cursor):
 raw=bytearray(8992)
 for i in range(8):
  struct.pack_into('<4Q',raw,32*i,1,0,0,0)
  struct.pack_into('<2Q',raw,256+16*i,1,0)
  struct.pack_into('<6Q',raw,384+48*i,1,0,0,0,0,0)
 for fd in (0,1):
  struct.pack_into('<4Q',raw,32*fd,2,1,3,0)
  struct.pack_into('<2Q',raw,256+16*fd,2,0)
 struct.pack_into('<6Q',raw,384,2,1,cursor,3,1024,2)
 struct.pack_into('<2Q',raw,768,100,size)
 raw[784:784+size]=bytes((97+13*i)&255 for i in range(size))
 struct.pack_into('<2Q',raw,4880,200,0)
 return bytes(raw)
def text_section(raw):
 offset=struct.unpack_from('<Q',raw,40)[0];width,count,names=struct.unpack_from('<3H',raw,58)
 headers=[struct.unpack_from('<IIQQQQIIQQ',raw,offset+i*width) for i in range(count)]
 strings=raw[headers[names][4]:headers[names][4]+headers[names][5]]
 for row in headers:
  if strings[row[0]:].split(b'\0',1)[0]==b'.text':return row[3],raw[row[4]:row[4]+row[5]]
 raise AssertionError('No .text')
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for key in ('runtime-report','linux-report','source-root','output'):p.add_argument('--'+key,type=Path,required=True)
 a=p.parse_args()
 for key,value in vars(a).items():setattr(a,key,value.resolve())
 out=a.output;out.mkdir(parents=True,exist_ok=False)
 report=dict(schema='heptakernel.retained-fionread-linux-integer-boundaries.v1',status='FAIL',
  owned_pointers_qualified=False,runtime_qualified=False,privileged_executions=0,full_linux_acceptance='HOLD')
 try:
  original=json.loads(a.runtime_report.read_bytes());linux=json.loads(a.linux_report.read_bytes())
  assert original['status']=='BUILT' and linux['status']=='PASS' and linux['target_linux_release']=='7.3.4'
  index=12;object_path=Path(original['native']['object_paths'][index]);digest=original['native']['object_sha256'][index]
  assert object_path.name=='fionread.o' and sha(object_path.read_bytes())==digest=='b745bdb2ea52ca963b94284166c0d5ff7bebbfe59e2fbd0d108c98560c0c906a'
  inputs=[Path(__file__).resolve(),Path(reference.__file__).resolve(),a.runtime_report,a.linux_report,object_path,
   a.source_root/'src/x86_vfs_fionread_syscalls.hepta',a.source_root/'tests/vfs_fionread_support.py',
   a.source_root/'src/x86_vfs_scalar_syscalls.hepta']
  report['inputs']={};snapshots=out/'inputs';snapshots.mkdir()
  for i,path in enumerate(inputs):
   row=identity(path);snapshot=snapshots/(str(i)+'-'+path.name);snapshot.write_bytes(path.read_bytes())
   row['snapshot']=identity(snapshot);report['inputs'][str(path)]=row
  tools={k:identity(Path(shutil.which(k))) for k in ('ld','nm')};tools['python']=identity(sys.executable);report['tools']=tools
  library=out/'retained-fionread.so';commands=[]
  for label,argv in (('link',[tools['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',library,object_path]),
    ('symbols',[tools['nm']['path'],'-D','--defined-only',library])):
   process,command=reference.run(argv,out,label);commands.append(command);assert process.returncode==0,process.stderr
  symbols=process.stdout.decode().splitlines();export=[r for r in symbols if r.endswith(' vfs_fionread_syscalls')]
  assert len(export)==1
  exported=int(export[0].split()[0],16);loaded=C.CDLL(str(library));fn=loaded.vfs_fionread_syscalls
  fn.argtypes,fn.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
  base=C.cast(fn,C.c_void_p).value-exported;text_at,text=text_section(library.read_bytes())
  assert C.string_at(base+text_at,len(text))==text
  selected=[r for r in reference.cases() if r['label'].startswith('signed32-')]
  observations={r['label']:r for r in linux['campaigns']['pc']['rows']};rows=[]
  with gzip.open(out/'complete-calls.jsonl.gz','wt') as trace:
   for case in selected:
    q=bytearray(128);struct.pack_into('<Q',q,0,16);struct.pack_into('<3Q',q,24,1,0x541b,0x600080)
    user=reference.pattern()[:4096];canonical=state(case['size'],case['cursor']);before=(bytes(q),user,canonical)
    arrays=[C.create_string_buffer(b'G'*32+b+b'Z'*32) for b in before];arguments=[]
    for array,raw in zip(arrays,before,strict=True):arguments.extend((C.addressof(array)+32,len(raw)))
    result=C.c_int32(fn(*arguments)).value;after=[]
    for array,raw in zip(arrays,before,strict=True):
     assert array.raw[:32]==b'G'*32 and array.raw[32+len(raw):64+len(raw)]==b'Z'*32
     after.append(array.raw[32:32+len(raw)])
    expected=observations[case['label']];value=struct.unpack_from('<i',after[1],128)[0]
    wanted=bytearray(user);struct.pack_into('<i',wanted,128,expected['observed_signed32_value'])
    assert result==expected['result']==0 and value==expected['expected_signed32_value']
    assert after[0]==before[0] and after[2]==before[2] and after[1]==wanted
    row=dict(label=case['label'],size=case['size'],cursor=case['cursor'],result=result,value=value,
     shared_alias_descriptor=1,complete_request_and_canonical_graph_unchanged=True)
    trace.write(json.dumps(dict(row,before_hex=[x.hex() for x in before],after_hex=[x.hex() for x in after]),sort_keys=True)+'\n');rows.append(row)
  assert C.string_at(base+text_at,len(text))==text
  for path,row in report['inputs'].items():
   assert identity(path)=={k:row[k] for k in ('path','bytes','sha256')} and identity(row['snapshot']['path'])==row['snapshot']
  for row in tools.values():assert identity(row['path'])==row
  report.update(status='PASS',native_calls=len(rows),rows=rows,commands=commands,library=identity(library),
   trace=identity(out/'complete-calls.jsonl.gz'),linked_text_sha256=sha(text),complete_loaded_text_unchanged=True,
   original_complete_object_retained=True,original_native_object_index=index,all_inputs_reread=True,
   linux_report=identity(a.linux_report),runtime_report=identity(a.runtime_report),
   scope='Selected signed32 subtraction/truncation boundaries and full state preservation using shared OFD alias; legacy output pointer only.')
 except BaseException as error:report.update(status='FAIL',error=repr(error));raise
 finally:reference.save(out/'report.json',report)
 print(json.dumps(dict(status=report['status'],native_calls=report['native_calls'],report=identity(out/'report.json'))))
if __name__=='__main__':main()
