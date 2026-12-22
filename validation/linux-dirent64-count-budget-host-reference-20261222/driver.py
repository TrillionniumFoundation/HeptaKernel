import ctypes as C,hashlib,json,mmap,os,platform,struct,sys,time
from pathlib import Path
base=Path('/home/qq/.heptakernel-active-6caa/linux-dirent64-count-budget-reference-r1')
base.mkdir(exist_ok=False);fixture=base/'fixture';fixture.mkdir()
names=[b'a',b'bb',b'ccc',b'dddd',b'e'*31,b'f'*63,b'g'*127,b'h'*255]
for name in names:
 p=os.fsencode(fixture)+b'/'+name
 fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
libc=C.CDLL(None,use_errno=True);libc.syscall.restype=C.c_long
libc.mprotect.argtypes=(C.c_void_p,C.c_size_t,C.c_int);libc.mprotect.restype=C.c_int
arena=mmap.mmap(-1,12288,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
address=C.addressof(C.c_char.from_buffer(arena));pointer=address+4096
assert libc.mprotect(address,4096,0)==0 and libc.mprotect(address+8192,4096,0)==0
fd=os.open(fixture,os.O_RDONLY|os.O_DIRECTORY)
rows=[];journal=base/'calls.jsonl'
def emit(row):
 with journal.open('a') as f:f.write(json.dumps(row,sort_keys=True)+'\n');f.flush();os.fsync(f.fileno())
def invoke(label,count,start=0,null=False,invalid=False):
 os.lseek(fd,start,os.SEEK_SET);beforepos=os.lseek(fd,0,os.SEEK_CUR)
 C.memset(pointer,0xa5,4096);before=C.string_at(pointer,4096)
 emit(dict(stage='ENTER',index=len(rows),label=label,raw_count=count,fd=(0x7fffffff if invalid else fd),null_pointer=null,initial_position=beforepos))
 C.set_errno(0);raw=libc.syscall(C.c_long(217),C.c_ulonglong(0x7fffffff if invalid else fd),C.c_void_p(0 if null else pointer),C.c_ulonglong(count));err=C.get_errno()
 ret=-err if raw==-1 else raw
 after=C.string_at(pointer,4096);afterpos=os.lseek(fd,0,os.SEEK_CUR)
 records=[]
 if ret>0:
  pos=0
  while pos<ret:
   ino,cookie,reclen,kind=struct.unpack_from('<QqHB',after,pos)
   assert reclen>=24 and reclen%8==0 and pos+reclen<=ret
   stop=after.index(0,pos+19,pos+reclen)
   records.append(dict(ino=ino,cookie=cookie,reclen=reclen,type=kind,name_hex=after[pos+19:stop].hex()))
   pos+=reclen
  assert pos==ret
 row=dict(index=len(rows),label=label,raw_count=count,count32=count&0xffffffff,buffer_bytes=4096,initial_position=beforepos,final_position=afterpos,raw_libc_result=raw,errno=err,result=ret,null_pointer=null,invalid_fd=invalid,before_hex=before.hex(),after_hex=after.hex(),records=records)
 rows.append(row);emit(dict(stage='RETURN',index=row['index'],label=label,result=ret,final_position=afterpos,after_sha256=hashlib.sha256(after).hexdigest()))
 return row
report=dict(schema='heptakernel.linux-host-dirent64-count-budget.v1',status='FAIL',uname=dict(zip(('sysname','nodename','release','version','machine'),os.uname())),python=platform.python_version(),machine=platform.machine(),syscall_number=217,fixture_names_hex=[n.hex() for n in names],guard_page_bytes=4096,available_user_bytes=4096,host_is_pinned_linux_source=False,rows=rows)
try:
 baseline=invoke('baseline-4096',4096);assert 0<baseline['result']<=4096 and len(baseline['records'])==10
 eof=baseline['final_position'];assert invoke('baseline-eof',4096,start=eof)['result']==0
 counts=[0,1,23,24,48,4097,8192,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)+24,(1<<32)+4097,(1<<64)-1]
 initial={4096:baseline}
 for count in counts:initial[count]=invoke('initial-'+str(count),count)
 for count in (0,4097,0x7fffffff,0x80000000,0xffffffff,(1<<64)-1):invoke('eof-null-'+str(count),count,start=eof,null=True)
 for count in (0,4097,0x7fffffff,0x80000000,0xffffffff,(1<<64)-1):invoke('initial-null-'+str(count),count,null=True)
 for count in (4097,0xffffffff,(1<<64)-1):invoke('badfd-'+str(count),count,null=True,invalid=True)
 def same(a,b):
  return all(a[k]==b[k] for k in ('result','initial_position','final_position','before_hex','after_hex','records'))
 for count in (4097,8192,0x7fffffff,(1<<32)+4097):assert same(initial[count],baseline),count
 for count in (0x80000000,0xffffffff,1<<32,(1<<64)-1):assert same(initial[count],initial[0]),count
 assert same(initial[(1<<32)+24],initial[24])
 for row in rows:
  if row['label'].startswith('eof-null-'):assert row['result']==0 and row['before_hex']==row['after_hex'] and row['final_position']==eof
  if row['label'].startswith('initial-null-'):
   expected=-22 if row['count32']==0 or row['count32']>0x7fffffff else -14
   assert row['result']==expected and row['before_hex']==row['after_hex'],(row['label'],row['result'],expected)
  if row['invalid_fd']:assert row['result']==-9 and row['before_hex']==row['after_hex'] and row['final_position']==row['initial_position']
 report.update(status='PASS',actual_getdents64_calls=len(rows),bounded_small_directory_records=len(baseline['records']),complete_buffer_bytes_observed=len(rows)*4096,conclusions=dict(valid_large_count_matches_4096=True,negative_int_count_matches_zero_count=True,high32_count_ignored=True,eof_avoids_null_user_pointer=True,bad_fd_precedes_count_and_pointer=True),scope='Exact whole-buffer observations on this host filesystem and small immutable directory; not ext2, not the pinned Linux build, not a large-directory iteration or HIA execution result')
except BaseException as error:report['error']=repr(error);raise
finally:
 (base/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 os.close(fd);assert libc.mprotect(address,12288,mmap.PROT_READ|mmap.PROT_WRITE)==0;arena.close()
raw=(base/'report.json').read_bytes()
summary={k:v for k,v in report.items() if k!='rows'};summary['report']={'path':str(base/'report.json'),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
(base/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps(summary,sort_keys=True),flush=True)
