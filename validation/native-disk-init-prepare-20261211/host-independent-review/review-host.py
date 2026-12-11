
from pathlib import Path
import struct,json,hashlib,ctypes as C,re
P=Path
sha=lambda b:hashlib.sha256(b).hexdigest()
I=lambda b,o:struct.unpack_from('<I',b,o)[0]
H=lambda b,o:struct.unpack_from('<H',b,o)[0]
Q=lambda b,o:struct.unpack_from('<Q',b,o)[0]
class FS:
 def __init__(self,d):
  self.d=d;assert H(d,1080)==0xef53;self.bs=1024<<I(d,1048);self.n=self.bs//4;self.ipg=I(d,1064);self.bpg=I(d,1056);self.first=I(d,1044);self.blocks=I(d,1028);self.isz=128 if I(d,1100)==0 else H(d,1112);self.gdt=(self.first+1)*self.bs;self.cap=12+self.n+self.n**2+self.n**3
 def admitted(self,b):
  if not b:return
  assert self.first<=b<self.blocks;g,bit=divmod(b-self.first,self.bpg);bm=I(self.d,self.gdt+32*g);assert self.d[bm*self.bs+bit//8]&(1<<(bit%8))
 def inode(self,n):
  g,i=divmod(n-1,self.ipg);gd=self.gdt+32*g;bm=I(self.d,gd+4);assert self.d[bm*self.bs+i//8]&(1<<(i%8));at=I(self.d,gd+8)*self.bs+i*self.isz;return self.d[at:at+self.isz]
 def size(self,x):return I(x,4)+((I(x,108)<<32) if H(x,0)&0xf000==0x8000 else 0)
 def map(self,x,l):
  assert 0<=l<self.cap
  if l<12:indices=[l]
  else:
   a=l-12
   if a<self.n:indices=[12,a]
   else:
    a-=self.n
    if a<self.n**2:indices=[13,a//self.n,a%self.n]
    else:a-=self.n**2;top,rest=divmod(a,self.n**2);mid,leaf=divmod(rest,self.n);indices=[14,top,mid,leaf]
  ptr=I(x,40+4*indices[0])
  for level,index in enumerate(indices[1:]):
   self.admitted(ptr)
   if not ptr:return 0,len(indices)-1-level
   ptr=I(self.d,ptr*self.bs+4*index)
  self.admitted(ptr);return ptr,0
 def read(self,x,offset,count):
  take=min(count,max(0,self.size(x)-offset));out=bytearray();done=0
  while done<take:
   l,inside=divmod(offset+done,self.bs);amount=min(self.bs-inside,take-done);p,_=self.map(x,l);out.extend(self.d[p*self.bs+inside:p*self.bs+inside+amount] if p else bytes(amount));done+=amount
  return bytes(out)
 def resolve(self,path):
  n=2
  for name in path.split(b'/'):
   if not name:continue
   x=self.inode(n);d=self.read(x,0,self.size(x));at=0;found=None
   while at<len(d):
    ino=I(d,at);span=H(d,at+4);nl=d[at+6];assert span>=8 and span%4==0 and at+span<=len(d)
    if ino and d[at+8:at+8+nl]==name:found=ino;break
    at+=span
   assert found is not None;n=found
  return n
 def inventory(self,x):
  leaves={};meta=set()
  def walk(p,depth,start):
   self.admitted(p)
   if not p:return
   if not depth:assert start not in leaves;leaves[start]=p;return
   assert p not in meta;meta.add(p)
   for j in range(self.n):
    child=I(self.d,p*self.bs+4*j)
    if child:walk(child,depth-1,start+j*self.n**(depth-1))
  for j in range(12):walk(I(x,40+4*j),0,j)
  start=12
  for depth in range(1,4):walk(I(x,40+4*(11+depth)),depth,start);start+=self.n**depth
  assert not set(leaves.values())&meta and len(set(leaves.values()))==len(leaves);assert I(x,28)==(len(leaves)+len(meta))*(self.bs//512)
  return leaves,meta
 def expected(self,req):
  op,offset,count,nl=struct.unpack_from('<4Q',req);path=req[32:];assert len(path)==nl and count<=1048576;num=self.resolve(path);ino=self.inode(num)
  if op==0:assert offset==count==0;return struct.pack('<6Q',num,H(ino,0),self.size(ino),self.bs,I(ino,28),H(ino,26))
  assert op==1;return self.read(ino,offset,count)
class ELF:
 def __init__(self,b):
  self.b=b;assert b[:4]==b'\x7fELF' and b[5]==1;self.bits=64 if b[4]==2 else 32
  if self.bits==64:phoff,shoff=struct.unpack_from('<QQ',b,32);pe,pn,se,sn,ss=struct.unpack_from('<5H',b,54)
  else:phoff,shoff=struct.unpack_from('<II',b,28);pe,pn,se,sn,ss=struct.unpack_from('<5H',b,42)
  rows=[struct.unpack_from('<IIQQQQIIQQ' if self.bits==64 else '<10I',b,shoff+i*se) for i in range(sn)];st=rows[ss];names=b[st[4]:st[4]+st[5]];self.sections={};self.syms={};self.globals={};self.loads=[]
  for s in rows:
   no,ty,fl,ad,off,size,lk,info,al,es=s;name=names[no:].split(b'\0',1)[0].decode();data=b'' if ty==8 else b[off:off+size];self.sections[name]=dict(type=ty,flags=fl,address=ad,offset=off,size=size,alignment=al,data=data)
   if ty in (2,11):
    strings=rows[lk];st=b[strings[4]:strings[4]+strings[5]]
    for at in range(off,off+size,es):
     if self.bits==64:no,inf,other,idx,val,sz=struct.unpack_from('<IBBHQQ',b,at)
     else:no,val,sz,inf,other,idx=struct.unpack_from('<IIIBBH',b,at)
     nm=st[no:].split(b'\0',1)[0].decode();self.syms[nm]=val
     if inf>>4==1:self.globals[nm]=(val,idx)
  for i in range(pn):
   if self.bits==64:t,f,o,v,p,fs,ms,a=struct.unpack_from('<IIQQQQQQ',b,phoff+i*pe)
   else:t,o,v,p,fs,ms,f,a=struct.unpack_from('<8I',b,phoff+i*pe)
   if t==1:self.loads.append(dict(type=t,flags=f,offset=o,address=v,physical=p,file_bytes=fs,memory_bytes=ms,alignment=a))
 def loaded(self,a,n):
  matches=[s for s in self.loads if s['address']<=a and a+n<=s['address']+s['file_bytes']];assert len(matches)==1;v=matches[0];off=v['offset']+a-v['address'];return self.b[off:off+n]


U64=(1<<64)-1
CODE,DATA,STACK=0x40000000,0x40004000,0x40002000
W=lambda *v:struct.pack('<'+'Q'*len(v),*(x&U64 for x in v))
def elf_admission_model(b):
    def stop(code):return code,{}
    if len(b)<64:return stop(1)
    if b[:4]!=b'\x7fELF':return stop(2)
    if b[4]!=2 or b[5]!=1 or b[6]!=1 or b[7] not in (0,3) or any(b[8:16]):return stop(3)
    typ,machine,version=struct.unpack_from('<HHI',b,16)
    if typ not in (2,3) or machine!=62 or version!=1:return stop(4)
    hs,ps,pn=struct.unpack_from('<HHH',b,52)
    if (hs,ps)!=(64,56) or not 1<=pn<=128:return stop(5)
    entry=Q(b,24);table=Q(b,32)
    if not 4096<=entry<(1<<47):return stop(7)
    if not 64<=table<=len(b) or table%8 or pn*ps>len(b)-table:return stop(6)
    loads=[];headers=[]
    for i in range(pn):
        values=struct.unpack_from('<IIQQQQQQ',b,table+i*ps)
        s=dict(zip(('type','flags','offset','virtual','physical','file_bytes','memory_bytes','alignment'),values));headers.append(s)
        if s['type']==3:return stop(12)
        if s['type']!=1:continue
        f=s['flags'];va=s['virtual'];off=s['offset'];fs=s['file_bytes'];ms=s['memory_bytes'];a=s['alignment']
        if f&~7 or (f&3)==3:return stop(9)
        if not ms or fs>ms or not 4096<=va<(1<<47) or ms>(1<<47)-va or off>len(b) or fs>len(b)-off:return stop(10)
        if off%4096!=va%4096:return stop(10)
        if a>1 and (a&(a-1) or off%a!=va%a):return stop(10)
        loads.append(s)
    if not loads:return stop(8)
    if not any(s['flags']&1 and s['virtual']<=entry<s['virtual']+s['file_bytes'] for s in loads):return stop(11)
    occupied=sorted((s['virtual']//4096,(s['virtual']+s['memory_bytes']+4095)//4096) for s in loads)
    if any(a[1]>z[0] for a,z in zip(occupied,occupied[1:])):return stop(13)
    return 0,dict(entry=entry,phoff=table,phentsize=ps,phnum=pn,headers=headers,type=typ)
def elf_prepare_model(image,request,initial):
    work=bytearray(initial);detail=dict(stage='shape',provider_status=None,pages_written=0,receipt_published=False)
    def finish(code):return code&U64,bytes(work),detail
    if len(request)!=32 or len(work)!=98304:return finish(-22)
    detail['stage']='receipt'
    if any(work[:128]):return finish(-16)
    detail['stage']='request'
    if struct.unpack('<4Q',request)!=(1,CODE,DATA,STACK):return finish(-22)
    detail['stage']='image-size'
    if len(image)>65536:return finish(-27)
    def word(at,*values):work[at:at+8*len(values)]=W(*values)
    word(576,len(image),1);status,elf=elf_admission_model(image);word(592,status)
    detail.update(stage='elf-admission',provider_status=status)
    if status:return finish(-8)
    word(128,elf['entry'],elf['phoff'],elf['phentsize'],elf['phnum']);word(584,2)
    detail['stage']='fixed-layout'
    if (elf['phoff'],elf['phentsize'],elf['phnum'])!=(64,56,2):return finish(-8)
    c,d=elf['headers'];entry=elf['entry']
    fixed=lambda s,t,f,o,v,m:s['type']==t and s['flags']==f and s['offset']==o and s['virtual']==v and s['memory_bytes']==m
    if elf['type']!=2 or not fixed(c,1,5,0,CODE,4096) or not fixed(d,1,6,4096,DATA,16384):return finish(-8)
    if not 176<=c['file_bytes']<=4096 or not 0<=d['file_bytes']<=16384 or not CODE<=entry<CODE+c['file_bytes']:return finish(-8)
    # The table is in file-backed code; owner intentionally has a fixed placement policy.
    assert 64+2*56<=c['file_bytes']
    word(616,entry,CODE+64)
    plans=[];prepared=[];selectors=[]
    for segment_index,s in enumerate((c,d)):
        for page in range(s['memory_bytes']//4096):
            selectors.append((segment_index,page))
            plans.append(W(s['offset'],s['file_bytes'],s['memory_bytes'],0,page))
            file_skip=page*4096;copy=max(0,min(4096,s['file_bytes']-file_skip))
            data=image[s['offset']+file_skip:s['offset']+file_skip+copy] if copy else b''
            assert len(data)==copy
            prepared.append(data+bytes(4096-copy))
    assert len(plans)==len(prepared)==5 and selectors[-1]==(1,3)
    word(224,*selectors[-1]);work[240:440]=b''.join(plans)
    for i,page in enumerate(prepared):work[4096+i*4096:8192+i*4096]=page
    work[440:520]=(b'\xa5'+bytes(15))*5
    word(520,STACK,entry,CODE+64,56,2)
    stack=bytearray(4096);stack[3968:]=W(0,0,0,3,CODE+64,4,56,5,2,6,4096,9,entry,0,0,0)
    work[24576:28672]=stack;word(560,STACK+3968,128)
    word(584,6,0,5,5)
    word(28672,len(image));work[28680:28720]=plans[-1];work[28720:28720+len(image)]=image
    word(0,int.from_bytes(b'HELF0001','little'),1,entry,STACK+3968,CODE+64,56,2,len(image),CODE,4096,4096,DATA,8192,16384,STACK,24576)
    detail.update(stage='published',pages_written=6,receipt_published=True,entry=entry,code_file_bytes=c['file_bytes'],data_file_bytes=d['file_bytes'],image_bytes=len(image),phdr=CODE+64,rsp=STACK+3968)
    return finish(0)


def review_prepare_host(path):
    import gzip
    path=P(path);report=json.loads(path.read_bytes());raw=path.parent/'calls.jsonl.gz';assert sha(raw.read_bytes())==report['trace']['sha256']
    rows=[];counts=dict(calls=0,success=0,refusal=0,reuse=0,work_bytes=0,root_bytes_before_after=0,guards_before_after=0,prepared_page_bytes=0,receipt_bytes=0,ordinary_refusal_page_bytes_preserved=0)
    previous=None
    with gzip.open(raw,'rt') as stream:
        for ordinal,line in enumerate(stream):
            row=json.loads(line);assert len(row['roots'])==3
            args=[];payload=[];intervals=[]
            for i,r in enumerate(row['roots']):
                before=bytes.fromhex(r['before_hex']);after=bytes.fromhex(r['after_hex']);a=r['allocation_address'];p=r['payload_address'];n=r['payload_bytes']
                assert p==a+32 and len(before)==len(after)==r['allocation_bytes']==n+64
                assert before[:32]==after[:32] and before[-32:]==after[-32:]
                if i<2:assert before==after
                payload.append((before[32:-32],after[32:-32]));args.extend((p,n));intervals.append((a,a+n+64))
                counts['root_bytes_before_after']+=len(before)+len(after);counts['guards_before_after']+=128
            assert row['abi_arguments']==args
            intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
            image,request,work=[x[0] for x in payload];after=payload[2][1]
            expected,actual_work,detail=elf_prepare_model(image,request,work)
            assert row['actual']==expected,(ordinal,row['label'],row['actual'],expected)
            assert actual_work==after,(ordinal,row['label'],'work mismatch',next((i for i,(a,b) in enumerate(zip(actual_work,after)) if a!=b),None))
            assert bytes.fromhex(row['receipt_hex'])==after[:128] and row['complete_work_bytes_compared']==len(work)
            assert report['case_results'][ordinal]==dict(label=row['label'],result=row['actual'])
            counts['calls']+=1;counts['work_bytes']+=len(work)
            reuse=row['label'].endswith('-reuse')
            if not expected:
                counts['success']+=1;counts['prepared_page_bytes']+=24576;counts['receipt_bytes']+=128
            else:
                counts['reuse' if reuse else 'refusal']+=1
                if len(work)==98304:
                    assert work[:128]==after[:128] and work[4096:28672]==after[4096:28672]
                    counts['ordinary_refusal_page_bytes_preserved']+=24576
            if reuse:
                assert previous is not None and row['label']==previous[0]+'-reuse'
                assert (image,request,work)==previous[1:] and expected==(-16&U64)
            previous=(row['label'],image,request,after) if not expected else None
            rows.append(dict(label=row['label'],result=expected-(1<<64) if expected>>63 else expected,work_bytes=len(work),image_bytes=len(image),request_bytes=len(request),image_sha256=sha(image),request_sha256=sha(request),work_before_sha256=sha(work),work_after_sha256=sha(after),detail=detail,exact_complete_work=True))
    assert report['status']=='PASS' and counts['calls']==report['native_calls']==95
    assert (counts['success'],counts['refusal'],counts['reuse'])==(32,31,32)
    assert counts['work_bytes']==report['complete_work_bytes_compared']==9240576
    assert counts['prepared_page_bytes']==report['exact_prepared_page_bytes']==786432
    assert counts['receipt_bytes']==report['exact_final_receipt_bytes']==4096
    return dict(status='PASS',report_path=str(path),report_sha256=sha(path.read_bytes()),trace_sha256=sha(raw.read_bytes()),counts=counts,cases=rows,project_oracle_imported=False,new_native_calls=0)

if __name__=='__main__':
 import sys
 if sys.flags.optimize:raise RuntimeError('Review checks require non-optimized Python')
 print(json.dumps(review_prepare_host('/tmp/heptakernel-elf64-fixed-prepare-host-r1/report.json'),sort_keys=True))

