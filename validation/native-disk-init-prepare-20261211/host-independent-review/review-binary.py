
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


def elf_symbol_tables(raw):
 assert raw[4]==2
 shoff=Q(raw,40);size,count=struct.unpack_from('<HH',raw,58)
 rows=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*size) for i in range(count)]
 tables={}
 for i,row in enumerate(rows):
  if row[1] in (2,11):
   strings=rows[row[6]];st=raw[strings[4]:strings[4]+strings[5]];out=[]
   for at in range(row[4],row[4]+row[5],row[9]):
    no,inf,other,section,value,size=struct.unpack_from('<IBBHQQ',raw,at)
    name=st[no:].split(b'\0',1)[0].decode();out.append(dict(name=name,info=inf,section=section,value=value,size=size))
   tables[i]=out
 return rows,tables
def bind_native_objects(paths,final):
 spans=[];out=[]
 for path in paths:
  raw=P(path).read_bytes();e=ELF(raw);rows,tables=elf_symbol_tables(raw);text=e.sections['.text']['data'];exports={}
  for table in tables.values():
   for row in table:
    if row['info']==18 and row['section']:
     exports[row['name']]=row['value']
  assert exports
  bases={final.syms[n]-v for n,v in exports.items()};assert len(bases)==1;base=bases.pop()
  expected=bytearray(text);relocs=[]
  for row in rows:
   if row[1] not in (4,9) or not row[5]:continue
   assert row[1]==4
   for at in range(row[4],row[4]+row[5],row[9]):
    offset,info,addend=struct.unpack_from('<QQq',raw,at);target=tables[row[6]][info>>32]['name']
    assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(text)
    assert text[offset-1]==0xe8 and text[offset:offset+4]==bytes(4)
    displacement=final.syms[target]-4-base-offset
    struct.pack_into('<i',expected,offset,displacement)
    relocs.append((offset,target,displacement))
  assert final.loaded(base,len(expected))==expected,(str(path),'whole native text')
  spans.append((base,base+len(text),str(path)));out.append(dict(path=str(path),base=base,text_bytes=len(text),exports=list(exports),relocations=len(relocs),text_sha256=sha(text),loaded_sha256=sha(expected)))
 spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
 return out

def native_abi_rows(path):
    raw=P(path).read_bytes();e=ELF(raw);data=e.sections['.hia.abi']['data']
    assert data[:8]==b'HIALVW01' and Q(data,8)==1 and Q(data,24)==320
    assert len(data)==32+Q(data,16)*320
    _,tables=elf_symbol_tables(raw);symbols=list(tables.values())[0]
    records=[]
    relcounts={}
    rows,tab=elf_symbol_tables(raw)
    for sec in rows:
        if sec[1]==4 and sec[5]:
            for at in range(sec[4],sec[4]+sec[5],sec[9]):
                off,inf,add=struct.unpack_from('<QQq',raw,at)
                name=tab[sec[6]][inf>>32]['name']
                relcounts[name]=relcounts.get(name,0)+1
    for at in range(32,len(data),320):
        kind,length,arity,result,effects=struct.unpack_from('<5Q',data,at)
        assert kind in (1,2) and 0<length<=128 and arity<=16
        params=list(struct.unpack_from('<'+'Q'*arity,data,at+40))
        assert data[at+40+8*arity:at+168]==bytes(128-8*arity)
        name=data[at+168:at+168+length].decode()
        assert data[at+168+length:at+296]==bytes(128-length)
        symbol,calls,contract=struct.unpack_from('<3Q',data,at+296)
        assert symbols[symbol]['name']==name
        assert (symbols[symbol]['section']!=0)==(kind==2)
        assert calls==(relcounts.get(name,0) if kind==1 else 0)
        records.append(dict(kind=kind,name=name,parameters=params,result=result,effects=effects,
          register_words=sum(2 if x in (6,7) else 1 for x in params),symbol=symbol,calls=calls,contract=contract))
    return records


import collections,sys
if sys.flags.optimize: raise RuntimeError("Review requires checks enabled")
ROOT=P('/tmp/heptakernel-0f3b5940cc10')
def ident(row):
    b=P(row['path']).read_bytes()
    assert len(b)==row['bytes'] and sha(b)==row['sha256'],row['path']
    return b
def snapshot_sources(report,where,expected=None):
    total=0
    for p,row in report['source_inputs'].items():
        assert p==row['path']
        b=ident(row);assert b==(P(where)/'inputs'/P(p).relative_to(ROOT)).read_bytes(),p
        total+=len(b)
    if expected is not None:assert len(report['source_inputs'])==expected
    for key in ('compiler_identities','tools'):
        for row in report.get(key,{}).values():ident(row)
    for k,lockname in [('core','hia-toolchain-lock.json'),('views','hia-link-views-toolchain-lock.json'),('disjoint','hia-link-disjoint-toolchain-lock.json')]:
        if k in report.get('compiler_identities',{}):
            lock=json.loads((ROOT/'compatibility'/lockname).read_bytes())
            assert lock['compiler_sha256']==report['compiler_identities'][k]['sha256']
    for name,tc in report.get('toolchains',{}).items():
        if 'directory' in tc:
            assert sha((P(tc['directory'])/'report.json').read_bytes())==tc['report_sha256']
        else:
            directory=P(report['compiler_identities'][name]['path']).parent
            for filename,digest in tc['artifacts'].items():assert sha((directory/filename).read_bytes())==digest
            assert sha((directory/'report.json').read_bytes())==tc['qualification_report_sha256']
    return dict(count=len(report['source_inputs']),bytes=total)
def graph_review(g,files,count,abis,calls,cap):
    paths=g['object_paths'];hashes=g['object_sha256']
    assert len(paths)==len(hashes)==count
    for p,h in zip(paths,hashes):assert sha(P(p).read_bytes())==h
    records=[native_abi_rows(p) for p in paths];flat=sum(records,[])
    exports=[x['name'] for x in flat if x['kind']==2];imports=[x['name'] for x in flat if x['kind']==1]
    assert len(flat)==abis and sum(x['calls'] for x in flat)==calls
    assert len(exports)==len(set(exports)) and set(imports)<=set(exports)
    for target in set(imports):
        provider=next(x for x in flat if x['name']==target and x['kind']==2)
        for client in (x for x in flat if x['name']==target and x['kind']==1):
            assert all(client[k]==provider[k] for k in ('parameters','result','effects','contract'))
    gate=g['prelink']
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(count,abis,calls,cap,0)
    assert gate['admitted_object_sha256']==hashes
    assert gate['native_gate']['object_capacity']==cap and gate['native_gate']['loaded_complete_text_unchanged']
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged'] and gate['linux_memfd_seals']==15
    bb=ident(files['bundle.bin']);out=ident(files['gate-output.bin']);scratch=ident(files['gate-workspace.bin'])
    for b,k in ((bb,'input_sha256'),(out,'output_sha256'),(scratch,'workspace_sha256')):assert sha(b)==gate[k]
    assert bb[:8]==b'HIALVS01' and Q(bb,8)==count
    position=16+16*count
    for i,p in enumerate(paths):
        off,size=struct.unpack_from('<2Q',bb,16+16*i)
        assert off==position and bb[off:off+size]==P(p).read_bytes()
        position=(off+size+7)//8*8
        assert bb[off+size:position]==bytes(position-off-size)
    assert position==len(bb)
    assert len(out)==64+cap*8 and out[:8]==b'HIALVO01'
    assert struct.unpack_from('<3Q',out,8)==(count,abis,calls)
    order=list(struct.unpack_from('<'+'Q'*count,out,32))
    assert sorted(order)==list(range(count)) and out[32+8*count:]==bytes(len(out)-32-8*count)
    assert order==gate['order'];published=set()
    for i in order:
        assert {x['name'] for x in records[i] if x['kind']==1}<=published
        published|={x['name'] for x in records[i] if x['kind']==2}
    final=ELF(P(g['linked']['path']).read_bytes());assert sha(final.b)==g['linked']['shared_sha256']
    bound=bind_native_objects(paths,final)
    assert len(bound)==count and sum(x['relocations'] for x in bound)==calls
    assert all(not sec['size'] for name,sec in final.sections.items() if name in ('.init','.fini','.init_array','.fini_array'))
    text=final.sections['.text']
    return dict(objects=count,abi_records=abis,rel32=calls,gate_capacity=cap,order=order,
        closure=dict(closed=True,exports=sorted(exports),imports=sorted(imports)),bundle_sha256=sha(bb),
        output_sha256=sha(out),workspace_sha256=sha(scratch),shared_sha256=sha(final.b),
        shared_text_sha256=sha(text['data']),shared_text_bytes=len(text['data']),
        complete_object_text_bytes=sum(x['text_bytes'] for x in bound),bindings=bound)
def prepare_binary(reportpath):
    r=json.loads(P(reportpath).read_bytes());n=r['native'];d=P(reportpath).parent/'native'
    assert n==json.loads((d/'report.json').read_bytes())
    src=snapshot_sources(n,d,79);assert r['source_inputs']==n['source_inputs']
    abi=json.loads(ident(n['abi_identity']));assert abi==r['abi']==n['abi']
    assert abi['source_sha256']==sha((ROOT/abi['source']).read_bytes())
    adaptations=[]
    for name,row in n['objects'].items():
        original=ident(row['original_source_identity']);source=ident(row['source_identity']);obj=P(row['path']).read_bytes()
        assert sha(source)==row['source_sha256'] and sha(obj)==row['object_sha256']
        assert all(ident(x)==obj for x in row['compile_outputs'])
        assert len(row['compile_outputs'])==2
        assert all(not P(x['path'].replace('.stdout','.stderr')).read_bytes() for x in row['compile_outputs'])
        compiler='disjoint' if name=='owner' else 'views'
        assert row['compiler_sha256']==n['compiler_identities'][compiler]['sha256']
        if name=='owner':
            assert source==original
        else:
            start=original.index(b'\nfn ')+1;body=original[start:];old=re.match(rb'fn (\w+)\(',body).group(1)
            export=row['exported'].encode()
            expected=b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports('+export+b')\n'+body.replace(b'fn '+old+b'(',b'fn '+export+b'(',1)
            assert source==expected
        el=ELF(obj);text=el.sections['.text']['data'];assert len(text)==row['text_bytes'] and sha(text)==row['text_sha256']
        assert native_abi_rows(row['path'])==row['abi']
        if name!='owner':assert len(row['abi'])==1 and row['abi'][0]['kind']==2 and not row['abi'][0]['calls']
        adaptations.append(dict(name=name,original_sha256=sha(original),source_sha256=sha(source),object_sha256=sha(obj),
            text_sha256=sha(text),text_bytes=len(text),compiler=compiler,compile_outputs_identical=True))
    proof=graph_review(n['graph'],n['gate_files'],5,9,4,24);assert proof['closure']==n['closure']
    raw=ident(n['shared_library']);assert raw==ident(r['shared'])
    assert proof['shared_text_sha256']==r['loaded_text']['sha256'] and proof['shared_text_bytes']==r['loaded_text']['bytes']
    assert r['complete_loaded_text_unchanged'] and r['status']=='PASS'
    assert not r['physical_page_mapping_claimed'] and not r['cpl3_entry_claimed'] and not n['runtime_qualified']
    return dict(status='PASS',report_sha256=sha(P(reportpath).read_bytes()),sources=src,abi_sha256=n['abi_identity']['sha256'],
        adaptations=adaptations,graph=proof,
        loaded_text_limit='Existing report records pre/post complete in-process text equality; reviewer independently matched the retained ELF text and native object relocations, without loading or invoking the library.')
def full_native(reportpath):
    r=json.loads(P(reportpath).read_bytes());d=P(reportpath).parent
    src=snapshot_sources(r,d,136)
    subs={k:json.loads(ident(r[k])) for k in ('baseline_report','memory_report','prepare_report')}
    for k in ('baseline_verifier','memory_verifier'):ident(r[k])
    for sub in subs.values():
        assert all(k in r['source_inputs'] and r['source_inputs'][k]==v for k,v in sub['source_inputs'].items())
    baseline=subs['baseline_report'];memory=subs['memory_report'];prepare=subs['prepare_report']
    assert r['elf_graph']==prepare['graph'] and r['boot_graph']==memory['graph']
    gs={}
    for label,g,files,counts in [
        ('disk_vfs',r['disk_vfs_graph'],r['disk_vfs_gate_files'],(28,63,40,32)),
        ('elf_prepare',r['elf_graph'],prepare['gate_files'],(5,9,4,24)),
        ('boot_memory',r['boot_graph'],memory['gate_files'],(4,7,3,24))]:
        gs[label]=graph_review(g,files,*counts);assert gs[label]['closure']==r['closed_graphs'][label]
    for a,ga in gs.items():
        for b,gb in gs.items():
            if a!=b:
                assert not set(ga['closure']['exports'])&set(gb['closure']['exports'])
                assert not set(ga['closure']['imports'])&set(gb['closure']['exports'])
    paths=r['object_paths'];hashes=r['object_sha256'];assert len(paths)==len(hashes)==43
    for p,h in zip(paths,hashes):assert sha(P(p).read_bytes())==h
    terminal_paths=list(paths[-6:]);assert {x['path']:x['object_sha256'] for x in r['standalone'].values()}==dict(zip(terminal_paths,hashes[-6:]))
    assert paths==r['disk_vfs_graph']['object_paths']+r['elf_graph']['object_paths']+r['boot_graph']['object_paths']+terminal_paths
    assert hashes==r['disk_vfs_graph']['object_sha256']+r['elf_graph']['object_sha256']+r['boot_graph']['object_sha256']+hashes[-6:]
    assert r['standalone']==baseline['standalone']
    for p in terminal_paths:
        e=ELF(P(p).read_bytes());assert not any(s['size'] for s in e.sections.values() if s['type'] in (4,9))
    portable=json.loads(P('/tmp/heptakernel-elf-prepare-prototype/portable-native-r1/report.json').read_bytes())
    assert hashes==portable['object_sha256']
    assert all(P(a).read_bytes()==P(b).read_bytes() for a,b in zip(paths,portable['object_paths']))
    old=json.loads(P('/tmp/heptakernel-disk-init-runtime-build-r3/native/report.json').read_bytes())
    owner=prepare['objects']['owner']['object_sha256']
    assert collections.Counter(hashes)==collections.Counter(old['object_sha256'])+collections.Counter([owner])
    assert not r['unified_43_object_gate_claimed'] and not r['mixed_profile_prelink_claimed'] and not r['runtime_qualified']
    assert sum(g['rel32'] for g in gs.values())==r['declared_rel32_calls']==47
    return dict(status='PASS',report_sha256=sha(P(reportpath).read_bytes()),sources=src,objects=43,
        original_42_objects_byte_identical=True,portable_43_objects_byte_identical=True,added_owner_sha256=owner,
        cross_graph_externs=0,graphs=gs,standalone_objects=6,total_object_text_bytes=sum(len(ELF(P(p).read_bytes()).sections['.text']['data']) for p in paths))
def link_review(reportpath,nativepath):
    r=json.loads(P(reportpath).read_bytes());n=json.loads(P(nativepath).read_bytes());ex=r['executable']
    assert not r['coordinator_called_by_bootstrap'] and not r['guest_execution']
    ident(r['native_report']);ident(ex['observer']);ident(ex['linker'])
    for row in r['prior_bootstrap_source_inputs'].values():ident(row)
    images=[ELF(ident(ex[k])) for k in ('linked','image')];assert [x.bits for x in images]==[64,32]
    allocated=None;loads=None;bindings=None;out=[]
    for e in images:
        assert H(e.b,16)==2
        entry=Q(e.b,24) if e.bits==64 else I(e.b,24)
        assert entry==e.syms['_start']
        allocated_here={name:(s['address'],s['size'],s['flags'],s['type'],s['data']) for name,s in e.sections.items() if s['flags']&2}
        loads_here=[{k:v for k,v in s.items() if k!='offset'}|dict(data=e.b[s['offset']:s['offset']+s['file_bytes']]) for s in e.loads]
        if allocated is not None:assert allocated==allocated_here and loads==loads_here
        allocated=allocated_here;loads=loads_here
        ordered=sorted(e.loads,key=lambda s:s['address'])
        assert all(s['address']==s['physical'] and 0x100000<=s['address']<s['address']+s['memory_bytes']<=0x3ff000 and s['flags'] in (5,6) for s in ordered)
        assert all(a['address']+a['memory_bytes']<=b['address'] for a,b in zip(ordered,ordered[1:]))
        for name,s in e.sections.items():
            if s['flags']&2 and s['size']:
                owners=[t for t in ordered if t['address']<=s['address'] and s['address']+s['size']<=t['address']+t['memory_bytes']]
                assert len(owners)==1;owner=owners[0]
                assert bool(s['flags']&1)==bool(owner['flags']&2) and (not s['flags']&4 or owner['flags']&1)
                if s['type']!=8:assert e.loaded(s['address'],s['size'])==s['data']
        bound=bind_native_objects(n['object_paths'],e)
        if bindings is not None:assert bindings==bound
        bindings=bound
        assert len(bound)==43 and sum(b['relocations'] for b in bound)==47
        start=e.syms['__kernel_start'];end=e.syms['__kernel_end']
        assert start==0x100000 and end%4096==0 and start<end<=0x3ff000
        assert max(s['address']+s['memory_bytes'] for s in ordered)<=end
        out.append(dict(bits=e.bits,sha256=sha(e.b),bytes=len(e.b),kernel_interval=[start,end],load_intervals=[[s['physical'],s['physical']+s['memory_bytes']] for s in ordered],allocated_section_count=len(allocated)))
    observer=ident(ex['observer']);rows,tables=elf_symbol_tables(observer)
    targets=[]
    for s in rows:
        if s[1]==4 and s[5]:
            for at in range(s[4],s[4]+s[5],s[9]):
                off,info,add=struct.unpack_from('<QQq',observer,at)
                if info&0xffffffff==4:targets.append(tables[s[6]][info>>32]['name'])
    assert 'native_disk_exec_prepare' not in targets
    return dict(status='PASS',report_sha256=sha(P(reportpath).read_bytes()),images=out,bindings=bindings,
        rel32=47,objects=43,total_native_text_bytes=sum(b['text_bytes'] for b in bindings),
        bootstrap_native_prepare_relocations=0,coordinator_execution_proven=False,
        scope='Existing unchanged-bootstrap link only; no new VM or runtime coordinator call is established.')
HOST=prepare_binary('/tmp/heptakernel-elf64-fixed-prepare-host-r1/report.json')
NATIVE=full_native('/tmp/heptakernel-disk-init-prepare-native-r1/report.json')
LINK=link_review('/tmp/heptakernel-elf-prepare-prototype/portable-link-r1/readiness-report.json','/tmp/heptakernel-disk-init-prepare-native-r1/report.json')
print(json.dumps(dict(host=HOST,native=NATIVE,link=LINK),sort_keys=True))

