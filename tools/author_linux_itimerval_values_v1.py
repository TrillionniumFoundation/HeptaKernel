#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original itimerval get/put copied-value validation and conversion only."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-itimerval-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    for p,v in lock['related_helpers'].items():
        if ident((ROOT/p).read_bytes())!=v:raise ValueError('wrong helper source: '+p)
    return lock
PROFILES=[('get_lp64',(8,8),(8,8),'get',64),('put_lp64',(8,8),(8,8),'put',64),('get_compat32',(4,4),(8,8),'get',64),('put_compat32',(8,8),(4,4),'put',64),('get_ilp32',(4,4),(8,4),'get',32),('put_ilp32',(8,4),(4,4),'put',32)]
def author():
    names=['native_linux_itimerval_'+p[0]+'_v1' for p in PROFILES]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,aw,bw,kind,bits) in zip(names,PROFILES):
      a=sum(aw)*2;b=sum(bw)*2
      s += [f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{a}}}
  so:usize = const() {{"value":{b}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid {'validate_value' if kind=='get' else 'project'}(input,output) invalid()''']
      if kind=='get':
        limit=2147483647 if aw[0]==4 else 9223372036854775807
        s += [f'''block validate_value(vi:readbuf,vo:mutbuf)
  secpos:u64 = const() {{"value":{sum(aw)}}}
  usecpos:u64 = const() {{"value":{sum(aw)+aw[0]}}}
  sw:u64 = const() {{"value":{aw[0]}}}
  uw:u64 = const() {{"value":{aw[1]}}}
  sec:u64 = call(vi,secpos,sw) {{"function":"iv_read"}}
  usec:u64 = call(vi,usecpos,uw) {{"function":"iv_read"}}
  sc:u64 = const() {{"value":{limit}}}
  uc:u64 = const() {{"value":1000000}}
  spos:bool = compare.le(sec,sc)
  uok:bool = compare.lt(usec,uc)
  vok:bool = bool.and(spos,uok)
  branch vok validate_interval(vi,vo) invalid()
block validate_interval(ii:readbuf,io:mutbuf)
  isecpos:u64 = const() {{"value":0}}
  iusecpos:u64 = const() {{"value":{aw[0]}}}
  isw:u64 = const() {{"value":{aw[0]}}}
  iuw:u64 = const() {{"value":{aw[1]}}}
  isec:u64 = call(ii,isecpos,isw) {{"function":"iv_read"}}
  iusec:u64 = call(ii,iusecpos,iuw) {{"function":"iv_read"}}
  isc:u64 = const() {{"value":{limit}}}
  iuc:u64 = const() {{"value":1000000}}
  ispos:bool = compare.le(isec,isc)
  iuok:bool = compare.lt(iusec,iuc)
  iok2:bool = bool.and(ispos,iuok)
  branch iok2 project(ii,io) invalid()''']
      s+=['block project(pi:readbuf,po:mutbuf)']
      for r in range(2):
        for k in range(2):
          j=r*2+k;io=r*sum(aw)+sum(aw[:k]);oo=r*sum(bw)+sum(bw[:k])
          s += [f'  i{j}:u64 = const() {{"value":{io}}}',f'  iw{j}:u64 = const() {{"value":{aw[k]}}}',f'  x{j}:u64 = call(pi,i{j},iw{j}) {{"function":"iv_read"}}']
          if k==1:
            if kind=='get':s += [f'  mult{j}:u64 = const() {{"value":1000}}',f'  v{j}:u64 = int.mul.wrap(x{j},mult{j})']
            else:
              x=f'x{j}'
              if aw[k]==4:s += [f'  signed{j}:u64 = call(x{j}) {{"function":"iv_sign32"}}'];x=f'signed{j}'
              s += [f'  v{j}:u64 = call({x}) {{"function":"iv_signed_div1000"}}']
          s += [f'  o{j}:u64 = const() {{"value":{oo}}}',f'  ow{j}:u64 = const() {{"value":{bw[k]}}}']
      for j in range(4):
        val=f'v{j}' if j%2 else f'x{j}';s += [f'  q{j}:u32 = call(po,o{j},{val},ow{j}) {{"function":"iv_write"}}']
      s+=['''  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end''']
    s+=['''fn iv_signed_div1000(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  sign:u64 = const() {"value":9223372036854775808}
  neg:bool = compare.ge(x,sign)
  branch neg negative(x) positive(x)
block negative(nx:u64)
  nz:u64 = const() {"value":0}
  mag:u64 = int.sub.wrap(nz,nx)
  nd:u64 = const() {"value":1000}
  nq:u64 = call(mag,nd) {"function":"iv_div"}
  result:u64 = int.sub.wrap(nz,nq)
  ret(result)
block positive(px:u64)
  pd:u64 = const() {"value":1000}
  pq:u64 = call(px,pd) {"function":"iv_div"}
  ret(pq)
end''']
    # Exact previously qualified low-level helpers reused by symbol renaming;
    # source lock binds complete original local source identities.
    prev=(ROOT/'src/linux_time_abi_values_v1.hepta').read_text()
    helpers=prev[prev.index('fn ta_sign32('):].replace('ta_sign32','iv_sign32').replace('ta_read','iv_read').replace('ta_write','iv_write')
    times=(ROOT/'src/linux_times_values_v1.hepta').read_text()
    div=times[times.index('fn tt_div('):times.index('fn tt_read(')].replace('tt_div','iv_div')
    return '\n'.join(s)+'\n'+div+helpers
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
