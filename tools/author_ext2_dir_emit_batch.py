#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded HIA coordination under the original disjoint-view profile."""
from pathlib import Path
import argparse
import hashlib
import json
import re
ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT_SHA = '25572e22b489d3b1459099ff4496d39e84c308068a057f3c62c1b0f492f87566'
class HIA:
    def __init__(self): self.lines, self.n = [], 0
    def line(self, text): self.lines.append(text)
    def block(self, name, fields):
        names = [name+'_'+field.split(':')[0] for field in fields.split(',')]
        types = [field.split(':')[1] for field in fields.split(',')]
        self.line('block '+name+'('+','.join(n+':'+t for n,t in zip(names,types))+')')
        return names
    def function(self, name, fields, effects):
        self.line('fn '+name+'('+','.join('start_'+f for f in fields.split(','))+') -> (u64) effects('+effects+') entry(start)')
        return self.block('start',fields)
    def op(self, kind, expr):
        name='v'+str(self.n);self.n+=1
        self.line('  '+name+':'+kind+' = '+expr)
        return name
    def const(self,value,kind='u64'):return self.op(kind,'const() '+json.dumps({'value':value},separators=(',',':')))
    def call(self,name,args,kind='u64'):return self.op(kind,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
    def calc(self,op,args,kind='u64'):return self.op(kind,op+'('+','.join(args)+')')
    def cast(self,value,kind):return self.op(kind,'int.cast('+value+') {"mode":"wrap"}')
    def branch(self,cond,yes,ya,no,na):self.line('  branch '+cond+' '+yes+'('+','.join(ya)+') '+no+'('+','.join(na)+')')
    def jump(self,target,args):self.line('  jump '+target+'('+','.join(args)+')')
    def loan(self,root,at,size,mutable=False):
        first,length=self.const(at,'usize'),self.const(size,'usize')
        return self.calc('borrow.mut_range' if mutable else 'borrow.read_range',[root,first,length],'mutbuf' if mutable else 'readbuf')
    def endloan(self,value):self.line('  _ = loan.end('+value+')')
    def read(self,root,at):return self.call('edc_request_word',[root,self.const(at)])
    def write(self,root,at,value):return self.call('edc_write_word',[root,self.const(at),value,self.const(8)],'u32')
    def ret(self,value):self.line('  ret('+value+')')
    def end(self):self.line('end')

def entry():
    h=HIA()
    h.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    h.line('exports(native_ext2_dir_emit_batch)')
    h.line('import native_ext2_dir_linear(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    h.line('import native_ext2_dir_snapshot(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    h.line('import native_linux_dirent64_batch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    im,q,o=h.function('native_ext2_dir_emit_batch','image:readbuf,context:mutbuf,output:mutbuf','read,write,trap')
    n=h.calc('buffer.len',[q],'usize');want=h.const(1312896,'usize')
    good=h.calc('compare.eq',[n,want],'bool');h.branch(good,'controls',[im,q,o],'invalid',[])
    im,q,o=h.block('controls','image:readbuf,context:mutbuf,output:mutbuf')
    ino,cursor,cap=h.read(q,0),h.read(q,8),h.read(q,16)
    actual=h.cast(h.calc('buffer.len',[o],'usize'),'u64')
    bounded=h.calc('compare.le',[cap,h.const(2147483647)],'bool')
    fits=h.calc('compare.le',[cap,actual],'bool');good=h.calc('bool.and',[bounded,fits],'bool')
    h.branch(good,'query',[im,q,o,ino,cursor,cap],'invalid',[])
    im,q,o,ino,cursor,cap=h.block('query','image:readbuf,context:mutbuf,output:mutbuf,inode:u64,cursor:u64,capacity:u64')
    h.write(q,32,ino);query=h.loan(q,32,8);data=h.loan(q,128,1048576,True)
    size=h.call('native_ext2_dir_linear',[im,query,data]);h.endloan(data);h.endloan(query)
    good=h.calc('compare.lt',[size,h.const(9223372036854775808)],'bool')
    h.branch(good,'metadata',[im,q,o,cursor,cap,size],'returned',[size])
    im,q,o,cursor,cap,size=h.block('metadata','image:readbuf,context:mutbuf,output:mutbuf,cursor:u64,capacity:u64,size:u64')
    log=h.call('edc_read_word',[im,h.const(1048),h.const(4)])
    inodes=h.call('edc_read_word',[im,h.const(1024),h.const(4)])
    incompat=h.call('edc_read_word',[im,h.const(1120),h.const(4)])
    block=h.calc('int.shl.checked',[h.const(1024),log])
    bits=h.calc('bit.and',[incompat,h.const(2)])
    enabled=h.calc('compare.ne',[bits,h.const(0)],'bool')
    feature=h.calc('select',[enabled,h.const(1),h.const(0)])
    for at,value in [(40,block),(48,cursor),(56,inodes),(64,feature),(72,h.const(64)),(80,h.const(0))]:h.write(q,at,value)
    h.jump('snapshot',[q,o,cursor,cap,size])
    q,o,cursor,cap,size=h.block('snapshot','context:mutbuf,output:mutbuf,cursor:u64,capacity:u64,size:u64')
    data=h.loan(q,128,1048576);request=h.loan(q,40,48,True);slots=h.loan(q,1048704,264192,True)
    count=h.call('edc_snapshot_call',[data,request,slots,size])
    h.endloan(slots);h.endloan(request);h.endloan(data)
    good=h.calc('compare.lt',[count,h.const(9223372036854775808)],'bool')
    h.branch(good,'counted',[q,o,cursor,cap,size,count],'returned',[count])
    q,o,cursor,cap,size,count=h.block('counted','context:mutbuf,output:mutbuf,cursor:u64,capacity:u64,size:u64,count:u64')
    nonzero=h.calc('compare.ne',[count,h.const(0)],'bool')
    h.branch(nonzero,'first_live',[q,o,cursor,cap,size,count],'eof',[q])
    q,=h.block('eof','context:mutbuf');h.write(q,8,h.read(q,48));h.ret(h.const(0))
    q,o,cursor,cap,size,count=h.block('first_live','context:mutbuf,output:mutbuf,cursor:u64,capacity:u64,size:u64,count:u64')
    data=h.loan(q,128,1048576);first=h.call('edc_first_live',[data,cursor,size]);h.endloan(data)
    for at,value in [(88,count),(96,h.const(0)),(104,first),(112,cap)]:h.write(q,at,value)
    h.jump('emitter',[q,o,count])
    q,o,count=h.block('emitter','context:mutbuf,output:mutbuf,count:u64')
    slots=h.loan(q,1048704,264192);request=h.loan(q,88,32,True)
    result=h.call('edc_emit_call',[slots,request,o,count]);h.endloan(request);h.endloan(slots)
    h.write(q,8,h.read(q,104));h.ret(result)
    value,=h.block('returned','result:u64');h.ret(value)
    h.line('block invalid()');h.ret(h.const(18446744073709551594));h.end()
    d,q,s,size=h.function('edc_snapshot_call','directory:readbuf,request:mutbuf,slots:mutbuf,size:u64','read,write,trap')
    first=h.const(0,'usize');length=h.cast(size,'usize')
    actual=h.calc('borrow.read_range',[d,first,length],'readbuf')
    result=h.call('native_ext2_dir_snapshot',[actual,q,s]);h.endloan(actual);h.ret(result);h.end()
    s,q,o,count=h.function('edc_emit_call','slots:readbuf,request:mutbuf,output:mutbuf,count:u64','read,write,trap')
    size=h.calc('int.mul.wrap',[count,h.const(4128)]);length=h.cast(size,'usize');first=h.const(0,'usize')
    actual=h.calc('borrow.read_range',[s,first,length],'readbuf')
    result=h.call('native_linux_dirent64_batch',[actual,q,o]);h.endloan(actual);h.ret(result);h.end()
    d,cursor,size=h.function('edc_first_live','directory:readbuf,cursor:u64,size:u64','read,trap')
    h.jump('scan',[d,cursor,size])
    d,cursor,size=h.block('scan','directory:readbuf,cursor:u64,size:u64')
    more=h.calc('compare.lt',[cursor,size],'bool');h.branch(more,'inode',[d,cursor,size],'done',[cursor])
    d,cursor,size=h.block('inode','directory:readbuf,cursor:u64,size:u64')
    ino=h.call('edc_read_word',[d,cursor,h.const(4)]);live=h.calc('compare.ne',[ino,h.const(0)],'bool')
    h.branch(live,'done',[cursor],'next',[d,cursor,size])
    d,cursor,size=h.block('next','directory:readbuf,cursor:u64,size:u64')
    at=h.calc('int.add.wrap',[cursor,h.const(4)]);length=h.call('edc_read_word',[d,at,h.const(2)])
    nxt=h.calc('int.add.wrap',[cursor,length]);h.jump('scan',[d,nxt,size])
    cursor,=h.block('done','cursor:u64');h.ret(cursor);h.end()
    return '\n'.join(h.lines)+'\n'

def author():
    raw=(ROOT/'src/ext2_dir_snapshot.hepta').read_bytes()
    assert hashlib.sha256(raw).hexdigest()==SNAPSHOT_SHA
    output,records=entry(),[]
    for original,renamed in [('ext2_snapshot_read_word','edc_read_word'),('ext2_snapshot_request_word','edc_request_word'),('ext2_snapshot_write_word','edc_write_word')]:
        matches=list(re.finditer(r'^fn '+original+r'\(.*?^end\n',raw.decode(),re.M|re.S))
        assert len(matches)==1
        old=matches[0].group();new=old.replace('fn '+original+'(', 'fn '+renamed+'(',1)
        assert new.replace('fn '+renamed+'(', 'fn '+original+'(',1)==old
        output+=new
        records.append(dict(original=original,renamed=renamed,bytes=len(old.encode()),sha256=hashlib.sha256(old.encode()).hexdigest()))
    encoded=output.encode()
    return encoded,dict(schema='heptakernel.ext2-dir-emit-author.v1',source_sha256=SNAPSHOT_SHA,helper_bodies=records,provider_sources_modified=False,bytes=len(encoded),sha256=hashlib.sha256(encoded).hexdigest())

def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');p.add_argument('--manifest',type=Path);a=p.parse_args()
    raw,record=author();target=ROOT/'src/ext2_dir_emit_batch.hepta'
    if a.write:target.write_bytes(raw)
    else:assert target.read_bytes()==raw
    if a.manifest:a.manifest.write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    print(json.dumps(record,sort_keys=True))
if __name__=='__main__':main()
