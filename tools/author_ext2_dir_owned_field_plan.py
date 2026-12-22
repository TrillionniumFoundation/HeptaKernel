#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the ordinary ordered-field planner for a provisional directory batch."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_ext2_dir_fd_owner import HIA
SOURCE = ROOT / 'src/ext2_dir_owned_field_plan.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-owned-field-plan-abi.json'
EXPORT = 'native_ext2_dir_owned_field_plan'
MAGIC = int.from_bytes(b'DIRFLD01', 'little')
MASK = (1 << 64) - 1


class Text(HIA):
    def load(self, root, at, size=8):
        return self.call('fp_load', [root, self.const(at) if isinstance(at, int) else at, self.const(size)])
    def read(self, root, at):
        return self.call('fp_get', [root, self.const(at) if isinstance(at, int) else at])
    def write(self, root, at, value):
        return self.call('fp_put', [root, self.const(at) if isinstance(at, int) else at, value], 'u32')


def helpers(h):
    for name, kind in [('fp_load', 'readbuf'), ('fp_get', 'mutbuf')]:
        args = h.function(name, 'root:' + kind + ',offset:u64' + (',length:u64' if name == 'fp_load' else ''), effects='read,trap')
        root, offset = args[:2]; length = args[2] if len(args) == 3 else h.const(8)
        h.jump('loop', [root, offset, length, h.const(0), h.const(0)])
        fields = 'root:' + kind + ',offset:u64,length:u64,index:u64,value:u64'
        root, offset, length, index, value = h.block('loop', fields)
        h.branch(h.calc('compare.lt', [index, length], 'bool'), 'byte', [root, offset, length, index, value], 'done', [value])
        root, offset, length, index, value = h.block('byte', fields)
        byte = h.calc('buffer.load', [root, h.cast(h.calc('int.add.wrap', [offset, index]), 'usize')], 'u8')
        shifted = h.calc('int.shl.checked', [h.cast(byte, 'u64'), h.calc('int.mul.wrap', [index, h.const(8)])])
        h.jump('loop', [root, offset, length, h.add(index, 1), h.calc('bit.or', [value, shifted])])
        value, = h.block('done', 'value:u64'); h.ret(value); h.end()
    root, offset, value = h.function('fp_put', 'root:mutbuf,offset:u64,value:u64', effects='write,trap', result='u32')
    h.jump('loop', [root, offset, value, h.const(0)])
    root, offset, value, index = h.block('loop', 'root:mutbuf,offset:u64,value:u64,index:u64')
    h.branch(h.calc('compare.lt', [index, h.const(8)], 'bool'), 'byte', [root, offset, value, index], 'done', [])
    root, offset, value, index = h.block('byte', 'root:mutbuf,offset:u64,value:u64,index:u64')
    byte = h.cast(h.calc('int.shr.checked', [value, h.calc('int.mul.wrap', [index, h.const(8)])]), 'u8')
    at = h.cast(h.calc('int.add.wrap', [offset, index]), 'usize')
    h.line('  _ = buffer.store(' + ','.join([root, at, byte]) + ')')
    h.jump('loop', [root, offset, value, h.add(index, 1)])
    h.block('done'); h.ret(h.const(0, 'u32')); h.end()


def body(h):
    s, t, p = h.function(EXPORT, 'stage:readbuf,slots:readbuf,plan:mutbuf')
    valid = h.all(*(h.equal(h.calc('buffer.len', [root], 'usize'), h.const(size, 'usize')) for root, size in ((s,4096),(t,264192),(p,320))))
    h.branch(valid, 'request', [s,t,p], 'invalid', [])
    s,t,p = h.block('request', 'stage:readbuf,slots:readbuf,plan:mutbuf')
    selected,total,count,first = (h.read(p,at) for at in (0,8,16,24))
    valid = h.all(h.calc('compare.lt',[selected,count],'bool'), h.calc('compare.le',[count,h.const(64)],'bool'),
        h.calc('compare.gt',[total,h.const(0)],'bool'), h.calc('compare.le',[total,h.const(4096)],'bool'),
        h.calc('compare.lt',[first,h.const(1048576)],'bool'), *(h.equal(h.read(p,at),0) for at in (40,48,56)))
    h.branch(valid,'rows',[s,t,p,h.const(0),h.const(0),first],'invalid',[])
    fields = 'stage:readbuf,slots:readbuf,plan:mutbuf,index:u64,position:u64,current:u64'
    s,t,p,i,pos,cur = h.block('rows',fields)
    h.branch(h.calc('compare.lt',[i,h.read(p,16)],'bool'),'extent',[s,t,p,i,pos,cur],'complete',[s,t,p,pos])
    s,t,p,i,pos,cur = h.block('extent',fields); total=h.read(p,8)
    h.branch(h.all(h.calc('compare.le',[pos,total],'bool'),h.calc('compare.le',[h.add(pos,24),total],'bool')),
             'record',[s,t,p,i,pos,cur],'malformed',[])
    s,t,p,i,pos,cur = h.block('record',fields); slot=h.calc('int.mul.wrap',[i,h.const(4128)])
    ino,cookie = h.load(t,slot),h.load(t,h.add(slot,8))
    n,flags = h.load(t,h.add(slot,16),4),h.load(t,h.add(slot,20),4)
    reclen=h.calc('bit.and',[h.add(n,27),h.const(MASK^7)])
    valid=h.all(h.calc('compare.gt',[n,h.const(0)],'bool'),h.calc('compare.le',[n,h.const(255)],'bool'),
        h.calc('compare.gt',[ino,h.const(0)],'bool'),h.calc('compare.le',[ino,h.const(0xffffffff)],'bool'),
        h.calc('compare.gt',[cookie,cur],'bool'),h.calc('compare.le',[cookie,h.const(1048576)],'bool'),
        h.calc('compare.le',[flags,h.const(15)],'bool'), h.equal(h.load(t,h.add(slot,24)),0), h.calc('compare.le',[h.calc('int.add.wrap',[pos,reclen]),h.read(p,8)],'bool'),
        h.equal(h.load(s,pos),ino),h.equal(h.load(s,h.add(pos,8)),cookie),
        h.equal(h.load(s,h.add(pos,16),2),reclen),h.equal(h.load(s,h.add(pos,18),1),flags))
    h.branch(valid,'names',[s,t,p,i,pos,cookie,n,reclen,h.const(0)],'malformed',[])
    nf='stage:readbuf,slots:readbuf,plan:mutbuf,index:u64,position:u64,cookie:u64,length:u64,reclen:u64,byte:u64'
    s,t,p,i,pos,cookie,n,reclen,j=h.block('names',nf)
    h.branch(h.calc('compare.lt',[j,n],'bool'),'name_byte',[s,t,p,i,pos,cookie,n,reclen,j],
             'terminators',[s,t,p,i,pos,cookie,n,reclen])
    s,t,p,i,pos,cookie,n,reclen,j=h.block('name_byte',nf)
    a=h.calc('int.add.wrap',[h.add(h.calc('int.mul.wrap',[i,h.const(4128)]),32),j])
    b=h.calc('int.add.wrap',[h.add(pos,19),j]); left,right=h.load(t,a,1),h.load(s,b,1)
    h.branch(h.all(h.equal(left,right),h.calc('compare.ne',[left,h.const(47)],'bool')),
             'names',[s,t,p,i,pos,cookie,n,reclen,h.add(j,1)],'malformed',[])
    s,t,p,i,pos,cookie,n,reclen=h.block('terminators',nf.rsplit(',',1)[0])
    a=h.calc('int.add.wrap',[h.add(h.calc('int.mul.wrap',[i,h.const(4128)]),32),n])
    b=h.calc('int.add.wrap',[h.add(pos,19),n])
    h.branch(h.all(h.equal(h.load(t,a,1),0),h.equal(h.load(s,b,1),0)),
             'rows',[s,t,p,h.add(i,1),h.calc('int.add.wrap',[pos,reclen]),cookie],'malformed',[])
    s,t,p,pos=h.block('complete','stage:readbuf,slots:readbuf,plan:mutbuf,position:u64')
    h.branch(h.equal(pos,h.read(p,8)),'locate',[s,t,p,h.const(0),h.const(0),h.const(0),h.read(p,24)],'malformed',[])
    fields='stage:readbuf,slots:readbuf,plan:mutbuf,index:u64,position:u64,previous:u64,current:u64'
    s,t,p,i,pos,prev,cur=h.block('locate',fields)
    h.branch(h.equal(i,h.read(p,0)),'envelope',[s,t,p,i,pos,prev,cur],'advance',[s,t,p,i,pos,cur])
    s,t,p,i,pos,cur=h.block('advance','stage:readbuf,slots:readbuf,plan:mutbuf,index:u64,position:u64,current:u64')
    reclen=h.load(s,h.add(pos,16),2); cookie=h.load(t,h.add(h.calc('int.mul.wrap',[i,h.const(4128)]),8))
    h.jump('locate',[s,t,p,h.add(i,1),h.calc('int.add.wrap',[pos,reclen]),pos,cookie])
    s,t,p,i,pos,prev,cur=h.block('envelope',fields)
    base=h.read(p,32); reclen=h.load(s,h.add(pos,16),2); end=h.calc('int.add.wrap',[pos,reclen]);limit=h.const(1<<47)
    valid=h.all(h.calc('compare.lt',[base,limit],'bool'),h.calc('compare.le',[base,h.calc('int.sub.wrap',[limit,end])],'bool'))
    h.branch(valid,'publish',[s,t,p,i,pos,prev,cur,base,reclen],'fault',[])
    s,t,p,i,pos,prev,cur,base,reclen=h.block('publish',fields+',base:u64,reclen:u64')
    n=h.load(t,h.add(h.calc('int.mul.wrap',[i,h.const(4128)]),16),4)
    values=(pos,reclen,n,prev,cur,h.calc('int.add.wrap',[base,prev]),h.calc('int.sub.wrap',[h.calc('int.add.wrap',[pos,reclen]),prev]))
    for at,value in zip(range(64,120,8),values): h.write(p,at,value)
    name=h.add(pos,19)
    desc=[(h.add(prev,8),h.const(8),h.const(0),cur),(pos,h.const(8),h.const(1),pos),
        (h.add(pos,16),h.const(2),h.const(1),h.add(pos,16)),(h.add(pos,18),h.const(1),h.const(1),h.add(pos,18)),
        (h.calc('int.add.wrap',[name,n]),h.const(1),h.const(0),h.const(0)),(name,n,h.const(1),name)]
    for k,(off,size,kind,value) in enumerate(desc):
        for j,word in enumerate((h.calc('int.add.wrap',[base,off]),size,kind,value)):h.write(p,128+32*k+8*j,word)
    h.write(p,120,h.const(MAGIC));h.ret(h.const(0))
    h.error('invalid',-22);h.error('malformed',-5);h.error('fault',-14);h.end()


def author():
    h=Text();h.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf');h.line('exports('+EXPORT+')')
    body(h);helpers(h);raw=('\n'.join(h.lines)+'\n').encode()
    abi=dict(schema='heptakernel.native-ext2-dir-owned-field-plan-abi.v1',export=EXPORT,
        profile='hepta.hia.program.disjoint.v1',parameters=['stage:readbuf','slots:readbuf','plan:mutbuf'],
        parameter_codes=[6,6,7],register_words=6,effects=14,result=1,contract=1,
        roots=dict(stage=4096,slots=264192,plan=320),
        request=dict(selected_record=0,emitted_bytes=8,emitted_records=16,first_live=24,user_base=32,reserved_zero=[40,48,56]),
        response=dict(record_start=64,reclen=72,name_length=80,previous_start=88,current_cookie=96,envelope_start=104,envelope_bytes=112,
                      magic_at=120,magic=MAGIC,descriptors_at=128,descriptor_bytes=32,descriptor_count=6,
                      descriptor_fields=['user_address','length','source_kind','value_or_stage_offset']),
        source_kinds={'inline_little_endian':0,'stage_slice':1},
        order=['previous_d_off','d_ino','d_reclen','d_type','name_NUL','name_body'],
        refusals={'shape_or_request':-22,'candidate_snapshot_mismatch':-5,'numeric_user_envelope':-14},
        refusal_mutates_no_root=True,no_user_address_dereference=True,padding_is_not_a_copy_field=True,
        snapshot_type_flags_maximum=15,
        exact_user_fault_footprint_qualified=False,source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),
        default_runtime_integrated=False,full_linux_acceptance='HOLD')
    return raw,abi


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    raw,abi=author();encoded=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    if args.write:SOURCE.write_bytes(raw);ABI.write_bytes(encoded)
    if SOURCE.read_bytes()!=raw or ABI.read_bytes()!=encoded:raise SystemExit('Owned-field source or ABI differs from complete author output')
    print(json.dumps(dict(source_exact=True,bytes=len(raw),functions=4,imports=0,native_calls=0,guest_executions=0),sort_keys=True))
