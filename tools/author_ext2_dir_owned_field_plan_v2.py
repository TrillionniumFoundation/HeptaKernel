#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the additive ordinary field planner with a checked batch predecessor."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_ext2_dir_fd_owner import HIA
SOURCE = ROOT / 'src/ext2_dir_owned_field_plan_v2.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-owned-field-plan-v2-abi.json'
EXPORT = 'native_ext2_dir_owned_field_plan_v2'
MAGIC = int.from_bytes(b'DIRFLD02', 'little')
MASK = (1 << 64) - 1
LEGACY_SOURCE = 'src/ext2_dir_owned_field_plan.hepta'
LEGACY_IDENTITY = (20514, '8d5032a42a1fe15492ce3d5992ce188a31529ddb12f35c1aa35c8d1d7e0d9f6d')
HELPERS = ('fp_load', 'fp_get', 'fp_put')


class Text(HIA):
    def load(self, root, at, size=8):
        return self.call('fp_load', [root, self.const(at) if isinstance(at, int) else at, self.const(size)])
    def read(self, root, at):
        return self.call('fp_get', [root, self.const(at) if isinstance(at, int) else at])
    def write(self, root, at, value):
        return self.call('fp_put', [root, self.const(at) if isinstance(at, int) else at, value], 'u32')


def helpers(h):
    raw = (ROOT / LEGACY_SOURCE).read_bytes()
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == LEGACY_IDENTITY
    matches = list(re.finditer(rb'^fn ([A-Za-z0-9_]+)\(.*?^end\n', raw, re.M | re.S))
    functions = {m.group(1).decode(): m.group(0) for m in matches}
    assert len(functions) == len(matches) == 4
    assert set(functions) == set(HELPERS) | {'native_ext2_dir_owned_field_plan'}
    for name in HELPERS:
        h.lines.extend(functions[name].decode().splitlines())
    return [dict(name=name, bytes=len(functions[name]), sha256=hashlib.sha256(functions[name]).hexdigest(),
                 complete_body_unchanged=True) for name in HELPERS]


def body(h):
    s, t, p = h.function(EXPORT, 'stage:readbuf,slots:readbuf,plan:mutbuf')
    valid = h.all(*(h.equal(h.calc('buffer.len', [root], 'usize'), h.const(size, 'usize')) for root, size in ((s,4096),(t,264192),(p,320))))
    h.branch(valid, 'request', [s,t,p], 'invalid', [])
    s,t,p = h.block('request', 'stage:readbuf,slots:readbuf,plan:mutbuf')
    selected,total,count,first = (h.read(p,at) for at in (0,8,16,24))
    valid = h.all(h.calc('compare.lt',[selected,count],'bool'), h.calc('compare.le',[count,h.const(64)],'bool'),
        h.calc('compare.gt',[total,h.const(0)],'bool'), h.calc('compare.le',[total,h.const(4096)],'bool'),
        h.calc('compare.lt',[first,h.const(1048576)],'bool'), h.calc('compare.le',[h.read(p,56),h.const(1)],'bool'))
    h.branch(valid,'mode',[s,t,p],'invalid',[])
    s,t,p = h.block('mode','stage:readbuf,slots:readbuf,plan:mutbuf')
    h.branch(h.equal(h.read(p,56),0),'initial',[s,t,p],'continuation',[s,t,p])
    s,t,p = h.block('initial','stage:readbuf,slots:readbuf,plan:mutbuf')
    h.branch(h.all(h.equal(h.read(p,40),0),h.equal(h.read(p,48),0)),
             'rows',[s,t,p,h.const(0),h.const(0),h.read(p,24)],'invalid',[])
    s,t,p = h.block('continuation','stage:readbuf,slots:readbuf,plan:mutbuf')
    previous,reclen,base = h.read(p,40),h.read(p,48),h.read(p,32)
    valid = h.all(h.calc('compare.ge',[reclen,h.const(24)],'bool'),
        h.calc('compare.le',[reclen,h.const(280)],'bool'),h.equal(h.calc('bit.and',[reclen,h.const(7)]),0),
        h.calc('compare.le',[previous,h.calc('int.sub.wrap',[h.const(MASK),reclen])],'bool'),
        h.equal(h.calc('int.add.wrap',[previous,reclen]),base))
    h.branch(valid,'rows',[s,t,p,h.const(0),h.const(0),h.read(p,24)],'invalid',[])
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
    h.branch(valid,'predecessor',[s,t,p,i,pos,prev,cur,base,reclen],'fault',[])
    s,t,p,i,pos,prev,cur,base,reclen=h.block('predecessor',fields+',base:u64,reclen:u64')
    external=h.all(h.equal(i,0),h.equal(h.read(p,56),1))
    h.branch(external,'publish',[s,t,p,i,pos,h.read(p,40),cur,base,reclen],
             'publish',[s,t,p,i,pos,h.calc('int.add.wrap',[base,prev]),cur,base,reclen])
    s,t,p,i,pos,previous_address,cur,base,reclen=h.block('publish',fields+',base:u64,reclen:u64')
    n=h.load(t,h.add(h.calc('int.mul.wrap',[i,h.const(4128)]),16),4)
    record_address=h.calc('int.add.wrap',[base,pos]);record_end=h.calc('int.add.wrap',[record_address,reclen])
    values=(pos,reclen,n,previous_address,cur,previous_address,h.calc('int.sub.wrap',[record_end,previous_address]))
    for at,value in zip(range(64,120,8),values): h.write(p,at,value)
    name=h.add(pos,19)
    desc=[(h.add(previous_address,8),h.const(8),h.const(0),cur),(record_address,h.const(8),h.const(1),pos),
        (h.add(record_address,16),h.const(2),h.const(1),h.add(pos,16)),(h.add(record_address,18),h.const(1),h.const(1),h.add(pos,18)),
        (h.calc('int.add.wrap',[h.calc('int.add.wrap',[base,name]),n]),h.const(1),h.const(0),h.const(0)),
        (h.calc('int.add.wrap',[base,name]),n,h.const(1),name)]
    for k,row in enumerate(desc):
        for j,word in enumerate(row):h.write(p,128+32*k+8*j,word)
    h.write(p,120,h.const(MAGIC));h.ret(h.const(0))
    h.error('invalid',-22);h.error('malformed',-5);h.error('fault',-14);h.end()


def author():
    h=Text();h.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf');h.line('exports('+EXPORT+')')
    body(h);helper_rows=helpers(h);raw=('\n'.join(h.lines)+'\n').encode()
    abi=dict(schema='heptakernel.native-ext2-dir-owned-field-plan-abi.v2',export=EXPORT,
        profile='hepta.hia.program.disjoint.v1',parameters=['stage:readbuf','slots:readbuf','plan:mutbuf'],
        parameter_codes=[6,6,7],register_words=6,effects=14,result=1,contract=1,
        roots=dict(stage=4096,slots=264192,plan=320),
        request=dict(selected_record=0,emitted_bytes=8,emitted_records=16,first_live=24,user_base=32,
                     external_previous_address=40,external_previous_reclen=48,continuation=56),
        continuation=dict(flags=[0,1],initial_requires_zero=[40,48],previous_reclen_min=24,previous_reclen_max=280,
                          previous_reclen_alignment=8,checked_previous_end_equals_user_base=True,
                          required_for_every_selected_record=True,external_predecessor_used_only_for_selected_record_zero=True),
        response=dict(record_start=64,reclen=72,name_length=80,previous_address=88,current_cookie=96,envelope_start=104,envelope_bytes=112,
                      magic_at=120,magic=MAGIC,magic_ascii='DIRFLD02',descriptors_at=128,descriptor_bytes=32,descriptor_count=6,
                      descriptor_fields=['user_address','length','source_kind','value_or_stage_offset']),
        source_kinds={'inline_little_endian':0,'stage_slice':1},
        order=['previous_d_off','d_ino','d_reclen','d_type','name_NUL','name_body'],
        refusals={'shape_or_request_or_predecessor_geometry':-22,'candidate_snapshot_mismatch':-5,'numeric_user_envelope':-14},
        refusal_precedence=['shape_and_request_and_nonwrapping_predecessor_geometry','complete_candidate_snapshot','numeric_user_envelope'],
        canonical_user_limit_exclusive=1<<47,address_alignment_required=False,
        refusal_mutates_no_root=True,no_user_address_dereference=True,padding_is_not_a_copy_field=True,
        initial_mode_descriptors_equal_v1=True,initial_mode_response_changes=['previous_address_at_88','magic_at_120'],
        snapshot_type_flags_maximum=15,preserved_helpers=helper_rows,
        legacy_source=dict(path=LEGACY_SOURCE,bytes=LEGACY_IDENTITY[0],sha256=LEGACY_IDENTITY[1]),imports=0,functions=4,
        actual_user_writes=False,final_d_off_patch=False,outer_authority=False,architectural_publication=False,
        exact_user_fault_footprint_qualified=False,source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),
        default_runtime_integrated=False,full_linux_acceptance='HOLD')
    return raw,abi


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    raw,abi=author();encoded=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    if args.write:SOURCE.write_bytes(raw);ABI.write_bytes(encoded)
    if SOURCE.read_bytes()!=raw or ABI.read_bytes()!=encoded:raise SystemExit('Field-plan v2 source or ABI differs from complete author output')
    print(json.dumps(dict(source_exact=True,bytes=len(raw),functions=4,imports=0,preserved_helpers=3,native_calls=0,guest_executions=0),sort_keys=True))
