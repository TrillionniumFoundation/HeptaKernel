#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sequence validated paired domains into two disjoint private bundles."""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools')]
import author_default_task_domain_bootstrap_v1 as single
import author_default_task_domain_bootstrap_v2 as selected

SOURCE = ROOT/'src/default_task_pair_domain_bootstrap_v1.hepta'
ABI = ROOT/'compatibility/default-task-pair-domain-bootstrap-v1-abi.json'
EXPORT = 'native_default_task_pair_domain_bootstrap_v1'
PROFILE = 'hepta.hia.program.compact.v1'
MASK = (1 << 64) - 1
ARENA_BYTES = 389120
WORK_AT, WORK_BYTES = 4096, 53504
BUNDLE_AT = (61440, 225280)
BUNDLE_BYTES = 163840
CONFIG_AT = (192, 256)
DOMAIN_AT = (16640, 33024)
RECEIPT_AT = 64
MAGIC = int.from_bytes(b'DPBOOT01', 'little')
PENDING = (-115) & MASK
SINGLE_EXPORT = selected.EXPORT
IMPORTS = (
    ('native_default_task_pool_pair_validate', 'readbuf,readbuf,mutbuf', 'read,write,trap'),
    (SINGLE_EXPORT, 'readbuf,readbuf,mutbuf', 'read,write,trap'),
)
PINS = {
    **single.PINS,
    'tools/author_default_task_domain_bootstrap_v1.py': '43262b61f6c5d706922b5c8efcc9e53702e05189611bb7a44d85b6a76b65d42a',
    'src/default_task_domain_bootstrap_v1.hepta': 'a39cc40143d60f31e2d5bbfee3181fcc21eccfff618258382b577691cdcb660b',
    'compatibility/default-task-domain-bootstrap-v1-abi.json': 'ac3248819dece36661448351876103f8fb45a900e0bf4bb802e319d8c8272d89',
    'tools/author_default_task_domain_bootstrap_v2.py': 'fc263ada29412e6159019543eb8105e2ecdf950776e4f3c77442933d37b28490',
    'src/default_task_domain_bootstrap_v2.hepta': '8360aabb7cebcbb5f6abc035eacd2a33227430ab016c432002553eecdc2ed4c5',
    'compatibility/default-task-domain-bootstrap-v2-abi.json': 'ed586c1303d1ac895892d16e017805d6aa5cd015a07f40f6ef9f1c0a96687115',
    'compatibility/hia-compact/toolchain-lock.json': '7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()


def inputs():
    result = {}
    for name, digest in PINS.items():
        raw = (ROOT/name).read_bytes(); assert sha(raw) == digest, name
        result[name] = dict(bytes=len(raw),sha256=digest)
    return result


class Text(single.Text):
    def value(self,kind,expression):
        self.serial += 1; name = 'pdbv'+str(self.serial)
        self.line('  '+name+':'+kind+' = '+expression); return name

    def read(self,root,at):
        return self.call('u64','pdb1_word',root,self.const(at))

    def put(self,root,at,value):
        return self.call('u64','pdb1_put',root,self.const(at),value)

    def record(self,root,at,value):
        return self.put(root,RECEIPT_AT+at,value)


def scalar_helpers():
    parts=[]
    for name,(_,raw) in single.scalar_helpers().items():
        replacement=name.replace('db1_','pdb1_',1)
        changed=raw.replace(('fn '+name+'(').encode(),('fn '+replacement+'(').encode(),1)
        assert changed.replace(('fn '+replacement+'(').encode(),('fn '+name+'(').encode(),1)==raw
        parts.append(changed)
    return b''.join(parts)


def shape():
    t=Text();t.line('fn pdb1_shape(boot:readbuf,pair:readbuf,arena:mutbuf) -> (bool) effects() entry(start)')
    t.line('block start(boot:readbuf,pair:readbuf,arena:mutbuf)')
    checks=[t.op('bool','compare.eq',t.op('usize','buffer.len',root),t.const(size,'usize'))
            for root,size in (('boot',16384),('pair',49408),('arena',ARENA_BYTES))]
    t.line('  ret('+t.combine(checks)+')');t.line('end');return t.text()


def configuration():
    t=Text();t.line('fn pdb1_config(boot:readbuf,request:readbuf) -> (bool) effects(read,trap) entry(start)')
    t.line('block start(boot:readbuf,request:readbuf)')
    w=[t.read('request',at) for at in range(0,64,8)]
    zero=t.const(0);first=t.const(0x100000);mask=t.const(4095)
    end=t.op('u64','int.add.wrap',w[3],t.const(ARENA_BYTES))
    checks=[t.op('bool','compare.eq',w[0],t.const(1)),
        t.op('bool','compare.eq',w[1],first),
        t.op('bool','compare.gt',w[2],first),
        t.op('bool','compare.le',w[2],t.const(0x5df000)),
        t.op('bool','compare.eq',t.op('u64','bit.and',w[2],mask),zero),
        t.op('bool','compare.ge',w[3],first),
        t.op('bool','compare.eq',t.op('u64','bit.and',w[3],mask),zero),
        t.op('bool','compare.gt',end,w[3]),t.op('bool','compare.le',end,w[2]),
        t.op('bool','compare.eq',w[4],t.const(ARENA_BYTES)),
        *(t.op('bool','compare.eq',w[i],zero) for i in (5,6,7)),
        t.op('bool','compare.eq',w[1],t.read('boot',16)),
        t.op('bool','compare.eq',w[2],t.read('boot',24))]
    t.line('  ret('+t.combine(checks)+')');t.line('end');return t.text()


def empty():
    return b'''fn pdb1_empty(arena:mutbuf) -> (bool) effects(read,trap) entry(start)
block start(arena:mutbuf)
  first:usize = const() {"value":64}
  jump scan(arena,first)
block scan(scan_arena:mutbuf,index:usize)
  limit:usize = const() {"value":389120}
  more:bool = compare.lt(index,limit)
  branch more byte(scan_arena,index) yes()
block byte(byte_arena:mutbuf,at:usize)
  value:u8 = buffer.load(byte_arena,at)
  zero:u8 = const() {"value":0}
  clear:bool = compare.eq(value,zero)
  branch clear advance(byte_arena,at) no()
block advance(next_arena:mutbuf,old:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(old,one)
  jump scan(next_arena,next)
block yes()
  yes_value:bool = const() {"value":true}
  ret(yes_value)
block no()
  no_value:bool = const() {"value":false}
  ret(no_value)
end
'''


def preflight():
    t=Text();t.line('fn pdb1_preflight(boot:readbuf,pair:readbuf,arena:mutbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(boot:readbuf,pair:readbuf,arena:mutbuf)')
    valid=t.call('bool','pdb1_shape','boot','pair','arena')
    t.line('  branch '+valid+' config(boot,arena) invalid()')
    t.line('block config(config_boot:readbuf,config_arena:mutbuf)')
    view=t.loan('readbuf','config_arena',0,64)
    valid=t.call('bool','pdb1_config','config_boot',view);t.end(view)
    t.line('  branch '+valid+' empty(config_arena) invalid()')
    t.line('block empty(empty_arena:mutbuf)')
    valid=t.call('bool','pdb1_empty','empty_arena')
    t.line('  branch '+valid+' success() busy()')
    for name,status in (('success',0),('invalid',-22),('busy',-16)):
        t.line('block '+name+'()');t.line('  ret('+t.const(status&MASK)+')')
    t.line('end');return t.text()


def preparation():
    t=Text();t.line('fn pdb1_prepare(arena:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(arena:mutbuf)')
    request=t.loan('readbuf','arena',0,64)
    end=t.read(request,16);base=t.read(request,24);t.end(request)
    bases=[]
    for slot,offset in enumerate(BUNDLE_AT):
        context=t.op('u64','int.add.wrap',base,t.const(offset));bases.append(context)
        config=[t.const(1),t.const(0x100000),end,
            *(t.op('u64','int.add.wrap',context,t.const(n)) for n in (122880,151552,159744)),
            context,t.const(slot)]
        for at,value in enumerate(config):t.put('arena',CONFIG_AT[slot]+8*at,value)
    values=[t.const(MAGIC),t.const(1),t.const(ARENA_BYTES),t.const(1),
        *(t.const(PENDING) for _ in range(4)),end,base,*bases,
        t.const(49408),t.const(16384),t.const(WORK_BYTES),t.const(0)]
    for index in range(1,16):t.record('arena',8*index,values[index])
    t.record('arena',0,values[0]);t.line('  ret('+t.const(0)+')');t.line('end')
    return t.text()


def result():
    t=Text();t.line('fn pdb1_result(arena:mutbuf,at:u64,phase:u64,status:u64) -> (bool) effects(write,trap) entry(start)')
    t.line('block start(arena:mutbuf,at:u64,phase:u64,status:u64)')
    offset=t.op('u64','int.add.wrap',t.const(RECEIPT_AT),'at')
    t.call('u64','pdb1_put','arena',offset,'status')
    good=t.op('bool','compare.eq','status',t.const(0))
    t.line('  branch '+good+' success(arena,phase) failed(arena,status)')
    t.line('block success(ok_arena:mutbuf,ok_phase:u64)')
    t.record('ok_arena',24,'ok_phase');t.line('  ret('+t.const(True,'bool')+')')
    t.line('block failed(bad_arena:mutbuf,bad_status:u64)')
    t.record('bad_arena',56,'bad_status');t.record('bad_arena',24,t.const(5))
    t.line('  ret('+t.const(False,'bool')+')');t.line('end')
    t.line('fn pdb1_finish(arena:mutbuf,status:u64) -> (u64) effects(write,trap) entry(start)')
    t.line('block start(arena:mutbuf,status:u64)')
    good=t.op('bool','compare.eq','status',t.const(0))
    t.line('  branch '+good+' publish(arena) refused(status)')
    t.line('block publish(ready_arena:mutbuf)')
    t.record('ready_arena',56,t.const(0));t.record('ready_arena',24,t.const(4))
    t.line('  ret('+t.const(0)+')')
    t.line('block refused(refused_status:u64)');t.line('  ret(refused_status)');t.line('end');return t.text()


def selected_results():
    t=Text()
    for label,at,phase in (('pair',32,2),('left',40,3),('right',48,3)):
        kind='u64' if label=='right' else 'bool'
        t.line('fn pdb1_'+label+'_result(arena:mutbuf,status:u64) -> ('+kind+') effects(write,trap) entry(start)')
        t.line('block start(arena:mutbuf,status:u64)')
        valid=t.call('bool','pdb1_result','arena',t.const(at),t.const(phase),'status')
        if label=='right':valid=t.call('u64','pdb1_finish','arena','status')
        t.line('  ret('+valid+')');t.line('end')
    return t.text()


def entry():
    t=Text();t.line('fn '+EXPORT+'(boot:readbuf,pair:readbuf,arena:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(boot:readbuf,pair:readbuf,arena:mutbuf)')
    status=t.call('u64','pdb1_admit','boot','pair','arena')
    valid=t.op('bool','compare.eq',status,t.const(0))
    t.line('  branch '+valid+' validate(boot,pair,arena) refused('+status+')')
    t.line('block validate(validate_boot:readbuf,validate_pair:readbuf,validate_arena:mutbuf)')
    work=t.loan('mutbuf','validate_arena',WORK_AT,WORK_BYTES)
    status=t.call('u64',IMPORTS[0][0],'validate_boot','validate_pair',work);t.end(work)
    valid=t.call('bool','pdb1_pair_result','validate_arena',status)
    t.line('  branch '+valid+' left(validate_pair,validate_arena) refused('+status+')')
    for slot,label in ((0,'left'),(1,'right')):
        pair=label+'_pair';arena=label+'_arena'
        t.line('block '+label+'('+pair+':readbuf,'+arena+':mutbuf)')
        domain=t.loan('readbuf',pair,DOMAIN_AT[slot],16384)
        config=t.loan('readbuf',arena,CONFIG_AT[slot],64)
        bundle=t.loan('mutbuf',arena,BUNDLE_AT[slot],BUNDLE_BYTES)
        status=t.call('u64',SINGLE_EXPORT,config,domain,bundle)
        for view in (bundle,config,domain):t.end(view)
        if slot==0:
            valid=t.call('bool','pdb1_left_result',arena,status)
            t.line('  branch '+valid+' right('+pair+','+arena+') refused('+status+')')
        else:
            status=t.call('u64','pdb1_right_result',arena,status)
            t.line('  ret('+status+')')
    t.line('block refused(status:u64)');t.line('  ret(status)');t.line('end')
    t.line('fn pdb1_admit(boot:readbuf,pair:readbuf,arena:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(boot:readbuf,pair:readbuf,arena:mutbuf)')
    status=t.call('u64','pdb1_preflight','boot','pair','arena')
    valid=t.op('bool','compare.eq',status,t.const(0))
    t.line('  branch '+valid+' prepare(arena) refused('+status+')')
    t.line('block prepare(prepare_arena:mutbuf)')
    status=t.call('u64','pdb1_prepare','prepare_arena')
    t.line('  ret('+status+')')
    t.line('block refused(status:u64)');t.line('  ret(status)');t.line('end');return t.text()


def compose():
    inputs()
    header='hia-asm.v1 '+PROFILE+' selfhost_elf\nexports('+EXPORT+')\n'
    header+=''.join('import '+name+'('+parameters+') -> (u64) effects('+effects+')\n'
                    for name,parameters,effects in IMPORTS)
    return (header.encode()+entry()+preflight()+shape()+configuration()+empty()+preparation()
            +result()+selected_results()+scalar_helpers())


def contract():
    source=compose()
    return dict(schema='heptakernel.default-task-pair-domain-bootstrap-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_bytes=len(source),source_sha256=sha(source),
        profile=PROFILE,export=EXPORT,parameters=['readbuf','readbuf','mutbuf'],
        root_bytes=[16384,49408,ARENA_BYTES],machine_argument_words=6,result='u64',
        effects=['read','write','trap'],status='AUTHORED_NOT_COMPILED_OR_EXECUTED',
        input_pins=inputs(),selected_single_domain_export=SINGLE_EXPORT,
        imports=[dict(name=n,parameters=p.split(','),result='u64',effects=e.split(',')) for n,p,e in IMPORTS],
        arena=dict(bytes=ARENA_BYTES,request=[0,64],receipt=[64,128],
            configurations=[[192,64],[256,64]],validation_work=[WORK_AT,WORK_BYTES],
            validation_padding=[57600,3840],bundles=[[n,BUNDLE_BYTES] for n in BUNDLE_AT],
            whole_bytes_after_request_initially_zero=True),
        request=dict(words=['version1','resident_first','resident_end','arena_base','arena_bytes','zero','zero','zero'],
            resident_first=0x100000,resident_end_max=0x5df000,complete_arena_inside_resident=True,
            end_and_first_equal_original_boot_words=[24,16],arena_page_aligned=True,
            no_arithmetic_wrap=True,integer_fields_are_not_pointer_authentication=True),
        receipt=dict(magic='DPBOOT01',version=1,bytes=128,
            words={'0':'magic','8':'version','16':'arena_bytes','24':'phase',
                '32':'actual_pair_validate_u64','40':'actual_left_init_u64','48':'actual_right_init_u64',
                '56':'final_u64','64':'resident_end','72':'arena_base','80':'left_bundle_base',
                '88':'right_bundle_base','96':'pair_bytes','104':'boot_bytes','112':'work_bytes','120':'zero'},
            pending_u64=PENDING,phases={'1':'validating','2':'validated','3':'left_ready','4':'both_ready','5':'failed'},
            final_written_before_READY=True),
        sequence=['all_shapes','request_and_boot_extent','entire_fresh_arena_after_request',
            'construct_configs_and_receipt','actual_complete_pair_validate',
            'actual_left_domain_bootstrap','actual_right_domain_bootstrap','publish_final_then_READY'],
        errors=dict(shape_or_request=-22,nonfresh_arena=-16,providers='actual_full_u64'),
        publication=dict(early_refusals_write_nothing=True,late_failures_keep_private_effects=True,
            later_calls_stay_pending=True,boot_and_pair_readonly=True,implicit_clear_or_rollback=False,
            metadata_only=True,caller_exclusive_access_required=True),
        physical_ownership_grants=0,physical_page_accesses=0,table_activations=0,
        VFS_tail_initialized=False,legacy_User_view_compatible=False,
        firmware_provenance_supplied_by_boot_caller=True,unique_initializer_authority_external=True,
        original_HKUSR001_untouched=True,full_linux_acceptance='HOLD',
        stack=dict(fixed_bytes=65536,multiplier=3,reserve=4096,measurement_pending=True),
        compact=dict(released_profile_explicitly_selected=True,maximum_typed_values=4,
            maximum_public_register_words=6,private_scratch_bytes=80,
            private_result_offset=64,public_result_bytes=16,
            compiler_sha256='cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f',
            providers_keep_original_profiles_and_whole_objects=True,
            existing_native_gate_and_stack_policy_unchanged=True))


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--write',action='store_true');args=parser.parse_args()
    source=compose();abi=encoded(contract())
    if args.write:SOURCE.write_bytes(source);ABI.write_bytes(abi)
    assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    print(json.dumps(dict(status='SOURCE_MATCH',source_bytes=len(source),source_sha256=sha(source),abi_sha256=sha(abi))))


if __name__=='__main__':main()
