#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary native witness and transition controls over real captured domains.

New VM after-images are projections of native validated private proposals;
no hardware PTE publish, lease epoch update or owner commit is claimed.
"""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,shutil,struct,subprocess,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_directory_dynamic_bank_witness_v1 as W
import directory_dynamic_bank_witness_reference as model
import directory_workspace327_owner_v2_adoption_build as original
import test_directory_default_route_v1 as compile
import default_task_domain_usercopy_plan_v1_reference as domain
import default_task_domain_vm_transition_cases as vm_cases
import default_task_domain_vm_state_oracle as vm_state
import default_task_domain_vm_transition_oracle as vm_transition
import directory_workspace327_lease_reference as lease
MASK=(1<<64)-1
identity,sha=original.identity,original.sha

def write(p,r):original.write_json(p,r)
def bind(lib,name,count):
    f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t]*count;f.restype=C.c_uint64;return f
def call(f,*roots,mutable=False):
    buffers=[];args=[]
    for i,data in enumerate(roots):
        before=b'\x51'*32+data+b'\xa4'*32
        buf=C.create_string_buffer(before,len(before));buffers.append((buf,before))
        args.extend([C.addressof(buf)+32,len(data)])
    code=f(*args)
    after=[]
    for i,(buf,before) in enumerate(buffers):
        actual=bytes(buf);assert actual[:32]==before[:32] and actual[-32:]==before[-32:]
        if not mutable or i!=len(buffers)-1:assert actual==before
        after.append(actual[32:-32])
    return code,tuple(after)
def context_check(f,packet,slot):
    raw=b'\x81'*32+packet+b'\x18'*32;buf=C.create_string_buffer(raw,len(raw))
    status=f(C.addressof(buf)+32,len(packet),slot)
    assert bytes(buf)==raw
    return status

def graph(out,compiler,reference):
    assert W.OUTPUT.read_bytes()==W.derive()
    report=json.loads((reference/'report.json').read_bytes());assert report['status']=='COMPILED'
    obj=compile.compile_twice(W.OUTPUT,compiler,out/'witness')
    paths=[obj,*[Path(r['path']) for r in report['objects'].values()]]
    for r in report['objects'].values():assert identity(r['path'])['sha256']==r['object_sha256']
    rawgate=(reference/'admission/gate.o').read_bytes();oldgate=report['graph']['prelink']['native_gate']
    assert sha(rawgate)==oldgate['object_sha256']
    gate_lib=C.CDLL(str(reference/'admission/gate.so'));gate=bind(gate_lib,'f0',3)
    gate_elf=original.elf(rawgate);text=gate_elf['sections']['.text']['data']
    address=C.cast(gate,C.c_void_p).value-gate_elf['symbols']['f0']['value']
    assert C.string_at(address,len(text))==text and sha(text)==oldgate['loaded_complete_text_sha256']
    hashes=[sha(p.read_bytes()) for p in paths]
    with original.unified.sealed_objects(paths,hashes) as snapshot:
        payload=original.unified.bundle(snapshot['payloads'])
        code,answer,workspace=original.unified.gate_call(gate,payload)
        assert code==0 and answer[:8]==b'HIALVO01'
        records=[r for path in snapshot['paths'] for r in original.abi_records(path)]
        relocs=sum(original.elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
        assert struct.unpack_from('<3Q',answer,8)==(5,len(records),relocs)
        assert sorted(struct.unpack_from('<5Q',answer,32))==list(range(5)) and answer[72:]==bytes(184)
        assert len(records)==18 and relocs==6
        (out/'gate-output.bin').write_bytes(answer);(out/'gate-workspace.bin').write_bytes(workspace)
        so=out/'witness.so'
        subprocess.run(['ld','-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-o',so,*map(str,snapshot['paths'])],
          pass_fds=snapshot['descriptors'],check=True,timeout=90)
        original.unified.verify_originals(paths,snapshot['payloads'])
    assert subprocess.check_output(['nm','-u',so])==b''
    linked=original.elf(so.read_bytes());sect=linked['sections']['.text'];symbols=linked['symbols']
    intervals=[];bindings={}
    for path in paths:
        src=original.elf(path.read_bytes());ts=src['sections']['.text'];exports={n:r for n,r in src['symbols'].items() if r['info']==18 and r['section']!=0}
        bases={symbols[n]['value']-r['value'] for n,r in exports.items()};assert len(bases)==1;base=bases.pop()
        raw=bytearray(ts['data'])
        for off,info,add in struct.iter_unpack('<QQq',src['sections'].get('.rela.text',dict(data=b''))['data']):
            r=src['records'][info>>32];assert info&0xffffffff==4 and add==-4 and raw[off-1]==0xe8
            struct.pack_into('<i',raw,off,symbols[r['name']]['value']+add-base-off)
        start=base-sect['address'];assert sect['data'][start:start+len(raw)]==raw
        intervals.append((base,base+len(raw)));bindings[path.stem]={'sha256':sha(raw),'bytes':len(raw)}
    instructions=original.stack.decode(sect['data'],sect['address'],Path(shutil.which('objdump')).resolve())
    sym={n:r['value'] for n,r in symbols.items()};bounds={}
    for name in [r['name'] for r in records if r['kind']==2]:
        engine=original.stack.Analyzer(instructions,intervals,sym,-1,65536)
        v=engine.function(sym[name]);assert v['return_sites']>0 and not engine.handoff_sites
        needed=3*(v['bytes']+8)+4096;bounds[name]=needed
    write(out/'stack.json',bounds);assert all(n<=65536 for n in bounds.values()),bounds
    lib=C.CDLL(str(so));entry=bind(lib,'native_directory_dynamic_bank_witness_v1',1)
    offset=sym['native_directory_dynamic_bank_witness_v1']-sect['address']
    ptr=C.cast(entry,C.c_void_p).value-offset
    assert C.string_at(ptr,sect['size'])==sect['data']
    validate=bind(lib,'native_directory_dynamic_bank_transition_v1',2)
    vctx=getattr(lib,'native_directory_dynamic_bank_context_check_v1');vctx.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];vctx.restype=C.c_uint64
    return lib,entry,validate,vctx,dict(object=identity(obj),library=identity(so),objects=5,records=len(records),relocations=relocs,
        actual_compiles=2,actual_gate_calls=1,complete_linked_text=bindings,stack_bounds=bounds,loaded_complete_text=True)

def word(d,i):return struct.unpack_from('<Q',d,i)[0]
def change(d,i,x):
    b=bytearray(d);struct.pack_into('<Q',b,i,x&MASK);return bytes(b)
def immutable_actual(guest):
    g=Path(guest);r=json.loads((g/'report.json').read_bytes());assert r['terminal_marker']=='D327ROUTEDONE'
    # At the actual first refusal stop token 1 is held; both context prefixes
    # equal the later first captured input. No synthetic owner record.
    stop=g/'transfer-71'
    ctx0=(g/'0-entry/context.bin').read_bytes()[:122880];ctx1=(g/'context1.bin').read_bytes()
    for i,ctx in enumerate((ctx0,ctx1)):
        assert ctx[:65600]==(stop/('context.bin' if i==0 else 'context1.bin')).read_bytes()
    cfg=(g/'config.bin').read_bytes();state=(stop/'state.bin').read_bytes();assert word(state,64)==1
    roots=tuple((stop/f'root{i}.bin').read_bytes() for i in range(2))
    refs=tuple((g/f'final{i}.bin').read_bytes() for i in range(2))
    assert all(lease._table(a,b,root) for a,b,root in zip(roots,refs,(0x409000,0x410000),strict=True))
    return cfg,state,(ctx0,ctx1),roots,refs

def packet(cfg,state,contexts,roots,refs,banks,slot):
    token=word(state,64);ctx0,ctx1=contexts
    header=struct.pack('<16Q',W.magic('HKDBW001'),1,W.TOTAL,token,slot,0x280000,0x2a0000,0x4f6000,0x4f7000,
        word(ctx0,272),word(ctx1,272),word(ctx0,280),word(ctx1,280),0,0,0)
    raw=header+cfg+state+ctx0[57344:57408]+ctx1[57344:57408]+ctx0+ctx1+roots[0]+roots[1]+refs[0]+refs[1]+banks[0]+banks[1]
    assert len(raw)==W.TOTAL;return raw

def native_proposal(lib,ctx,slot,out):
    envelope=vm_cases.envelope(ctx[57344:57408],length=8192)
    prepare=bind(lib,'native_linux_x86_anon_owner_mmap_prepare_v2',3)
    validate=bind(lib,'native_linux_x86_anon_owner_mmap_validate_v2',3)
    status,after=call(prepare,envelope,ctx,bytes([0x66])*524288,mutable=True)
    assert status==0,status;proposal=after[2]
    status,after=call(validate,envelope,ctx,proposal+bytes([0x3c])*524288,mutable=True)
    assert status==0 and after[2][:524288]==proposal
    expected,modeled,_=vm_transition.predict('prepare',(envelope,ctx,bytes([0x66])*524288))
    assert expected==0 and modeled[2]==proposal
    vm_cases._assert_ready(proposal,envelope,ctx)
    assert word(proposal,128)==2
    staged=proposal[128128:251008];assert staged[:384]==ctx[:384]
    projected=bytearray(staged)
    projected[4096:8736]=staged[12288:16928]
    dom=ctx[40960:57344]
    # A candidate postpublication projection only; no actual owner commit.
    projected[256:384]=vm_state.state_record(dom,2,2,(0x40200000,9,0,2))
    projected=bytes(projected)
    assert domain.admission(ctx[57344:57408],projected)[0]==0
    (out/f'envelope-{slot}.bin').write_bytes(envelope);(out/f'proposal-{slot}.bin').write_bytes(proposal)
    (out/f'validated-{slot}.bin').write_bytes(after[2]);(out/f'projected-{slot}.bin').write_bytes(projected)
    return projected,dict(actual_prepare_validate_calls=2,actual_private_context_native=True,physical_publication=False,
        proposal=identity(out/f'proposal-{slot}.bin'),validated=identity(out/f'validated-{slot}.bin'),projection=identity(out/f'projected-{slot}.bin'))
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','reference','guest','proposal-lib','output'):p.add_argument('--'+k,required=True)
    a=p.parse_args();out=Path(a.output).resolve();out.mkdir(parents=True,exist_ok=False)
    compiler=Path(a.compiler).resolve();assert identity(compiler)['sha256']==compile.SELECTOR_COMPILER
    lib,witness,transition,context,graph_receipt=graph(out,compiler,Path(a.reference).resolve())
    prop=Path(a.proposal_lib).resolve();assert identity(prop)['sha256']=='94e466bbefb6374dd9e3a9c32bb133bc6e7723895d8a74ffd6b4aa5030e23cf1'
    plib=C.CDLL(str(prop));cfg,state,ctxs,roots,refs=immutable_actual(a.guest)
    cases=[];proposals=[];counts=dict(witness=0,transition=0,context=0)
    def check(p,expected=None):
        result,_=call(witness,p);counts['witness']+=1
        assert result==model.witness(p),(result,model.witness(p))
        if expected is not None:assert result==expected,(result,expected)
        return result
    def ctx(p,slot,expected=0):
        result=context_check(context,p,slot);counts['context']+=1;assert result==model.context(p,slot)
        assert result==expected,(slot,result,expected)
    def trans(p,q,expected=None):
        result,_=call(transition,p,q);counts['transition']+=1
        assert result==model.transition(p,q),(result,model.transition(p,q))
        if expected is not None:assert result==expected,(result,expected)
        return result
    for slot in (0,1):
        # Only slot0's token1 was actually held in the captured control.
        # Slot1 token3 is a distinct model input to the ordinary relation,
        # never actual privileged authorization.
        oldstate=change(state,64,1+2*slot)
        before=packet(cfg,oldstate,ctxs,roots,refs,(bytes(4096),bytes(4096)),slot)
        projected,receipt=native_proposal(plib,ctxs[slot],slot,out);proposals.append(receipt)
        newctx=list(ctxs);newctx[slot]=projected
        newroots=list(roots);newrefs=list(refs);newbanks=[bytes(4096),bytes(4096)]
        bankat=(0x280000,0x2a0000)[slot]+36864;pointer=bankat|7
        newroots[slot]=change(newroots[slot],2049*8,pointer);newrefs[slot]=change(newrefs[slot],2049*8,pointer)
        newbanks[slot]=projected[36864:40960]
        after=packet(cfg,oldstate,newctx,newroots,newrefs,newbanks,slot)
        for p in (before,after):ctx(p,0);ctx(p,1);check(p,0)
        trans(before,after,0)
        (out/f'before-{slot}.bin').write_bytes(before);(out/f'after-{slot}.bin').write_bytes(after)
        cases.append(dict(slot=slot,actual_old_held_token=(slot==0),private_proposal_native_validated=True,
                          proposed_after_not_actual_hardware=True))
        # Every word of both immutable reference banks must participate, not
        # merely the selected parent pointer.
        for bank in (W.B0,W.B1):
            for i in range(512):
                off=bank+8*i;bad=change(after,off,word(after,off)^0x200)
                assert check(bad)!=0
        # Context/control mismatches and cross-root reference changes.
        for off in (0,24,32,40,56,72+8*slot,88+8*slot,W.LS+64,W.R0+1568*8,W.R1+1568*8,
                    (W.R0,W.R1)[slot]+2049*8,(W.A0,W.A1)[slot]+2049*8):
            assert check(change(after,off,word(after,off)^1))!=0
        # Legal hardware A/D additions in actual active bank and root.
        bank=(W.C0,W.C1)[slot]+36864
        positive=change(after,bank,word(after,bank)|96)
        ctx(positive,slot);check(positive,0);trans(before,positive,0)
        # Even if both snapshots individually satisfy the witness, the
        # transition must reject unrelated root reference or opaque mutations.
        rb=(W.R1,W.R0)[slot];ab=(W.A1,W.A0)[slot]
        idx=next(i for i in range(1024,1536) if word(after,rb+i*8)&129==129 and not word(after,rb+i*8)&32)
        off=rb+idx*8;actual=ab+idx*8
        changed=change(change(after,off,word(after,off)|32),actual,word(after,actual)|32)
        assert changed!=after and word(changed,off)!=word(after,off)
        check(changed,0);assert trans(before,changed)!=0
        opaque=(W.C0,W.C1)[slot]+80000
        changed=change(after,opaque,word(after,opaque)^1)
        ctx(changed,slot);check(changed,0);assert trans(before,changed)!=0
        # Actual A/D additions without a reference change are legal; loss of
        # the same bit between snapshots is not.
        added=change(after,actual,word(after,actual)|32)
        check(added,0);trans(before,added,0)
        before_added=change(before,actual,word(before,actual)|32)
        if word(after,actual)&32==0:
            assert before_added!=before
            check(before_added,0);assert trans(before_added,after)!=0
        # Active bank reference exactly matches forged bank mutation, but full
        # original native context admission rejects unauthorized ledger/PTE.
        bad=change(change(after,bank,word(after,bank)^0x1000),(W.B0,W.B1)[slot],word(after,(W.B0,W.B1)[slot])^0x1000)
        result=context_check(context,bad,slot);counts['context']+=1;assert result==model.context(bad,slot) and result!=0
    result=dict(status='PASS',graph=graph_receipt,actual_native_calls=counts,actual_proposal_calls=4,cases=cases,
        proposals=proposals,actual_new_guests=0,physical_publication=False,lease_epoch_changed=False,
        original_mutable_state_untouched=True,reference_bank_word_mutations=2048,full_linux_acceptance='HOLD')
    write(out/'report.json',result);print(json.dumps({k:result[k] for k in ('status','actual_native_calls','actual_proposal_calls')}))
if __name__=='__main__':main()
