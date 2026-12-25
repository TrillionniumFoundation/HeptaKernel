#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI copied-byte numerical packing alternatives with frozen body and guarded host replay."""
import argparse,hashlib,importlib.util,json,re,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-packing-fields-stack-alt-v1-input-lock.json'
LOCK_SHA='18a7d1dd60a67fef2fb2a816aec0eb8ad7368fdfc23c3db4e913b4bd981704b7'
COMPILER_SHA='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
OLD_P=('06ae6d08f581a0c12764261986ce04e1af86d9ed6fce4231e6b52393eea28e01','027d6607774c2ca97316f12a4f30c6eb467b3be546e94b1f4fa4ca86955e5cf3')
OLD_F=('1ce73ea43ed69e342c3605f575648de09adfaa04f617078bac9b0f12be177bb6','e7f6f566e7af9109da4e81b7a67a25431f47718598722d3eef5dfa20f8b7cc12')
NEW_P=('fb8866fc810df94455e0113718e763a9f5243c9784c326ba43a5ffec4d63bf26','e822a49c31c95107825c6ba8b6bc021c0972eeeaffde0e1e797d176243591d36')
NEW_F=('c610a112292ed236adedac5ad5a217037d2b3b4320008b9d0bf5b3cb4089f20c','957e44ba202fc14af1bec8522cff964accec5695faeb8aada5ef133c9a064e1f')
NAMES={'native_linux_pack_u64_values_v1','native_linux_unpack_u64_values_v1','native_linux_pack_fields_values_v1','native_linux_unpack_fields_values_v1'}
def sha(s):return hashlib.sha256(s).hexdigest()
def rep(s,b,a,n=1):
    assert s.count(b)==n,(b,s.count(b),n)
    return s.replace(b,a)
def run(*args,**kw):
    p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1500:],p.stderr[-4000:]))
    return p.stdout
def select(rows,keys):return [{k:r[k] for k in keys} for r in rows]
def exact_byte_projection():
    # Finite exhaustive local identity: logical byte offset and length partition the field.
    # For reverse order, physical index is 7-(off+j). Other address mapping is unchanged.
    def reverse(x):
        product=(((x*0x0802)&0x22110)|((x*0x8020)&0x88440))*0x10101
        assert 0<=product<1<<36
        return (product>>16)&255
    count=0; digest=hashlib.sha256()
    for x in range(256):
        assert reverse(x)==int(f'{x:08b}'[::-1],2)
        for off in range(8):
            for n in range(1,9-off):
                mask=(1<<n)-1
                for rev in (0,1):
                    phys_mask=mask<<(8-off-n if rev else off)
                    got=(reverse(x) if rev else x)>>off&mask
                    want=sum(((x>>(7-off-j if rev else off+j))&1)<<j for j in range(n))
                    assert got==want
                    for value in range(1<<n):
                        piece=value<<off
                        candidate=(x&(255^phys_mask))|(reverse(piece) if rev else piece)
                        expected=x
                        for j in range(n):
                            bit=7-off-j if rev else off+j
                            expected=(expected&~(1<<bit))|(((value>>j)&1)<<bit)
                        assert expected==candidate
                        digest.update(bytes((x,off,n,rev,value,candidate,got)))
                        count+=1
    covers=0
    for off in range(8):
        for width in range(1,65):
            i=0; covered=[]
            while i<width:
                k=min(width-i,8-((off+i)&7))
                assert 1<=k<=8 and i+k<=width and i<64
                covered.extend(range(i,i+k));i+=k
            assert covered==list(range(width));covers+=1
    return {'single_byte_cases':count,'partition_cases':covers,'identity_sha256':digest.hexdigest()}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    raw=LOCK.read_bytes();assert sha(raw)==LOCK_SHA;lock=json.loads(raw);assert len(lock['inputs'])==17
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for r in lock['inputs']:
            src=(ROOT/r['path']).resolve();assert src.is_relative_to(ROOT);b=src.read_bytes();assert (len(b),sha(b))==(r['bytes'],r['sha256']),r['path']
            dst=d/r['path'];dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(b)
        for name,expected in [('src/linux_packing_u64_byte_segments_v1.hepta','03463416310ef6cff97a3ee3ef8407a7dea766661e73950382bb0858e4c2e61c'),('src/linux_packing_u64_byte_segments_mul_v2.hepta',NEW_P[0]),('tools/author_linux_packing_u64_byte_segments_mul_v2.py','8405be41b4929f351d81e38dc736aca7dbbdbd8e9d81bd693b796097817d6986')]:
            b=(ROOT/name).read_bytes();assert sha(b)==expected
            (d/name).write_bytes(b)
        for author,pin in [('author_linux_packing_u64_byte_segments_mul_v2.py',NEW_P),('author_linux_packed_fields_stack_alt_v1.py',NEW_F)]:
            assert run(sys.executable,d/'tools'/author,'--check').decode().strip()==pin[0]
        p=d/'tests/linux_packing_u64_values_native_v1.py';s=p.read_text()
        f=d/'tests/linux_packed_fields_values_native_v1.py';t=f.read_text()
        for before,after in zip(OLD_P,NEW_P):s=rep(s,before,after);t=rep(t,before,after)
        for before,after in zip(OLD_F,NEW_F):t=rep(t,before,after)
        s=rep(s,'src/linux_packing_u64_values_v1.hepta','src/linux_packing_u64_byte_segments_mul_v2.hepta')
        s=rep(s,'select(right,reverse,bit)','compare.ne(w_flag,w_zero)')
        s=rep(s,'select(right,bit,bit)','compare.ne(w_zero,w_zero)')
        t=rep(t,'src/linux_packing_u64_values_v1.hepta','src/linux_packing_u64_byte_segments_mul_v2.hepta')
        t=rep(t,'src/linux_packed_fields_values_v1.hepta','src/linux_packed_fields_stack_alt_v1.hepta')
        t=rep(t,'assert field[field.index(b"fn box_addr("):]==pack[pack.index(b"fn box_addr("):]','assert b"fn box_addr(" not in field and b\'"function":"native_linux_pack_u64_values_v1"\' not in field')
        t=rep(t,'assert rel.count(b"R_X86_64_PLT32")==1 and b"native_linux_pack_u64_values_v1" in rel','assert b"R_X86_64_" not in rel')
        t=rep(t,'==(1,3,320)','==(1,2,320)')
        t=rep(t,',("native_linux_pack_u64_values_v1",1,[7,1,1,1,1])','')
        t=rep(t,'assert missing.returncode!=0','assert missing.returncode==0')
        t=rep(t,'needle=b"select(right,reverse,bit)";assert pack.count(needle)==1','needle=b"select(w_right,w_reverse,w_bit0)";assert field.count(needle)==1')
        t=rep(t,'wrongpack=compiled(comp,pack.replace(needle,b"select(right,bit,bit)"),d,"wrong-pack");_,wrong,_=link(d,"wrong-field-provider",[wrongpack,fo])','wrongfield=compiled(comp,field.replace(needle,b"select(w_right,w_bit0,w_bit0)"),d,"wrong-field");_,wrong,_=link(d,"wrong-local-field",[po,wrongfield])')
        t=rep(t,'"typed_import_PLT32":1','"typed_import_PLT32":0')
        t=rep(t,'"missing_pack_provider_exit":missing.returncode','"standalone_field_exit":missing.returncode')
        t=rep(t,'"compiled_wrong_provider"','"compiled_wrong_local_projection"')
        t=rep(t,'"wrong_pack_object_sha256":sha(wrongpack.read_bytes()),"field_object_unchanged":True','"wrong_field_object_sha256":sha(wrongfield.read_bytes()),"pack_object_unchanged":True')
        pairs=[];proof={}
        for name,old,new,folder in [('packing',p,s,'native-linux-packing-u64-values-v1-20261224'),('fields',f,t,'native-linux-packed-fields-values-v1-20261224')]:
            script=old.with_name(old.stem+'_alternate_replay.py');script.write_text(new);out=d/(name+'.json')
            run(sys.executable,script,'--compiler',comp,'--report',out)
            ref=d/'validation'/folder/'report.json';before=json.loads(ref.read_bytes());after=json.loads(out.read_bytes());pairs.append((before,after))
            proof[name]={'baseline_sha256':sha(ref.read_bytes()),'temporary_runner_sha256':sha(script.read_bytes()),'alternate_receipt_sha256':sha(out.read_bytes())}
        pb,pa=pairs[0];fb,fa=pairs[1]
        assert select(pb['profiles'],['name','exit','transcript_sha256','transcript_bytes'])==select(pa['profiles'],['name','exit','transcript_sha256','transcript_bytes'])
        for k in ('defined_differential_rows','defined_native_pack_unpack_calls','defined_original_C_pack_unpack_calls','defined_truncated_input_rows','full_transcript_sha256','out_of_view_original_mapping_candidate_no_write_rows','original_range_precedence_controls','candidate_other_adapter_refusals','original_mapping_only_witness','original_KUnit_two_bodies_sha256'):
            assert pb[k]==pa[k],k
        assert select([pb['compiled_wrong_bit_order']],['actual','expected'])==select([pa['compiled_wrong_bit_order']],['actual','expected'])
        proof['packing'].update({k:pa[k] for k in ('original_KUnit_parameter_rows','original_KUnit_assertions_per_profile','defined_differential_rows','defined_native_pack_unpack_calls','defined_original_C_pack_unpack_calls','full_transcript_sha256','out_of_view_original_mapping_candidate_no_write_rows','original_mapping_only_witness')})
        assert select(fb['profiles'],['profile','exit','transcript_sha256'])==select(fa['profiles'],['profile','exit','transcript_sha256'])
        for k in ('additional_defined_rows','ascending_rows','descending_rows','native_additional_calls','original_C_additional_calls','extra_transcript_sha256','invalid_descriptor_no_write','original_two_field_test_bodies_sha256'):
            assert fb[k]==fa[k],k
        assert select([fb['compiled_wrong_provider']],['actual_output','expected_output'])==select([fa['compiled_wrong_local_projection']],['actual_output','expected_output'])
        assert fb['native_graph']['typed_import_PLT32']==1 and fa['native_graph']['typed_import_PLT32']==0 and fa['native_graph']['standalone_field_exit']==0
        assert fb['native_graph']['field_abi'][:2]==fa['native_graph']['field_abi']
        proof['fields'].update({k:fa[k] for k in ('original_field_test_bodies','original_assertions_per_profile','additional_defined_rows','native_additional_calls','original_C_additional_calls','extra_transcript_sha256','invalid_descriptor_no_write')})
        proof['fields']['old_typed_import']=1;proof['fields']['new_typed_import']=0;proof['fields']['actual_wrong_local_projection']=fa['compiled_wrong_local_projection']
        module=d/'tests/linux_priority_arrays_stack_v1.py';spec=importlib.util.spec_from_file_location('ordinary_stack',module);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);m.NAMES=NAMES
        assert m.exact_cmov(bytes.fromhex('480f45c1'),'%rcx,%rax') and not m.exact_cmov(bytes.fromhex('480f4501'),'(%rcx),%rax')
        host=d/'tests/fixtures/linux_packing_fields_stack_alt_v1/consumer.c';(d/'consumer.c').write_bytes(host.read_bytes())
        results={}
        for variant,data in [('old',[('linux_packing_u64_values_v1',OLD_P),('linux_packed_fields_values_v1',OLD_F)]),('new',[('linux_packing_u64_byte_segments_mul_v2',NEW_P),('linux_packed_fields_stack_alt_v1',NEW_F)])]:
            objs=[];count=0
            for name,pins in data:
                b=(d/'src'/(name+'.hepta')).read_bytes();assert sha(b)==pins[0];count+=len(re.findall(rb'^fn ',b,re.M));x=run(comp,input=b,env={'PATH':''});assert sha(x)==pins[1] and x==run(comp,input=b,env={'PATH':''})
                obj=d/(name+'.o');obj.write_bytes(x);objs.append(obj)
            rr=[]
            for order,inputs in [('forward',objs),('reverse',objs[::-1])]:
                so=d/(variant+'-'+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*inputs,'-o',so)
                assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
                static=m.analyze(so,count);assert static['engineering_pass']==(1 if variant=='old' else 4),static
                exe=d/(variant+'-'+order+'-guard');run('cc','-std=gnu11','-O2','-pthread','-I.','-ffile-prefix-map='+str(d)+'=.','consumer.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe.name,cwd=d)
                imports=run('nm','-D',exe).decode();assert all(re.search(r'\bU '+n+r'$',imports,re.M) for n in NAMES)
                proc=subprocess.run([str(exe)],capture_output=True)
                print(variant,order,'guard exit',proc.returncode,proc.stdout.decode(),proc.stderr.decode(),file=sys.stderr)
                guard=json.loads(proc.stdout) if proc.returncode==0 else {'status':'HOLD','exit':proc.returncode,'stderr':proc.stderr.decode()}
                if variant=='new' or proc.returncode==0:
                    assert guard=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':6,'guard_faults':2,'max_byte_view':4096,'max_descriptor_count':64},guard
                rr.append({'order':order,'library_sha256':sha(so.read_bytes()),'consumer_sha256':sha(exe.read_bytes()),'static_analysis':static,'ordinary_guard':guard})
            results[variant]=rr
        for before,after in zip(results['old'],results['new']):
            assert after['static_analysis']['engineering_pass']==4
        out={'finite_projection_identity':exact_byte_projection(),'schema':'ordinary-copy-packing-byte-segments-mul-v2','status':'PASS_INDEPENDENT_ORDINARY_BYTE_SEGMENTS_MUL','input_lock_sha256':LOCK_SHA,'baseline_pack_commit':lock['baseline_pack_commit'],'baseline_fields_commit':lock['baseline_fields_commit'],'external_original_scalar_mapping_receipt':lock['external_original_scalar_mapping_receipt'],'compiler_sha256':COMPILER_SHA,'old_source_object_pins':{'packing':OLD_P,'fields':OLD_F},'new_source_object_pins':{'packing':NEW_P,'fields':NEW_F},'replay':proof,'stack':results,'intermediate_static_holds':{'old_field_raw':[5472,5424],'compact':[4960,4912],'split':[4592,4432],'inline':[4400,4400],'order_helper':[4096,4096]},'scope':'Mutually exclusive same-named ABI alternatives for ordinary caller-owned copied numeric bytes. Frozen original and adapter corpora, baseline runner files unchanged; temporary copies change candidate identity, import topology, and corresponding actual negative mutation only. External scalar proof is a pinned prior receipt, not rerun here. Same conservative engineering formula, actual 16KiB and 4KiB reserved user stack, no kernel stack, hardware/register/packet/driver, physical or production acceptance.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
        print(json.dumps({'status':out['status'],'packing_rows':pa['defined_differential_rows'],'fields_rows':fa['additional_defined_rows'],'old_engineering_hold':3,'new_engineering_hold':0,'new_actual_guard_calls':12}))
if __name__=='__main__':main()
