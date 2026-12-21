#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native metadata normalization versus original owners and independent models.

Normalization is authored by this host harness. Actual frame normalization,
owned-page transport and runtime execution require their separate campaigns.
"""
from __future__ import annotations
import argparse,collections,ctypes as C,gzip,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Metadata normalization requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_usercopy_providers_build_support as native
import vfs_path_stat_support as original_build
import test_x86_vfs_path_stat as path_reference
import test_x86_vfs_newfstatat as at_reference
from test_disk_init_pio_providers import invoke
from hia_link_scalar_support import elf
MASK=(1<<64)-1
BASE=0x600000
sha,identity=native.sha,native.identity


def word(data,at):return struct.unpack_from('<Q',data,at)[0]


def put(data,at,value):
    result=bytearray(data);struct.pack_into('<Q',result,at,value&MASK);return bytes(result)


def normalized(packet):
    result=bytearray(packet);number=word(packet,0)&0xffffffff
    if number in (4,6):
        for at,value in ((0,262),(24,-100),(32,word(packet,24)),(40,BASE),(64,0 if number==4 else 0x100)):
            struct.pack_into('<Q',result,at,value&MASK)
    else:
        assert number==262
        struct.pack_into('<Q',result,40,BASE)
    return bytes(result)


def fixtures():
    outputs=(0x40006011,0x40200ff9,0,MASK)
    for family,module,numbers in (('path',path_reference,(4,6)),('at',at_reference,(262,))):
        index=0
        for case in module.cases():
            packet,user,state=case.before
            if tuple(map(len,case.before))!=(224,4096,9024):continue
            number=word(packet,0)&0xffffffff
            if number not in numbers:continue
            output_at=40 if number==262 else 32
            packet=put(packet,output_at,outputs[index%len(outputs)])
            reference=put(packet,output_at,BASE)
            expected=module.expected(reference,user,state)
            assert expected['after'][0]==reference and expected['after'][2]==state
            yield family,case.group,case.label,packet,user,state,reference,expected
            index+=1



# The retained raw pathname owner predates these four normalized-caller paths.
# Every other native differential remains exact; the old owner is always checked
# against its original independent specification, including these four refusals.
PATH_UPGRADES={
    ('component-and-capture','5-4'):(4,b'/\0','publish-root-path'),
    ('component-and-capture','5-6'):(6,b'/\0','publish-root-path'),
    ('component-and-capture','6-4'):(4,b'//alpha\0','publish-path'),
    ('component-and-capture','6-6'):(6,b'//alpha\0','publish-path'),
}


def path_upgrade(family,group,label,packet,user,state,reference,original,selected):
    same=(original['status'],original['after'][1:])==(selected['status'],selected['after'][1:])
    if same:return None
    assert family=='path' and (group,label) in PATH_UPGRADES,('unlisted semantic change',family,group,label)
    number,pathname,phase=PATH_UPGRADES[(group,label)]
    assert word(packet,0)&0xffffffff==number
    offset=word(packet,24)-BASE
    assert 0<=offset and offset+len(pathname)<=len(user)
    assert user[offset:offset+len(pathname)]==pathname
    assert original['signed_status']==-95 and original['after']==(reference,user,state)
    assert selected['signed_status']==0 and selected['phase']==phase
    assert selected['after'][0]==normalized(packet) and selected['after'][2]==state
    return dict(group=group,label=label,number=number,pathname_hex=pathname.hex(),
        original_status=-95,selected_status=0,selected_phase=phase)


def library(path,entry):
    path=Path(path).resolve();parsed=elf(path.read_bytes());loaded=C.CDLL(str(path))
    function=getattr(loaded,entry);function.argtypes=[C.c_void_p,C.c_size_t]*3;function.restype=C.c_uint64
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][entry]['value']
    section=parsed['sections']['.text']
    def check():assert C.string_at(base+section['address'],section['size'])==section['data']
    check()
    return loaded,function,check


def controls(function):
    case=path_reference.fixture('normalization-controls','ordinary-stat',output=0x40200ff9)
    packet,user,state=case.before;correct=normalized(packet)
    wanted=at_reference.expected(correct,user,state)
    assert wanted['status']==0
    altered=[('swapped-path-and-output',put(correct,32,word(packet,32)),user,state,wanted),
        ('leaked-ignored-stat-flags',put(correct,64,word(packet,64)),user,state,wanted),
        ('used-path-as-dirfd',put(correct,24,word(packet,24)),user,state,wanted),
        ('missed-staging-output',put(correct,40,word(packet,32)),user,state,wanted)]
    empty=at_reference.fixture('normalization-controls','empty-fd',name=b'\0',dirfd=0,
        output=0x40006011,flags=MASK,state=at_reference.state_of(at_reference.layout()))
    packet,user,state=empty.before;correct=normalized(packet)
    wanted=at_reference.expected(correct,user,state);assert wanted['status']==0
    altered.extend([('erased-empty-path-flags',put(correct,64,0),user,state,wanted),
        ('replaced-real-empty-dirfd',put(correct,24,-100),user,state,wanted)])
    results=[]
    for name,q,user,state,wanted in altered:
        observed=invoke(function,q,user,state)
        expected=at_reference.expected(q,user,state)
        assert observed==(expected['status'],*expected['after'])
        assert (observed[0],observed[2],observed[3])!=(wanted['status'],wanted['after'][1],wanted['after'][2]),name
        results.append(dict(name=name,status='DETECTED',native_result=observed[0],
            correct_result=wanted['status'],normally_returned=True))
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provider-report',type=Path,required=True)
    parser.add_argument('--original-path-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    report_path=args.provider_report.resolve();old_path=args.original_path_report.resolve()
    built=native.verify(json.loads(report_path.read_bytes()))
    old=original_build.verify(json.loads(old_path.read_bytes()))
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-stat-metadata-native.v1',status='FAIL',
        provider_report=identity(report_path),original_path_report=identity(old_path),
        host_authored_normalization=True,actual_frame_normalization_qualified=False,
        runtime_qualified=False,actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        shared=Path(built['graph']['linked']['path'])
        new_library,new_function,check_new=library(shared,'native_vfs_newfstatat')
        old_library,old_function,check_old=library(old['shared_library']['path'],'native_vfs_path_stat')
        packet_function=getattr(new_library,'native_vfs_open_packet')
        packet_function.argtypes=[C.c_void_p,C.c_size_t]*3;packet_function.restype=C.c_uint32
        report['linked_libraries']=dict(owned=identity(shared),original_path=old['shared_library'])
        sources={Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            filename=getattr(module,'__file__',None)
            if filename:
                path=Path(filename).resolve()
                if path.is_file() and path.is_relative_to(ROOT):sources.add(path)
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(sources)}
        for name,item in report['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==item['sha256'];target.write_bytes(raw)
        groups=collections.Counter();statuses=collections.Counter()
        packet_calls=metadata_calls=differential_calls=compared=0;upgrades=[]
        with gzip.open(output/'complete-calls.jsonl.gz','wt',encoding='utf-8') as trace:
            for family,group,label,packet,user,state,reference,wanted in fixtures():
                dirty=bytes((19*i+71)&255 for i in range(224))
                produced=invoke(packet_function,packet[:128],packet[128:],dirty)
                assert produced==(0,packet[:128],packet[128:],packet),(family,group,label,'packet')
                packet_calls+=1;compared+=448
                q=normalized(packet);selected=at_reference.expected(q,user,state)
                assert selected['after'][0]==q and selected['after'][2]==state
                upgrade=path_upgrade(family,group,label,packet,user,state,reference,wanted,selected)
                observed=invoke(new_function,q,user,state)
                assert observed==(selected['status'],q,selected['after'][1],state),(family,group,label,
                    observed[0],selected['status'],sha(observed[2]),sha(selected['after'][1]))
                metadata_calls+=1;compared+=224+4096+9024
                previous=None
                if family=='path':
                    previous=invoke(old_function,reference,user,state)
                    assert previous==(wanted['status'],*wanted['after']),(group,label,'original owner')
                    if upgrade is None:
                        assert observed[0]==previous[0] and observed[2:]==previous[2:],(group,label,'native differential')
                    else:
                        assert previous[0]==((-95)&MASK) and observed[0]==0
                        assert previous[2:]==(user,state) and observed[3]==state
                        upgrades.append(upgrade)
                    differential_calls+=1;compared+=224+4096+9024
                groups[family+':'+group]+=1;statuses[str(at_reference.signed(observed[0]))]+=1
                trace.write(json.dumps(dict(family=family,group=group,label=label,
                    original_packet=packet.hex(),normalized_packet=q.hex(),original_reference_packet=reference.hex(),
                    user_before=user.hex(),state_before=state.hex(),result=observed[0],
                    stage_after=observed[2].hex(),state_after=observed[3].hex(),
                    native_original_path_compared=previous is not None,
                    original_native_status=None if previous is None else previous[0],
                    declared_semantic_upgrade=upgrade,all_requests_and_state_preserved=True),sort_keys=True)+'\n')
        assert len(upgrades)==len(PATH_UPGRADES) and {(x['group'],x['label']) for x in upgrades}==set(PATH_UPGRADES)
        bad=controls(new_function)
        check_new();check_old()
        native.verify(json.loads(report_path.read_bytes()));original_build.verify(json.loads(old_path.read_bytes()))
        assert identity(report_path)==report['provider_report'] and identity(old_path)==report['original_path_report']
        for item in report['linked_libraries'].values():assert identity(item['path'])==item
        for name,item in report['source_inputs'].items():
            assert identity(ROOT/name)==item and sha((output/'inputs'/name).read_bytes())==item['sha256']
        total=packet_calls+metadata_calls+differential_calls+len(bad)
        report.update(status='PASS',packet_calls=packet_calls,normalized_metadata_calls=metadata_calls,
            original_path_native_calls=differential_calls,incorrect_normalization_controls=bad,total_native_calls=total,
            complete_root_bytes_compared=compared+len(bad)*(224+4096+9024),
            guard_bytes_checked=384*total,groups=dict(groups),signed_metadata_returns=dict(statuses),
            original_path_source_and_compiled_text_retained=True,original_path_object_host_only=True,
            ordinary_input_pages_copied_by_host=True,complete_loaded_text_unchanged=True,
            metadata_results_and_complete_stage_equal_to_independent_models=True,
            stat_lstat_equal_to_original_native_owner=False,
            stat_lstat_equal_to_original_native_owner_outside_declared_upgrades=True,
            original_native_owner_checked_against_unchanged_model_for_every_fixture=True,
            declared_path_semantic_upgrades=upgrades,canonical_state_and_requests_unchanged=True,
            trace=identity(output/'complete-calls.jsonl.gz'))
    except BaseException as error:report['error']=repr(error);raise
    finally:native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','total_native_calls','original_path_native_calls','complete_root_bytes_compared')}))


if __name__=='__main__':main()
