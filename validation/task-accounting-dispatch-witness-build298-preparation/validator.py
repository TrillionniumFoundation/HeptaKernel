#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validation-only six-object dispatch-witness build; no subject calls."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,shutil,struct,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Dispatch-witness validation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_disk_init_boot_stack as stack
import validate_dispatch_receipt_build295 as receipt
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
SCHEMA='heptakernel.validation-dispatch-witness298-native.v1'
EXPORT='native_task_accounting_dispatch_witness_observe'
METADATA_BYTES=7232
BASE_VALIDATOR='tests/validate_dispatch_receipt_build295.py'
BASE_VALIDATOR_ID={'bytes': 42106, 'sha256': '7f86387547855cfd406ce2be5cbd07d236bf8e0b77b86be19763785afe5bd6f0', 'git_blob': 'dc4d7d54b26bdf34c11ef38025def86c9a4d1ed6'}
FREEZE='compatibility/task-accounting-dispatch-witness-build-freeze.json'


ROLES=('witness', 'receipt', 'caller', 'coordinator', 'leaf', 'group')

EXPORTS=('native_task_accounting_dispatch_witness_observe', 'native_task_accounting_dispatch_receipt_init', 'native_task_accounting_dispatch_receipt_capture', 'native_task_accounting_dispatch_receipt_observe', 'native_task_accounting_dispatch_receipt_account', 'native_task_accounting_supplied_interval_init', 'native_task_accounting_supplied_interval_advance', 'native_task_accounting_owned_group_init', 'native_task_accounting_owned_group_apply', 'native_task_accounting_owned_group_collect', 'native_task_accounting_leaf_init', 'native_task_accounting_leaf_apply', 'native_task_accounting_leaf_snapshot', 'native_task_group_accounting_snapshot')

SOURCES={'witness': 'src/task_accounting_dispatch_witness.hepta', 'receipt': 'src/task_accounting_dispatch_receipt.hepta', 'caller': 'src/task_accounting_supplied_interval.hepta', 'coordinator': 'src/task_accounting_owned_group.hepta', 'leaf': 'src/task_accounting_leaf.hepta', 'group': 'src/task_group_accounting.hepta'}

ABIS={'witness': 'compatibility/task-accounting-dispatch-witness-abi.json', 'receipt': 'compatibility/task-accounting-dispatch-receipt-abi.json', 'caller': 'compatibility/task-accounting-supplied-interval-abi.json', 'coordinator': 'compatibility/task-accounting-owned-group-abi.json', 'leaf': 'compatibility/task-accounting-leaf-abi.json', 'group': 'compatibility/task-group-accounting-abi.json'}

ORACLES=('tests/task_accounting_dispatch_witness_oracle.py', 'tests/task_accounting_dispatch_receipt_oracle.py', 'tests/task_accounting_supplied_interval_oracle.py', 'tests/task_accounting_owned_group_oracle.py', 'tests/task_accounting_leaf_oracle.py', 'tests/task_group_accounting_oracle.py')

OBJECT_NAMES={'witness': 'accounting-dispatch-witness', 'receipt': 'accounting-dispatch-receipt', 'caller': 'accounting-supplied-interval', 'coordinator': 'accounting-owned-group', 'leaf': 'accounting-leaf', 'group': 'group-accounting'}

FUNCTIONS={'caller': ('native_task_accounting_supplied_interval_init',
            'native_task_accounting_supplied_interval_advance',
            'si_header_valid',
            'si_init_preflight',
            'si_request_valid',
            'si_owner_valid',
            'si_advance_preflight',
            'si_stage_init',
            'si_stage_advance',
            'si_finish_advance',
            'si_publish_init',
            'si_publish_advance',
            'si_read64',
            'si_write64',
            'si_read_mut64',
            'si_copy',
            'si_all_zero',
            'si_zero'),
 'coordinator': ('native_task_accounting_owned_group_init',
                 'native_task_accounting_owned_group_apply',
                 'native_task_accounting_owned_group_collect',
                 'og_owner_fixed',
                 'og_live_sequence_reserve',
                 'og_read64',
                 'og_write64',
                 'og_read_mut64',
                 'og_copy',
                 'og_all_zero',
                 'og_zero'),
 'leaf': ('native_task_accounting_leaf_init',
          'native_task_accounting_leaf_apply',
          'native_task_accounting_leaf_snapshot',
          'ac_state_valid_mut',
          'ac_state_valid_read',
          'ac_read64',
          'ac_write64',
          'ac_read_mut64'),
 'group': ('native_task_group_accounting_snapshot',
           'ga_leaf_matches',
           'ga_unique_prefix',
           'ga_read64',
           'ga_write64')}

RECORDS={'witness': [['native_task_accounting_dispatch_witness_observe', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_dispatch_receipt_observe', 1, [6, 7, 7], 1, 14, 6, 1, 1]], 'receipt': [['native_task_accounting_dispatch_receipt_init', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_dispatch_receipt_capture', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_dispatch_receipt_observe', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_dispatch_receipt_account', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_supplied_interval_init', 1, [6, 7, 7], 1, 14, 6, 1, 1], ['native_task_accounting_supplied_interval_advance', 1, [6, 7, 7], 1, 14, 6, 2, 1]], 'caller': [['native_task_accounting_supplied_interval_init', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_supplied_interval_advance', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_owned_group_init', 1, [6, 7, 7], 1, 14, 6, 1, 1], ['native_task_accounting_owned_group_apply', 1, [6, 7, 7], 1, 14, 6, 1, 1]], 'coordinator': [['native_task_accounting_owned_group_init', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_owned_group_apply', 2, [6, 7, 7], 1, 14, 6, 0, 1], ['native_task_accounting_owned_group_collect', 2, [6, 6, 7], 1, 14, 6, 0, 1], ['native_task_accounting_leaf_init', 1, [6, 7], 1, 14, 4, 2, 1], ['native_task_accounting_leaf_apply', 1, [6, 7], 1, 14, 4, 2, 1], ['native_task_group_accounting_snapshot', 1, [6, 6, 7], 1, 14, 6, 3, 1]], 'leaf': [['native_task_accounting_leaf_init', 2, [6, 7], 1, 14, 4, 0, 1], ['native_task_accounting_leaf_apply', 2, [6, 7], 1, 14, 4, 0, 1], ['native_task_accounting_leaf_snapshot', 2, [6, 7, 7], 1, 14, 6, 0, 1]], 'group': [['native_task_group_accounting_snapshot', 2, [6, 6, 7], 1, 14, 6, 0, 1]]}

ROLE_EXPORTS={'witness': ('native_task_accounting_dispatch_witness_observe',), 'receipt': ('native_task_accounting_dispatch_receipt_init', 'native_task_accounting_dispatch_receipt_capture', 'native_task_accounting_dispatch_receipt_observe', 'native_task_accounting_dispatch_receipt_account'), 'caller': ('native_task_accounting_supplied_interval_init', 'native_task_accounting_supplied_interval_advance'), 'coordinator': ('native_task_accounting_owned_group_init', 'native_task_accounting_owned_group_apply', 'native_task_accounting_owned_group_collect'), 'leaf': ('native_task_accounting_leaf_init', 'native_task_accounting_leaf_apply', 'native_task_accounting_leaf_snapshot'), 'group': ('native_task_group_accounting_snapshot',)}

ROLE_IMPORTS={'witness': ('native_task_accounting_dispatch_receipt_observe',), 'receipt': ('native_task_accounting_supplied_interval_init', 'native_task_accounting_supplied_interval_advance'), 'caller': ('native_task_accounting_owned_group_init', 'native_task_accounting_owned_group_apply'), 'coordinator': ('native_task_accounting_leaf_init', 'native_task_accounting_leaf_apply', 'native_task_group_accounting_snapshot'), 'leaf': (), 'group': ()}

ROLE_RELOCATION_TARGETS={'witness': ('native_task_accounting_dispatch_receipt_observe',), 'receipt': ('native_task_accounting_supplied_interval_init', 'native_task_accounting_supplied_interval_advance', 'native_task_accounting_supplied_interval_advance'), 'caller': ('native_task_accounting_owned_group_init', 'native_task_accounting_owned_group_apply'), 'coordinator': ('native_task_accounting_leaf_init', 'native_task_accounting_leaf_init', 'native_task_group_accounting_snapshot', 'native_task_group_accounting_snapshot', 'native_task_accounting_leaf_apply', 'native_task_accounting_leaf_apply', 'native_task_group_accounting_snapshot'), 'leaf': (), 'group': ()}

METADATA_BY_ROLE={'witness': 672, 'receipt': 1952, 'caller': 1312, 'coordinator': 1952, 'leaf': 992, 'group': 352}

EXPECTED={'objects': 6, 'records': 22, 'external_relocations': 13, 'exports': 14, 'metadata_bytes': 7232, 'record_counts': [2, 6, 4, 6, 3, 1], 'metadata_by_role': {'witness': 672, 'receipt': 1952, 'caller': 1312, 'coordinator': 1952, 'leaf': 992, 'group': 352}}

PINS={'compatibility/task-accounting-leaf-abi.json': '0f9b9c3b5aaf874fb1a104350fb56b2a7beef4b78c4dd90891e56e731e5cd99b', 'compatibility/task-accounting-owned-group-abi.json': '4a8765178bf59a05d0e9bc0340361a573117b7871b60c0b4d8fbccfa0e90d819', 'compatibility/task-group-accounting-abi.json': '13b9c60d9bbe9ce5cedacaa5688abad4208ce6c9cbe6b6acc219206edb3d56ce', 'docs/native-task-accounting-leaf.md': '4d908346b283413759eaccfa1e091239cfb7a1aaa4b63d7f8c4482de11dca239', 'docs/native-task-accounting-owned-group.md': 'f916090e3dd0c87a10ebeef7376204d6da3866373ee5947b790b28ce35e7d981', 'docs/native-task-group-accounting.md': 'd6677ba1b9f43f1d23a9e55f9e77c2786c22d47b160c02d3de69964c3f57cc86', 'src/task_accounting_leaf.hepta': '8aa6bc85a822640f607ece18affe4f2504374f6545cf4f33891697f020917ba9', 'src/task_accounting_owned_group.hepta': '88f7fbdcce324709b34658d22cdea29404189e05becfe6050fe70f3c86b7c305', 'src/task_group_accounting.hepta': '21c66d159f24e7bb4c200ae3cba0a45960cba6714999daf1204796a96ed0f78b', 'tests/task_accounting_leaf_oracle.py': '91ffcb4a4be29975f8e0ccbee37694567f9aee1ca740fbdd5cbb211dac9cc429', 'tests/task_accounting_owned_group_oracle.py': 'c08f0ac4ae388b5ccdffb3d487d96532477c360c9ad9c5af9acea1ccd5875d8d', 'tests/task_group_accounting_oracle.py': '2ec58b74bcc6c245c1d407e46b9d2a80c757a15652fefa7c80468d282eb5a4bc', 'tools/author_task_accounting_leaf.py': '6ddd71a7fa2de24ba6dd19197e56ebd3161f80942d17ad65d2f01db25bac41ea', 'tools/author_task_accounting_owned_group.py': '86b51d1298e65fba3dff74b59639c69c3941c6087f1f24313fae7292e198ef0c', 'tools/author_task_group_accounting.py': '0756ea3a163a8997ec8c2ce0355e6065c6ca676fb1ec200e29d30ef85ee82874', 'tools/author_task_rusage_values.py': 'ae82a7c5754fdae7a01473811598b603e562af39a88848e8d76454f1fca96ee3', 'tools/check_disk_init_boot_stack.py': 'd9ed221348fb7c0e59f4cd4fe1e4b8bba19c6d4cf6c64d528d7d9c6991b9d4f6', 'src/task_accounting_supplied_interval.hepta': '60b3636f552ec037be96c8c69a0b6f7230b25e407ba4c7c50438d14225eb2af1', 'compatibility/task-accounting-supplied-interval-abi.json': 'f7c984d9cf0dc8b967d9a9b2c873cf82256d1bb6e4fb1654766997953497c246', 'tools/author_task_accounting_supplied_interval.py': '6795d86e4a3c35c33e8565a2f2043b9e3d36fbb7e0dcf72a9fda16e5a18f66a7', 'tests/task_accounting_supplied_interval_oracle.py': 'ba2b37200fb6635475a9605a0ba2b4e4e23c9de7d08dd0f24bce84e3cc150bfc', 'docs/native-task-accounting-supplied-interval.md': '9bc44b0314b9e2c3ac8dfae8456e341df100b89e049a7703c953b19c18dc3561', 'tests/validate_supplied_interval_build245.py': '72a61d27aee11416ac30b03c1129404ef03b2ddb0c41be7df426acf418e74c23', 'tests/validate_dispatch_receipt_build295.py': '7f86387547855cfd406ce2be5cbd07d236bf8e0b77b86be19763785afe5bd6f0', 'compatibility/task-accounting-dispatch-receipt-build-freeze.json': 'dc8ab9eec10337eb948f18c56c7a6250e109e637bedd6d046fc7b2f6c238da45'}

def source_binding():
    baseline=(ROOT/BASE_VALIDATOR).read_bytes()
    assert len(baseline)==BASE_VALIDATOR_ID["bytes"] and sha(baseline)==BASE_VALIDATOR_ID["sha256"]
    assert hashlib.sha1(b"blob "+str(len(baseline)).encode()+b"\0"+baseline).hexdigest()==BASE_VALIDATOR_ID["git_blob"]
    assert Path(receipt.__file__).resolve()==ROOT/BASE_VALIDATOR
    providers=receipt.source_binding()
    assert providers["expected_records"]=={role:RECORDS[role] for role in ROLES if role!="witness"}
    frozen=json.loads((ROOT/FREEZE).read_bytes())
    assert frozen["schema"]=="heptakernel.dispatch-witness297.source-freeze.v1"
    assert frozen["status"]=="SOURCE_REVIEWED_FROZEN"
    assert frozen["protocol_revision"]==1 and frozen["full_linux_acceptance"]=="HOLD"
    def bytes_identity(raw):
        return dict(bytes=len(raw),sha256=sha(raw),
            git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
    pinned=dict(providers["pinned_sources"])
    for name,digest in PINS.items():
        assert sha((ROOT/name).read_bytes())==digest,name
        pinned[name]=identity(ROOT/name)
    for name,row in frozen["files"].items():
        assert not Path(name).is_absolute() and ".." not in Path(name).parts
        assert row==bytes_identity((ROOT/name).read_bytes()),name
        pinned[name]=identity(ROOT/name)
    contract_name="docs/native-task-accounting-dispatch-witness-contract-v1.md"
    required={SOURCES["witness"],ABIS["witness"],"tools/author_task_accounting_dispatch_witness.py",
        "tests/task_accounting_dispatch_witness_oracle.py","docs/native-task-accounting-dispatch-witness.md",contract_name}
    assert required==set(frozen["files"])
    contract_id=bytes_identity((ROOT/contract_name).read_bytes())
    assert contract_id==dict(bytes=14557,sha256="661f054c259fbb13be18c209c51b8d71d17831e2026eeaf4efaa4294cc4b9045",
        git_blob="1024f39749b103f9f934ee0260d78068707c3934")
    witness=json.loads((ROOT/ABIS["witness"]).read_bytes())
    contracts={"witness":witness,**providers["contracts"]}
    assert witness["schema"]=="heptakernel.task-accounting-dispatch-witness-abi.v1"
    assert witness["profile"]=="hepta.hia.program.disjoint.v1"
    assert witness["normative_contract"]==dict(source=contract_name,revision=1,**contract_id)
    for key,path in (("source",SOURCES["witness"]),("author","tools/author_task_accounting_dispatch_witness.py"),
        ("provider_source",SOURCES["receipt"]),("provider_ABI",ABIS["receipt"])):
        assert witness[key+"_identity"]==dict(path=path,**bytes_identity((ROOT/path).read_bytes()))
    roots=witness["root_contract"]
    assert roots["exact_lengths"]==[256,800,2328]
    assert roots["ordinary_complete_allocated_disjoint_stable_exclusive_roots_required"] is True
    assert roots["capsule"]==dict(bytes=256,endianness="little",read_only=True,word_bytes=8)
    assert roots["public"]==dict(bytes=800,header=[0,160],retained_request=[160,320],committed_owner=[320,800],direct_adapter_stores=0)
    assert roots["work"]==dict(bytes=2328,all_private=True,projection_stage=[0,112],provider_work=[112,2328])
    assert witness["status_u64"]==dict(ACCEPTED=0,INVALID=(1<<64)-22,STALE=(1<<64)-11,INCOMPLETE=(1<<64)-115)
    assert (witness["stack"]["fixed_stack_bytes"],witness["stack"]["minimum_capacity_multiple"],
        witness["stack"]["additional_reserve_bytes"])==(65536,3,4096)
    assert witness["borrows"]==dict(all_loans_ended_before_return=True,all_offsets_and_lengths_literal_usize=True,
        preflight_public_read=[0,800],projection_work_mut=[0,112],provider_called_directly_by_thin_export=True,
        provider_stage_read=[0,112],provider_tail_mut=[112,2328],stage_mut_loan_ended_before_provider_views=True)
    assert witness["projection112"]==[dict(word=i,byte=i*8,value=v) for i,v in enumerate(
        [1,"W4","W5","W6","W7","W8","W9",0,"W15","W23","W21","W24","W25","W27"])]
    assert [row["step"] for row in witness["local_priority"]]==list(range(1,10))
    assert [row["failure"] for row in witness["local_priority"]]==[
        "INVALID","INVALID","INCOMPLETE","INVALID","INVALID","INVALID","STALE","INVALID","PROPAGATE_FULL_U64"]
    domain=witness["successful_scheduler_subdomain"]
    assert domain["reason"]==0 and domain["count_domain"]==[3,32] and domain["prior_less_than"]==(1<<64)-32
    assert domain["STAY"]==dict(after_owner="prior",raw=64,ready_bits=0,ready_generation_less_than=(1<<32)-1,selected="departure")
    assert domain["SWITCH"]==dict(after_owner="((prior & ~31)+32)|selected",raw=0,ready_bits="1<<selected",
        ready_generation_less_than=(1<<32)-2,selected_differs_from_departure=True)
    for key in ("current_O6_member_not_compared_to_old_departure","retained_request_not_current_member_is_the_old_event_basis",
        "retained_ordinal_MAX_may_replay_or_enrich","full_provider_public_canonical_not_reimplemented"):
        assert witness[key] is True,key
    for key in ("ordinal_or_event_token_incremented_by_adapter","account_called","trusted_producer_implemented",
        "clock_or_identity_issuer_implemented","compiler_policy_changed","user_memory_access"):
        assert witness[key] is False,key
    assert witness["full_linux_acceptance"]=="HOLD"
    raw=(ROOT/SOURCES["witness"]).read_bytes()
    assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert raw.endswith(b"end\n") and not raw.endswith(b"\n\n")
    names=tuple(n.decode() for n in re.findall(rb"^fn ([A-Za-z_][A-Za-z0-9_]*)",raw,re.M))
    assert names==tuple(frozen["function_names"])==tuple(witness["source_function_names"])
    assert len(names)==len(set(names))==22
    assert re.findall(rb"^exports\(([^\n]*)\)",raw,re.M)==[",".join(ROLE_EXPORTS["witness"]).encode()]
    assert tuple(n.decode() for n in re.findall(rb"^import ([A-Za-z_][A-Za-z0-9_]*)",raw,re.M))==ROLE_IMPORTS["witness"]
    attributes=re.findall(rb"^  [^\r\n]+ = call\([^\r\n]*\) (\{[^\r\n]*\})$",raw,re.M)
    assert len(attributes)==sum(b" = call(" in line for line in raw.splitlines())
    actual_calls=[json.loads(attrs)["function"] for attrs in attributes]
    assert set(actual_calls).issubset(set(names)|set(ROLE_IMPORTS["witness"]))
    assert tuple(n for n in actual_calls if n in ROLE_IMPORTS["witness"])==ROLE_RELOCATION_TARGETS["witness"]
    assert len(witness["exports"])==len(witness["imports"])==1
    row=witness["exports"][0]
    assert row["symbol"]==EXPORT and row["return_type"]=="u64"
    assert [p["type"] for p in row["parameters"]]==["readbuf","mutbuf","mutbuf"]
    assert [p["bytes"] for p in row["parameters"]]==[256,800,2328]
    assert row["effects"]==["read","write","trap"] and row["register_words"]==6
    row=witness["imports"][0];symbol=ROLE_IMPORTS["witness"][0]
    provider=next(p for p in contracts["receipt"]["exports"] if p["symbol"]==symbol)
    assert row["symbol"]==symbol and row["parameters"]==[p["type"] for p in provider["parameters"]]
    assert row["return_type"]==provider["return_type"]=="u64"
    assert row["effects"]==provider["effects"]==["read","write","trap"]
    assert row["argument_bytes"]==[112,800,2216]==[p["bytes"] for p in provider["parameters"]]
    assert row["normal_success"]==0 and row["source_calls"]==actual_calls.count(symbol)==1
    codes={"readbuf":6,"mutbuf":7};counts=Counter(actual_calls);expected=[]
    for kind,key in ((2,"exports"),(1,"imports")):
        for row in witness[key]:
            params=[p["type"] if isinstance(p,dict) else p for p in row["parameters"]]
            expected.append([row["symbol"],kind,[codes[p] for p in params],1,14,2*len(params),
                counts[row["symbol"]] if kind==1 else 0,1])
    assert expected==RECORDS["witness"]
    assert METADATA_BYTES==EXPECTED["metadata_bytes"]==sum(METADATA_BY_ROLE.values())==7232
    policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    return dict(pinned_sources=pinned,contracts=contracts,providers=providers,expected=EXPECTED,
        expected_records=RECORDS,expected_relocation_targets={role:list(targets) for role,targets in ROLE_RELOCATION_TARGETS.items()},
        stack_policy=identity(stack.POLICY),explicit_link_order=list(ROLES),
        unchanged_receipt_validator=identity(ROOT/BASE_VALIDATOR),source_freeze=identity(ROOT/FREEZE),
        validation_tool_not_production_builder=True,provider_sources_unchanged=True,frozen_qualification_fields_are_historical=True,
        scope="Ordinary witness projection into fixed receipt observe. No subject, real scheduler/EOI, clock, identity, producer or syscall qualification")

def inspect_object(role,row):
    assert role in ROLES
    raw=Path(row["path"]).read_bytes();assert sha(raw)==row["object_sha256"]
    assert raw[:6]==b"\x7fELF\x02\x01"and struct.unpack_from("<HHI",raw,16)==(1,62,1)
    parsed=elf(raw);text=parsed["sections"][".text"]
    assert (text["size"],sha(text["data"]))==(row["text_bytes"],row["text_sha256"])
    exports={name:symbol for name,symbol in parsed["symbols"].items()
        if symbol["info"]==18 and symbol["section"]==text["index"]}
    assert set(exports)==set(ROLE_EXPORTS[role])
    spans=[]
    for symbol in exports.values():
        lo,hi=symbol["value"],symbol["value"]+symbol["size"]
        assert 0<=lo<hi<=text["size"];spans.append((lo,hi))
    spans.sort();assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    undefined={name:v for name,v in parsed["symbols"].items()if name and v["section"]==0}
    assert set(undefined)==set(ROLE_IMPORTS[role])
    assert all(v["info"]==18 for v in undefined.values())
    records=abi_records(Path(row["path"]));assert records==row["abi"]
    assert [[v["name"],v["kind"],v["parameters"],v["result"],v["effects"],
        v["register_words"],v["calls"],v["contract"]]for v in records]==RECORDS[role]
    metadata=parsed["sections"][".hia.abi"]
    assert (metadata["type"],metadata["flags"],metadata["alignment"],metadata["size"])==(1,0,8,METADATA_BY_ROLE[role])
    assert metadata["data"][:8]==b"HIALVW01"
    assert struct.unpack_from("<3Q",metadata["data"],8)==(1,len(records),320)
    relocation=parsed["sections"].get(".rela.text",dict(size=0,data=b""))
    assert relocation["size"]==24*len(ROLE_RELOCATION_TARGETS[role])
    assert all(not section["size"]or name==".rela.text"
        for name,section in parsed["sections"].items()if section["type"]in (4,9))
    targets=[];offsets=[]
    for at in range(0,relocation["size"],24):
        offset,info,addend=struct.unpack_from("<QQq",relocation["data"],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=text["size"]
        assert text["data"][offset-1]==0xe8 and text["data"][offset:offset+4]==bytes(4)
        target=parsed["records"][info>>32]
        assert target["name"]in ROLE_IMPORTS[role]and target["section"]==0 and target["info"]==18
        targets.append(target["name"]);offsets.append(offset)
    assert Counter(targets)==Counter(ROLE_RELOCATION_TARGETS[role])
    assert len(set(offsets))==len(offsets)
    assert all(a+4<=b for a,b in zip(sorted(offsets),sorted(offsets)[1:]))
    return raw,parsed,exports,records

def text_bindings(rows,library):
    """Full six object texts; only the thirteen declared rel32 slots may differ."""
    assert set(rows)==set(ROLES)
    inspected={role:inspect_object(role,rows[role])for role in ROLES}
    final=elf(Path(library).read_bytes());whole=final["sections"][".text"]
    results={};intervals=[];metadata=[];all_exports=set()
    for role in ROLES:
        raw,parsed,exports,records=inspected[role];section=parsed["sections"][".text"]
        bases={final["symbols"][name]["value"]-symbol["value"]for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop()
        assert whole["address"]<=base<base+section["size"]<=whole["address"]+whole["size"]
        expected=bytearray(section["data"]);calls=[]
        relocation=parsed["sections"].get(".rela.text",dict(size=0,data=b""))
        for at in range(0,relocation["size"],24):
            offset,info,addend=struct.unpack_from("<QQq",relocation["data"],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8
            assert expected[offset:offset+4]==bytes(4)
            target=parsed["records"][info>>32]["name"];assert target in ROLE_IMPORTS[role]
            destination=final["symbols"][target]["value"]
            displacement=destination+addend-base-offset;assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into("<i",expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
        assert Counter(row["target"]for row in calls)==Counter(ROLE_RELOCATION_TARGETS[role])
        start=base-whole["address"]
        assert whole["data"][start:start+len(expected)]==expected
        assert not all_exports.intersection(exports);all_exports.update(exports)
        for name,symbol in exports.items():
            linked=final["symbols"][name]
            assert linked["info"]==18 and linked["size"]==symbol["size"]
        intervals.append((base,base+len(expected)));metadata.append(parsed["sections"][".hia.abi"]["data"])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section["data"]),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final["symbols"][name]["value"],object_offset=symbol["value"],
                bytes=symbol["size"])for name,symbol in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0]for a,b in zip(intervals,intervals[1:]))
    assert all_exports==set(EXPORTS)and len(all_exports)==14
    assert {name for name,row in final["symbols"].items()if row["info"]==18 and row["section"]==whole["index"]}==set(EXPORTS)
    assert not {name for name,row in final["symbols"].items()if name and row["section"]==0}
    assert ".rela.dyn"not in final["sections"]and ".rela.plt"not in final["sections"]
    section=final["sections"][".hia.abi"]
    assert (section["type"],section["flags"],section["alignment"],section["size"])==(1,0,8,7232)
    assert section["data"]==b"".join(metadata)
    assert [len(inspected[role][3])for role in ROLES]==[2,6,4,6,3,1]
    assert sum(len(row["relocations"])for row in results.values())==13
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_provider_texts_preserved=True,
        all_fourteen_exports_preserved=True,only_thirteen_declared_rel32_changed=True,
        linked_complete_text=dict(address=whole["address"],bytes=whole["size"],sha256=sha(whole["data"])),
        metadata=dict(bytes=7232,sha256=sha(section["data"]),alignment=8,
            explicit_link_order=list(ROLES),record_counts=[2,6,4,6,3,1],
            complete_original_sections_concatenated=True,extra_padding_bytes=0),
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def write_json(path,value):
    path=Path(path);raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary=path.with_name(path.name+".writing")
    with temporary.open("wb")as stream:
        stream.write(raw);stream.flush()
        import os
        os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes()==raw

def save_inputs(output):
    output=Path(output)
    rows={str(path.relative_to(ROOT)):identity(path)for path in source_paths()}
    for name,row in rows.items():
        raw=(ROOT/name).read_bytes();assert len(raw)==row["bytes"]and sha(raw)==row["sha256"]
        path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    return rows

def tools_binding():
    rows={"python":identity(Path(sys.executable))}
    for name in ("ld","nm","objdump"):
        path=shutil.which(name);assert path,name
        rows[name]=identity(path)
    return rows

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed["sections"][".text"];symbols={name:row["value"]for name,row in parsed["symbols"].items()}
    decoder=Path(shutil.which("objdump")or "").resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    instructions=stack.decode(section["data"],section["address"],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
        assert hasattr(analyzer,"arithmetic_trap_sites"),"Reviewed exact-arithmetic stack analyzer required"
        bound=analyzer.function(symbols[name]);assert bound["return_sites"]>0 and not analyzer.handoff_sites
        complete=bound["bytes"]+8;required=3*complete+4096;assert required<=65536
        measured[name]=dict(export_stack_bytes=bound["bytes"],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound["chain"],
            explicit_trap_sites=sorted(analyzer.trap_sites),possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites))
    worst=max(EXPORTS,key=lambda name:measured[name]["required_stack_bytes"])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
                exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]["required_stack_bytes"],
                fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                complete_export_graphs_analyzed=True,standalone_only=True,divide_exception_freedom_proved=False,
                actual_syscall_stack_proved=False,full_runtime_stack_proof_required=True)

def artifact_files(output):
    output=Path(output)
    return {str(path.relative_to(output)):identity(path)for path in sorted(output.rglob("*"))
            if path.is_file()and path!=output/"report.json"and not path.is_relative_to(output/"inputs")}

def source_paths():
    """Recompute complete source closure; fixed freeze never replaces discovery."""
    frozen=json.loads((ROOT/FREEZE).read_bytes())
    paths={ROOT/name for name in PINS}|{ROOT/name for name in frozen["files"]}
    paths.update(receipt.source_paths())
    paths.update((Path(__file__).resolve(),ROOT/FREEZE))
    paths.update(disjoint.input_paths());paths.update(linking.prelink_input_paths());paths.update(stack.source_paths())
    pending=[path for path in paths if path.suffix==".py"];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        seen.add(path)
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
        tree=ast.parse(path.read_bytes(),filename=str(path));names=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:names.add(node.module.split(".")[0])
        for name in names:
            for directory in (ROOT,ROOT/"tests",ROOT/"tools"):
                candidate=directory/(name+".py")
                if candidate.is_file():
                    assert candidate.resolve().is_relative_to(ROOT) and not candidate.is_symlink()
                    paths.add(candidate);pending.append(candidate)
    for path in paths:assert path.is_file() and path.resolve().is_relative_to(ROOT) and not path.is_symlink()
    return sorted({path.resolve() for path in paths})

def verify_inputs(output,rows):
    assert set(rows)=={str(path.relative_to(ROOT))for path in source_paths()}
    reparse={str(Path(__file__).resolve().relative_to(ROOT)),BASE_VALIDATOR,receipt.BASE_VALIDATOR,*ORACLES}
    ast_rows={}
    for name,row in rows.items():
        assert identity(ROOT/name)==row
        saved=(Path(output)/"inputs"/name).read_bytes();current=(ROOT/name).read_bytes()
        assert current==saved and len(saved)==row["bytes"]and sha(saved)==row["sha256"]
        if name in reparse:
            tree=ast.parse(current,filename=str(ROOT/name))
            ast_rows[name]=sha(ast.dump(tree,include_attributes=False).encode())
    assert set(ast_rows)==reparse
    return dict(current_source_count=len(rows),fresh_critical_ASTs=ast_rows,current_and_saved_bytes_equal=True)

def compile_source(output,compiler,source,*,name):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    assert type(source)is bytes and name in OBJECT_NAMES.values()
    return linking.strict.compile_twice(Path(compiler).resolve(),output,name,source)

def scope():
    return dict(subject_entry_calls=0,direct_provider_entry_calls=0,host_entries=0,
        real_task_accounting_sampled=False,actual_group_membership_acquired=False,actual_kernel_accounting_events=False,
        actual_cputime_accounting_calls=0,actual_clock_or_identity_issuer_calls=0,
        actual_dead_task_reap_or_parent_transfer=False,
        actual_getrusage_calls=0,actual_wait4_calls=0,user_memory_access=False,
        fault_behavior_qualified=False,host_runtime_qualified=False,syscall_complete=False,
        full_linux_acceptance="HOLD")

def verify_gate(graph,gate_files,rows,output,core):
    ordered=[rows[role]for role in ROLES];output=Path(output)
    assert graph["object_paths"]==[row["path"]for row in ordered]
    assert graph["object_sha256"]==[row["object_sha256"]for row in ordered]
    gate=graph["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(6,22,13,24,0)
    assert gate["profile"]=="heptakernel.hia-view-prelink24.v1"
    assert gate["admitted_object_sha256"]==graph["object_sha256"]
    assert sorted(gate["order"])==[0,1,2,3,4,5] and gate["selected_by_object_count"]is True
    assert gate["immutable_link_inputs"]is gate["complete_readonly_input_unchanged"]is True
    assert gate["linux_memfd_seals"]==15 and gate["output_bytes"]==256
    assert set(gate_files)=={"bundle.bin","gate-output.bin","gate-workspace.bin"}
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=gate_files[name]
        assert identity(output/"admission"/name)==row and row["sha256"]==gate[field]
    answer=Path(gate_files["gate-output.bin"]["path"]).read_bytes()
    assert answer[:8]==b"HIALVO01"and struct.unpack_from("<3Q",answer,8)==(6,22,13)
    assert list(struct.unpack_from("<6Q",answer,32))==gate["order"]and answer[80:]==bytes(176)
    payloads=[Path(row["path"]).read_bytes()for row in ordered]
    assert (output/"admission/bundle.bin").read_bytes()==linking.bundle(payloads)
    lock_path=ROOT/"compatibility/hia-view-prelink24-lock.json"
    lock=json.loads(lock_path.read_bytes());tool=gate["native_gate"]
    gate_object=(output/"admission/gate.o").read_bytes();gate_text=elf(gate_object)["sections"][".text"]["data"]
    assert (output/"admission/gate.stdout").read_bytes()==gate_object
    assert (output/"admission/gate.stderr").read_bytes()==b""
    assert (output/"admission/gate.hepta").read_bytes()==(ROOT/lock["source"]).read_bytes()
    assert tool["compiler_sha256"]==lock["compiler_sha256"]==core["sha256"]
    assert tool["source_sha256"]==lock["source_sha256"]==sha((output/"admission/gate.hepta").read_bytes())
    assert tool["object_sha256"]==lock["object_sha256"]==sha(gate_object)
    assert tool["loaded_complete_text_sha256"]==lock["text_sha256"]==sha(gate_text)
    assert elf((output/"admission/gate.so").read_bytes())["sections"][".text"]["data"]==gate_text
    assert tool["loaded_complete_text_unchanged"]is tool["original_16_object_gate_and_locks_unchanged"]is True
    assert tool["undefined_symbols"]==[]and tool["lock_sha256"]==sha(lock_path.read_bytes())
    assert tool["profile"]==lock["profile"]==gate["profile"]
    assert (tool["object_capacity"],tool["abi_record_capacity"],tool["output_bytes"],tool["workspace_bytes"])==(24,1024,256,65536)
    assert len((output/"admission/gate-workspace.bin").read_bytes())==65536
    linked=graph["linked"]
    assert Path(linked["path"])==output/"admission/linked"/(EXPORT+".so")
    assert linked["admitted_objects_match_linked_objects"]is linked["complete_loaded_text_unchanged"]is True
    assert linked["ctypes_result_bits"]==64 and linked["undefined_symbols"]==[]and linked["native_observations"]==[]
    assert [row["object_sha256"]for row in linked["bindings"]]==graph["object_sha256"]
    return gate

def build(output,*,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="FAIL",output=str(output),
        completed_component_source_pairs=0,completed_component_compiles=0,
        compiler_invocation_total=None,completed_roles=[],
        unfinished_compile_attempts="Original attempt files retained; completed pairs are not total compile attempts",
        **scope())
    try:
        binding=source_binding();inputs=save_inputs(output);checked=verify_inputs(output,inputs)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        qualification=disjoint.validate_compiler(directory);tools=tools_binding()
        result.update(binding=binding,source_inputs=inputs,source_check=checked,tools=tools,
            compilers=dict(core=identity(core),disjoint=identity(directory/"compiler-rebuilt-2")),
            compiler_qualification=qualification,object_rows={})
        objects=output/"objects";objects.mkdir()
        for role in ROLES:
            row=compile_source(objects,directory/"compiler-rebuilt-2",(ROOT/SOURCES[role]).read_bytes(),name=OBJECT_NAMES[role])
            result["object_rows"][role]=row
            result["completed_roles"].append(role)
            result["completed_component_source_pairs"]+=1
            result["completed_component_compiles"]+=2
            inspect_object(role,row)
        ordered=[result["object_rows"][role]for role in ROLES]
        admission=output/"admission";admission.mkdir()
        graph=linking.admit_and_link(core,admission,[Path(row["path"])for row in ordered],exported=EXPORT,
            expected_object_sha256=[row["object_sha256"]for row in ordered])
        result.update(status="COMPILED",
            graph=dict(object_paths=[row["path"]for row in ordered],
                object_sha256=[row["object_sha256"]for row in ordered],**graph),
            object_count=len(ordered),record_count=sum(len(row["abi"])for row in ordered),
            external_relocations=graph["prelink"]["relocations"],
            export_count=sum(len(ROLE_EXPORTS[role])for role in ROLES),
            metadata_bytes=sum(elf(Path(row["path"]).read_bytes())["sections"][".hia.abi"]["size"]for row in ordered),
            shared_library=identity(graph["linked"]["path"]),
            compile_files={p.name:identity(p)for p in sorted(objects.iterdir())if p.is_file()},
            gate_files={name:identity(admission/name)for name in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
            native_text_binding=text_bindings(result["object_rows"],graph["linked"]["path"]),
            stack=measure_stack(graph["linked"]["path"]),native_admission_gate_executed=True,
            tool_compile_receipts=dict(prelink_gate=graph["prelink"]["native_gate"]),
            all_artifacts=artifact_files(output))
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        try:write_json(output/"report.json",result)
        except BaseException as save_error:
            if hasattr(error,"add_note"):error.add_note("Failure report save failed: "+repr(save_error))
        raise
    write_json(output/"report.json",result);return result

def verify(result):
    assert result["schema"]==SCHEMA and result["status"]=="COMPILED"
    assert result["binding"]==source_binding()
    assert result["source_check"]==verify_inputs(result["output"],result["source_inputs"])
    assert result["tools"]==tools_binding()
    assert set(result["compilers"])=={"core","disjoint"}
    for row in result["compilers"].values():assert identity(row["path"])==row
    assert result["compilers"]["core"]["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    assert result["compiler_qualification"]==disjoint.validate_compiler(Path(result["compilers"]["disjoint"]["path"]).parent)
    output=Path(result["output"]);assert output==output.resolve()
    rows=result["object_rows"];assert set(rows)==set(ROLES)
    expected_names=set()
    for role in ROLES:
        row=rows[role];path=Path(row["path"]);raw=path.read_bytes();inspect_object(role,row)
        assert path==output/"objects"/(OBJECT_NAMES[role]+".o")
        source=(ROOT/SOURCES[role]).read_bytes()
        assert row["source_sha256"]==sha(source)and path.with_suffix(".hepta").read_bytes()==source
        assert row["compiler_sha256"]==result["compilers"]["disjoint"]["sha256"]and row["empty_PATH_identical_compiles"]==2
        for index in range(2):
            assert path.with_name(path.stem+f".compile-{index}.stdout").read_bytes()==raw
            assert path.with_name(path.stem+f".compile-{index}.stderr").read_bytes()==b""
        expected_names.update({path.name,path.with_suffix(".hepta").name})
        expected_names.update(path.stem+f".compile-{index}.{suffix}"for index in range(2)for suffix in ("stdout","stderr"))
    assert set(result["compile_files"])=={p.name for p in (output/"objects").iterdir()if p.is_file()}==expected_names
    for name,row in result["compile_files"].items():assert identity(output/"objects"/name)==row
    graph=result["graph"];gate=verify_gate(graph,result["gate_files"],rows,output,result["compilers"]["core"])
    assert result["shared_library"]==identity(graph["linked"]["path"])
    assert result["shared_library"]["sha256"]==graph["linked"]["shared_sha256"]
    assert result["native_text_binding"]==text_bindings(rows,graph["linked"]["path"])
    assert result["stack"]==measure_stack(graph["linked"]["path"])
    assert (result["object_count"],result["record_count"],result["external_relocations"],
        result["export_count"],result["metadata_bytes"])==(6,22,13,14,7232)
    assert result["native_admission_gate_executed"]is True
    assert (result["completed_component_source_pairs"],result["completed_component_compiles"])==(6,12)
    assert result["completed_roles"]==list(ROLES)and result["compiler_invocation_total"]is None
    assert result["tool_compile_receipts"]==dict(prelink_gate=gate["native_gate"])
    assert result["all_artifacts"]==artifact_files(output)
    for key,value in scope().items():assert result[key]==value
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path);parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--output",type=Path);parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is None and args.core_compiler is None and args.disjoint_compiler_dir is None
        original_identity=identity(args.verify_only);original=args.verify_only.read_bytes()
        result=verify(json.loads(original))
        assert args.verify_only.read_bytes()==original and identity(args.verify_only)==original_identity
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status="NATIVE_REPORT_VERIFIED"if args.verify_only else result["status"],
        objects=result["object_count"],records=result["record_count"],exports=result["export_count"],
        relocations=result["external_relocations"],metadata_bytes=result["metadata_bytes"],
        required_stack_bytes=result["stack"]["required_stack_bytes"],host_runtime_qualified=False,
        subject_entry_calls=0,direct_provider_entry_calls=0),sort_keys=True))

if __name__=="__main__":main()
