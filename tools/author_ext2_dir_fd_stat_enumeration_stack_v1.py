#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Split ordinary enumeration frames without changing its transaction protocol."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/ext2_dir_fd_stat_enumeration_stack_v1.hepta"
TARGET=SOURCE
ABI=ROOT/"compatibility/native-ext2-dir-fd-stat-enumeration-stack-v1-abi.json"
ORIGINAL_SOURCE="src/ext2_dir_owned_enumeration.hepta"
ORIGINAL_AUTHOR="tools/author_ext2_dir_owned_enumeration.py"
ORIGINAL_ABI="compatibility/native-ext2-dir-owned-enumeration-abi.json"
EXPORTS=["native_ext2_dir_owned_probe","native_ext2_dir_owned_replay"]
IMPORTS=["native_ext2_dir_fd_dispatch"]
PINS={
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/native-ext2-dir-emit-batch-abi.json": {
    "bytes": 3901,
    "sha256": "664fa817b0e3f4c864a5f112c2aec06e6cacd735e2cdcc8c03dd357a8a4ee981",
    "git_blob": "4b3c145e34954312131359b772433a5a53a8e470"
  },
  "compatibility/native-ext2-dir-fd-owner-abi.json": {
    "bytes": 9167,
    "sha256": "19fffe5e48a76ff4f4ba96546157d4f8003a2723a277d6275bb6b1f9fd9f7e2b",
    "git_blob": "134c7cadae56a7bcec69e5b902274484ff82bc33"
  },
  "compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json": {
    "bytes": 15719,
    "sha256": "152baa3bcaa130ebd311c3150cc54a01141b6a5e22e04fcdcf031fb4f26be3c0",
    "git_blob": "133a558cee4d0b426d96cd04dd106d16b4504ca8"
  },
  "compatibility/native-ext2-dir-owned-enumeration-abi.json": {
    "bytes": 5123,
    "sha256": "bc8bf76e4529d5fe12da1dcb275e863c72615105034b271a74ecbe2ee891b49f",
    "git_blob": "e714932d693a2b675609419c81a4a9bb05a3683b"
  },
  "compatibility/native-ext2-dir-snapshot-abi.json": {
    "bytes": 4586,
    "sha256": "b9b751e0dd3869c44e866497f4d53dbdc0552c5b663116ff589499ef7bea8f90",
    "git_blob": "22854274bf1310ea7f11cca9c05ae9ac192cb7aa"
  },
  "compatibility/native-linux-dirent64-batch-abi.json": {
    "bytes": 4166,
    "sha256": "772a0f65c8f177360acc226bb23b85df94015d5f4fc3b26ee5ce7ba951eaa1c2",
    "git_blob": "1ad6b02a70bd3a158856ff5f3f6178e29e1fb677"
  },
  "src/ext2_dir_emit_batch.hepta": {
    "bytes": 13463,
    "sha256": "07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c",
    "git_blob": "05dd93deb65db593b0135cf53e41dc2eb0f28ba3"
  },
  "src/ext2_dir_fd_owner.hepta": {
    "bytes": 189105,
    "sha256": "28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700",
    "git_blob": "2ed22516b3f8849072ba74893c28f855cdb639d8"
  },
  "src/ext2_dir_fd_stat_owner_v1.hepta": {
    "bytes": 218788,
    "sha256": "3dabfe16902d1d147d492ae5c05cd697fbd3c89892543a3e7e31c87c9301036b",
    "git_blob": "968c6d28b15852cf169bfad3a0497854e354d4dd"
  },
  "src/ext2_dir_owned_enumeration.hepta": {
    "bytes": 50207,
    "sha256": "30c2f724937f143ae3c7789ececf4f82763defa627fb83f53287658c7cff92dc",
    "git_blob": "a5bb22be2310a363124f940d67e2e9bdf83d51ce"
  },
  "tools/author_ext2_dir_owned_enumeration.py": {
    "bytes": 29729,
    "sha256": "92e44628d103c8973a2d3cce8433e2c1ed154a180a4fd61d075765a4b14b04d4",
    "git_blob": "0821945acac4d485d28395c5a8dd3a7131d4264b"
  }
}
HELPERS=("doe_shape","doe_protocol","doe_lookup","doe_ofd","doe_authority","doe_provider",
 "doe_fatal","doe_first_live","doe_name","doe_candidate","doe_prefix","doe_read","doe_write",
 "doe_zero","doe_reset_protocol","doe_save_request","doe_request_same","doe_backup","doe_restore")
CAPTURE_FIELDS={"doe_saved_replay_cursor_v1":18880,
                "doe_saved_completed_v1":18864,"doe_saved_raw_count_v1":18944}
PRIVATE=("doe_probe_prepare_v1","doe_probe_finish_v1","doe_replay_prepare_v1",
         "doe_replay_observe_v1","doe_replay_finish_v1",*CAPTURE_FIELDS)

PROBE_OUTER=b'''fn native_ext2_dir_owned_probe(start_image:readbuf,start_owner:mutbuf,start_system:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_image:readbuf,start_owner:mutbuf,start_system:mutbuf)
  outer_status:u64 = call(start_image,start_owner,start_system) {"function":"doe_probe_prepare_v1"}
  outer_zero:u64 = const() {"value":0}
  outer_ok:bool = compare.eq(outer_status,outer_zero)
  branch outer_ok prepared(start_image,start_owner,start_system) refused(outer_status)
block prepared(prepared_image:readbuf,prepared_owner:mutbuf,prepared_system:mutbuf)
  outer_index_at:u64 = const() {"value":18840}
  outer_width:u64 = const() {"value":8}
  outer_index:u64 = call(prepared_owner,outer_index_at,outer_width) {"function":"doe_read"}
  outer_result:u64 = call(prepared_image,prepared_owner,prepared_system) {"function":"doe_provider"}
  outer_finished:u64 = call(prepared_owner,prepared_system,outer_index,outer_result) {"function":"doe_probe_finish_v1"}
  ret(outer_finished)
block refused(refused_status:u64)
  ret(refused_status)
end
'''
REPLAY_OUTER=b'''fn native_ext2_dir_owned_replay(start_image:readbuf,start_owner:mutbuf,start_system:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(start_image:readbuf,start_owner:mutbuf,start_system:mutbuf)
  outer_status:u64 = call(start_image,start_owner,start_system) {"function":"doe_replay_prepare_v1"}
  outer_zero:u64 = const() {"value":0}
  outer_ok:bool = compare.eq(outer_status,outer_zero)
  branch outer_ok prepared(start_image,start_owner,start_system) refused(outer_status)
block prepared(prepared_image:readbuf,prepared_owner:mutbuf,prepared_system:mutbuf)
  outer_cursor:u64 = call(prepared_owner) {"function":"doe_saved_replay_cursor_v1"}
  outer_completed:u64 = call(prepared_owner) {"function":"doe_saved_completed_v1"}
  outer_original_count:u64 = call(prepared_owner) {"function":"doe_saved_raw_count_v1"}
  outer_result:u64 = call(prepared_image,prepared_owner,prepared_system) {"function":"doe_provider"}
  outer_observed:u64 = call(prepared_owner,outer_cursor,outer_completed,outer_original_count,outer_result) {"function":"doe_replay_observe_v1"}
  outer_observed_ok:bool = compare.le(outer_observed,outer_completed)
  branch outer_observed_ok commit(prepared_owner,prepared_system,outer_cursor,outer_completed) refused(outer_observed)
block commit(commit_owner:mutbuf,commit_system:mutbuf,commit_cursor:u64,commit_completed:u64)
  outer_finished:u64 = call(commit_owner,commit_system,commit_cursor,commit_completed) {"function":"doe_replay_finish_v1"}
  ret(outer_finished)
block refused(refused_status:u64)
  ret(refused_status)
end
'''
PREPARED=b'  prepared_zero:u64 = const() {"value":0}\n  ret(prepared_zero)\n'
OBSERVED=b'block provider_checked()\n  checked_zero:u64 = const() {"value":0}\n  ret(checked_zero)\n'
PROBE_CALL=b'  v57:u64 = call(admit_image,admit_owner,admit_system) {"function":"doe_provider"}\n'
REPLAY_CALL=b'  v104:u64 = call(replay_image,replay_owner,replay_system) {"function":"doe_provider"}\n'
OBSERVE_EDITS=(
 (b'observed(replay_owner,replay_system,replay_cursor,v87,v104,v111)',
  b'observed(replay_owner,replay_cursor,v87,v104,v111)'),
 (b'block observed(observed_owner:mutbuf,observed_system:mutbuf,observed_cursor:u64,observed_completed:u64,observed_result:u64,observed_actual_cursor:u64)',
  b'block observed(observed_owner:mutbuf,observed_cursor:u64,observed_completed:u64,observed_result:u64,observed_actual_cursor:u64)'),
 (b'branch v123 committed(observed_owner,observed_system,observed_cursor,observed_completed) fatal_result(observed_owner)',
  b'branch v123 provider_checked() fatal_result(observed_owner)'))

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def identity(raw):
    return dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))

def pin_inputs(root):
    rows={}
    for name,row in PINS.items():
        raw=(root/name).read_bytes()
        if identity(raw)!=row:raise ValueError("Pinned original changed: "+name)
        rows[name]=row
    return rows

def functions(raw):
    matches=list(re.finditer(rb"^fn ([A-Za-z0-9_]+)\(",raw,re.M))
    if not matches:raise ValueError("Missing functions")
    result={}
    for index,match in enumerate(matches):
        name=match[1].decode()
        if name in result:raise ValueError("Duplicate function: "+name)
        body=raw[match.start():matches[index+1].start() if index+1<len(matches) else len(raw)]
        if not body.endswith(b"end\n"):raise ValueError("Incomplete function: "+name)
        result[name]=body
    return raw[:matches[0].start()],result

def header(name,fields,entry):
    text="fn "+name+"("+fields+") -> (u64) effects(read,write,trap) entry("+entry+")\n"
    text+="block "+entry+"("+fields+")\n"
    return text.encode()

PROBE_FINISH_HEADER=header(PRIVATE[1],"admit_owner:mutbuf,admit_system:mutbuf,v21:u64,v57:u64","admit")
OBSERVE_HEADER=header(PRIVATE[3],"replay_owner:mutbuf,replay_cursor:u64,v87:u64,v90:u64,v104:u64","replay")
REPLAY_FINISH_FIELDS="committed_owner:mutbuf,committed_system:mutbuf,committed_cursor:u64,committed_completed:u64"
REPLAY_FINISH_HEADER=header(PRIVATE[4],REPLAY_FINISH_FIELDS,"committed")
COMMITTED_BLOCK=("block committed("+REPLAY_FINISH_FIELDS+")\n").encode()

def replace_once(raw,before,after):
    if raw.count(before)!=1:raise ValueError("Expected one exact transformation anchor")
    return raw.replace(before,after,1)

def split_once(raw,marker):
    if raw.count(marker)!=1:raise ValueError("Expected one exact split anchor")
    return raw.split(marker,1)

def unwrap(raw,prefix,suffix=b"end\n"):
    if not raw.startswith(prefix) or not raw.endswith(suffix):raise ValueError("Private header/tail changed")
    return raw[len(prefix):len(raw)-len(suffix)]

def original_parts(original):
    prefix,old=functions(original)
    if list(old)!=EXPORTS+list(HELPERS):raise ValueError("Original function inventory changed")
    probe_pre,probe_post=split_once(old[EXPORTS[0]],PROBE_CALL)
    probe_body,probe_error=split_once(probe_post,b"block invalid()\n")
    replay_pre,replay_post=split_once(old[EXPORTS[1]],REPLAY_CALL)
    replay_main,replay_commit=split_once(replay_post,COMMITTED_BLOCK)
    commit_body,fatal_request=split_once(replay_commit,b"block fatal_request(")
    fatal_request,fatal_result=split_once(fatal_request,b"block fatal_result(")
    fatal_result,fatal_authority=split_once(fatal_result,b"block fatal_authority(")
    fatal_authority,replay_error=split_once(fatal_authority,b"block invalid()\n")
    return prefix,old,dict(probe_pre=probe_pre,probe_body=probe_body,
      probe_error=b"block invalid()\n"+probe_error,replay_pre=replay_pre,replay_main=replay_main,
      commit_body=commit_body,fatal_request=b"block fatal_request("+fatal_request,
      fatal_result=b"block fatal_result("+fatal_result,
      fatal_authority=b"block fatal_authority("+fatal_authority,
      replay_error=b"block invalid()\n"+replay_error)

def capture_helper(name,offset):
    if CAPTURE_FIELDS.get(name)!=offset:raise ValueError("Unknown saved-word reader")
    return (f"fn {name}(saved_owner:mutbuf) -> (u64) effects(read,trap) entry(saved)\n"
            "block saved(saved_owner:mutbuf)\n"
            f'  saved_at:u64 = const() {{"value":{offset}}}\n'
            '  saved_width:u64 = const() {"value":8}\n'
            '  saved_value:u64 = call(saved_owner,saved_at,saved_width) {"function":"doe_read"}\n'
            "  ret(saved_value)\nend\n").encode()

def derive(original):
    prefix,old,p=original_parts(original)
    probe_prepare=replace_once(p["probe_pre"],("fn "+EXPORTS[0]+"(").encode(),("fn "+PRIVATE[0]+"(").encode())
    replay_prepare=replace_once(p["replay_pre"],("fn "+EXPORTS[1]+"(").encode(),("fn "+PRIVATE[2]+"(").encode())
    observed=p["replay_main"]
    for before,after in OBSERVE_EDITS:observed=replace_once(observed,before,after)
    new={
      PRIVATE[0]:probe_prepare+PREPARED+p["probe_error"],
      PRIVATE[1]:PROBE_FINISH_HEADER+p["probe_body"]+b"end\n",
      PRIVATE[2]:replay_prepare+PREPARED+p["replay_error"],
      PRIVATE[3]:OBSERVE_HEADER+observed+OBSERVED+p["fatal_request"]+p["fatal_result"]+b"end\n",
      PRIVATE[4]:REPLAY_FINISH_HEADER+p["commit_body"]+p["fatal_authority"]+b"end\n"}
    new.update({name:capture_helper(name,offset) for name,offset in CAPTURE_FIELDS.items()})
    return prefix+PROBE_OUTER+REPLAY_OUTER+b"".join(new[name] for name in PRIVATE)+b"".join(old[name] for name in HELPERS)

def inverse(candidate,original):
    prefix,old,p=original_parts(original);new_prefix,new=functions(candidate)
    if prefix!=new_prefix or list(new)!=EXPORTS+list(PRIVATE)+list(HELPERS):
        raise ValueError("Candidate header/function inventory changed")
    if new[EXPORTS[0]]!=PROBE_OUTER or new[EXPORTS[1]]!=REPLAY_OUTER:
        raise ValueError("Small outer provider boundary changed")
    for name,offset in CAPTURE_FIELDS.items():
        if new[name]!=capture_helper(name,offset):raise ValueError("Saved-word reader changed: "+name)
    for name in HELPERS:
        if new[name]!=old[name]:raise ValueError("Preserved helper changed: "+name)
    pre,error=split_once(new[PRIVATE[0]],PREPARED)
    pre=replace_once(pre,("fn "+PRIVATE[0]+"(").encode(),("fn "+EXPORTS[0]+"(").encode())
    probe=pre+PROBE_CALL+unwrap(new[PRIVATE[1]],PROBE_FINISH_HEADER)+error
    replay_pre,replay_error=split_once(new[PRIVATE[2]],PREPARED)
    replay_pre=replace_once(replay_pre,("fn "+PRIVATE[2]+"(").encode(),("fn "+EXPORTS[1]+"(").encode())
    observed=unwrap(new[PRIVATE[3]],OBSERVE_HEADER)
    observed,fatal_pair=split_once(observed,OBSERVED)
    for before,after in reversed(OBSERVE_EDITS):observed=replace_once(observed,after,before)
    committed=unwrap(new[PRIVATE[4]],REPLAY_FINISH_HEADER)
    committed,authority=split_once(committed,b"block fatal_authority(")
    replay=replay_pre+REPLAY_CALL+observed+COMMITTED_BLOCK+committed+fatal_pair+b"block fatal_authority("+authority+replay_error
    if probe!=old[EXPORTS[0]] or replay!=old[EXPORTS[1]]:
        raise ValueError("Complete original export inverse differs")
    restored=prefix+probe+replay+b"".join(new[name] for name in HELPERS)
    if restored!=original:raise ValueError("Whole original source inverse differs")
    return restored

def call_closure(raw):
    _,parts=functions(raw)
    graph={name:re.findall(rb'"function":"([A-Za-z0-9_]+)"',body) for name,body in parts.items()}
    graph={name:[target.decode() for target in targets] for name,targets in graph.items()}
    if not {target for calls in graph.values() for target in calls}<=set(parts)|set(IMPORTS):
        raise ValueError("Open source call closure")
    active,done=set(),set()
    def visit(name):
        if name in active:raise ValueError("Recursive source call graph")
        if name in done:return
        active.add(name)
        for target in graph[name]:
            if target in graph:visit(target)
        active.remove(name);done.add(name)
    for name in graph:visit(name)
    if sum(calls.count(IMPORTS[0]) for calls in graph.values())!=1:
        raise ValueError("External provider site count differs")
    if graph["doe_provider"]!=IMPORTS:raise ValueError("Provider wrapper differs")
    if {name for name,calls in graph.items() if "doe_provider" in calls}!=set(EXPORTS):
        raise ValueError("Provider call escaped the small outer functions")
    return graph

def metrics(raw):
    _,parts=functions(raw);out={}
    for name,body in parts.items():
        fields=body.split(b"\n",1)[0].split(b"(",1)[1].split(b")",1)[0].decode().split(",")
        types=[field.split(":")[1] for field in fields if field]
        words=sum(2 if kind in ("readbuf","mutbuf") else 1 for kind in types)
        out[name]=dict(parameters=types,parameter_machine_words=words,
          local_definitions=len(re.findall(rb"^  [A-Za-z0-9_]+:[A-Za-z0-9_]+ =",body,re.M)),
          source_bytes=len(body),source_sha256=sha(body))
    for name in PRIVATE:
        if name in out and out[name]["parameter_machine_words"]>6:raise ValueError("Private call exceeds six words")
    return out

def original_author(root):
    path=root/ORIGINAL_AUTHOR
    spec=importlib.util.spec_from_file_location("_exact_original_directory_enumeration_author",path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module.author(root)

def author(root=ROOT):
    root=Path(root).resolve();inputs=pin_inputs(root);original=(root/ORIGINAL_SOURCE).read_bytes()
    regenerated,old_proof=original_author(root)
    if regenerated!=original:raise ValueError("Pinned original author does not reproduce source")
    raw=derive(original)
    if inverse(raw,original)!=original:raise ValueError("Inverse failed")
    graph=call_closure(raw);measurements=metrics(raw)
    if len(measurements)!=29 or len(raw)>1048576:raise ValueError("Released profile bounds exceeded")
    proof=dict(schema="heptakernel.ext2-dir-fd-stat-enumeration-stack-v1-authorship.v1",
      source=identity(raw),original_source=identity(original),inputs=inputs,
      exports=EXPORTS,imports=IMPORTS,functions=29,preserved_functions=list(HELPERS),
      preserved_full_functions=19,reconstructed_full_exports=2,whole_source_inverse_exact=True,
      private_functions=list(PRIVATE),private_parameter_machine_words_max=6,
      original_export_local_definitions={name:metrics(original)[name]["local_definitions"] for name in EXPORTS},
      candidate_function_metrics=measurements,source_call_graph=graph,external_call_sites=1,
      original_author_proof=old_proof,protocol_bytes=416,owner_bytes=1336192,system_bytes=122880,
      new_protocol_fields=0,provider_result_reread_from_protocol=False,
      scalar_values_captured_before_provider=True,compiled_stack_bound_established=False,
      saved_word_readers=dict(CAPTURE_FIELDS),source_revision=3,
      replay_observe_branch_equivalence=dict(original="observed == 0",candidate="observed <= completed",
        observed_values=[0,18446744073709551611],captured_completed_range=[0,4096],
        range_source="unchanged doe_candidate and successful doe_prefix before provider"),
      native_compilations=0,native_calls=0,guest_executions=0,privileged_operations=0,
      default_runtime_integrated=False,full_linux_acceptance="HOLD")
    if json.loads(json.dumps(proof,sort_keys=True))!=proof:raise ValueError("Non-JSON proof")
    return raw,proof

def abi_document(root=ROOT):
    root=Path(root).resolve()
    original=json.loads((root/ORIGINAL_ABI).read_bytes())
    result=dict(original)
    result["schema"]="heptakernel.native-ext2-dir-fd-stat-enumeration-stack-v1-abi.v1"
    result["source"]="src/ext2_dir_fd_stat_enumeration_stack_v1.hepta"
    result["original_contract"]=dict(path=ORIGINAL_ABI,**PINS[ORIGINAL_ABI])
    result["active_provider"]=dict(symbol=IMPORTS[0],
      source="src/ext2_dir_fd_stat_owner_v1.hepta",
      abi="compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json",
      source_identity=PINS["src/ext2_dir_fd_stat_owner_v1.hepta"],
      abi_identity=PINS["compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json"])
    result["stack_decomposition"]=dict(private_functions=list(PRIVATE),
      original_other_functions_preserved=19,original_exports_reconstructed=2,
      private_parameter_machine_words_max=6,internal_prepare_success=0,
      probe_live_across_provider=["original_selected_index","actual_provider_return"],
      replay_live_across_provider=["original_prefix_cursor","completed_bytes","original_raw_count","actual_provider_return"],
      probe_capture=dict(offset=18840,origin="pre-provider just-written original ofd index"),
      replay_capture_offsets=dict(prefix_cursor=18880,completed=18864,original_raw_count=18944),
      captures_before_provider=True,post_provider_protocol_reloads_replace_live_scalars=False,
      saved_word_readers=dict(CAPTURE_FIELDS),source_revision=3,
      replay_observe_success_test=dict(expression="observed <= original captured completed_bytes",
        observe_return_values=[0,18446744073709551611],completed_inclusive_range=[0,4096],
        exactly_equivalent_to="observed == 0 under unchanged prepare/observe contracts"),
      large_prepare_and_finish_frames_span_provider_call=False,
      replay_observe="Restore original raw count first, then record/check actual provider results.",
      replay_commit="Only after observe success: original authority check and DONE/fatal5.",
      new_protocol_fields=0,original_provider_output_borrow=[66016,4096],
      stack_policy=dict(budget_bytes=65536,call_chain_multiplier=3,reserve_bytes=4096,
                        source_does_not_establish_compiled_bound=True))
    return result

def abi_bytes(root=ROOT):
    return (json.dumps(abi_document(root),sort_keys=True,indent=2)+"\n").encode()

def check(root=ROOT):
    root=Path(root).resolve();raw,proof=author(root)
    source=root/"src/ext2_dir_fd_stat_enumeration_stack_v1.hepta"
    abi=root/"compatibility/native-ext2-dir-fd-stat-enumeration-stack-v1-abi.json"
    if source.read_bytes()!=raw:raise ValueError("Candidate source differs from exact derivation")
    if abi.read_bytes()!=abi_bytes(root):raise ValueError("Candidate ABI differs from exact derivation")
    inverse(source.read_bytes(),(root/ORIGINAL_SOURCE).read_bytes())
    proof=dict(proof,abi=identity(abi.read_bytes()),source_exact=True,abi_exact=True)
    if json.loads(json.dumps(proof,sort_keys=True))!=proof:raise ValueError("Non-JSON check")
    return proof

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--write",action="store_true");mode.add_argument("--check",action="store_true")
    parser.add_argument("--manifest",type=Path);args=parser.parse_args()
    raw,proof=author()
    if args.write:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(raw);ABI.write_bytes(abi_bytes())
    proof=check()
    if args.manifest:
        args.manifest.parent.mkdir(parents=True,exist_ok=True)
        args.manifest.write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps(proof,sort_keys=True))

if __name__=="__main__":main()
