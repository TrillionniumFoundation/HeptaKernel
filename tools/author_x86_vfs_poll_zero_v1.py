#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded poll0 entry and an exact same-object dispatcher patch.

This tool does not compile, load, call, link or boot code. --write only creates
new component files; it never installs a modification in a production source.
Existing dispatcher and builder paths must be either their exact fixed
preimages or their exact separately reviewed candidates.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/x86_vfs_poll_zero_v1.hepta"
ABI = "compatibility/native-x86-vfs-poll-zero-v1-abi.json"
PATCH = "compatibility/x86-vfs-poll-zero-v1-production.patch"
DISPATCHER = "src/x86_linux_vfs_dispatch.hepta"
BUILDER = "tools/build_hia_linux_vfs_dispatch.py"
PROVIDER = "src/x86_vfs_fionread_syscalls.hepta"
HEADER = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_vfs_poll_zero_v1)\n"
PINS = json.loads("{\"provider_pins\":[{\"path\":\"src/x86_vfs_fionread_syscalls.hepta\",\"bytes\":18363,\"sha256\":\"adfc320ef3fc5dd84c2b97081a35850802c4946bb8a04e02a0cb1738fce8094d\",\"git_blob\":\"c060e825d8c6f66b72d4bdf9a56e18af564ffc86\",\"mode\":\"100644\"},{\"path\":\"compatibility/hia-link-disjoint-toolchain-lock.json\",\"bytes\":4436,\"sha256\":\"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\"git_blob\":\"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\"mode\":\"100644\"},{\"path\":\"compatibility/hia-link-subviews-toolchain-lock.json\",\"bytes\":3638,\"sha256\":\"77f9405a6238bd774037fe639ac547d7bee0a1431fca237148dd61cd095b86c1\",\"git_blob\":\"69fe70f1f9cce616b0dbd088778d9f73a94cd493\",\"mode\":\"100644\"}],\"helper_rows\":[{\"original\":\"fr_state_valid\",\"derived\":\"poll0_core_state_valid\",\"bytes\":1616,\"sha256\":\"0af3ae5d60cd0004ba5e69592a7413ede31944cc4b4dbe67dfa652af4fdd2f61\"},{\"original\":\"fr_fd_valid\",\"derived\":\"poll0_core_fd_valid\",\"bytes\":2981,\"sha256\":\"fdfb0bbab2c6a29ce1fd9f46afa163abc797d30d5056ebca9d27348711625934\"},{\"original\":\"fr_ofd_valid\",\"derived\":\"poll0_core_ofd_valid\",\"bytes\":2968,\"sha256\":\"34554eeeb9a6ea956b16f811bd10ab4889770010b37c6e17bb99435579dc977e\"},{\"original\":\"fr_count_refs\",\"derived\":\"poll0_core_count_refs\",\"bytes\":1029,\"sha256\":\"4acc8f25874c7d57443f7c506b1b5c8b5a7abaf650715d0351f29f1c1ca0535c\"},{\"original\":\"fr_ofd_base\",\"derived\":\"poll0_core_ofd_base\",\"bytes\":405,\"sha256\":\"bb159697e55c72d9d59e2dbb36e8e1479b4b8e8bd5188c5e0f656cbddebead2c\"},{\"original\":\"fr_state_at\",\"derived\":\"poll0_core_state_at\",\"bytes\":289,\"sha256\":\"8ba9960d1cf89a2191b65b7ac48e67ec9fe215d531ebf16a6568d2ef769c6a4e\"},{\"original\":\"fr_field\",\"derived\":\"poll0_core_field\",\"bytes\":308,\"sha256\":\"0f7c77196426fac1c24cb47a5fade21695541af8c8765696b6eab00c5a571886\"},{\"original\":\"fr_read_table_u64\",\"derived\":\"poll0_core_read_table_u64\",\"bytes\":1536,\"sha256\":\"6527ae225d0076b859ce6f95f9d37df909b6acc724385689a2efdef773dc261c\"}],\"standalone\":{\"path\":\"src/x86_vfs_poll_zero_v1.hepta\",\"bytes\":21085,\"sha256\":\"6345678a7c021d350c8d10f487fece603eb3d2196e47888cd224a5f8fceeb2b7\",\"git_blob\":\"9c74b5a73fc0c469ebbbf7163dc05375d34fe812\"},\"dispatcher_before\":{\"path\":\"src/x86_linux_vfs_dispatch.hepta\",\"mode\":\"100644\",\"bytes\":24999,\"sha256\":\"0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc\",\"git_blob\":\"f353cd7c91e2a376de177b3787416d5c3fcfa7d2\"},\"dispatcher_after\":{\"path\":\"src/x86_linux_vfs_dispatch.hepta\",\"mode\":\"100644\",\"bytes\":46951,\"sha256\":\"20cdbd86c1fad38ff01b334cf6677acdfe33b1900e46e8886f0052414a580d98\",\"git_blob\":\"0995ecdad841107b4f1ab7f003ea6b360c37a9ac\"},\"builder_before\":{\"path\":\"tools/build_hia_linux_vfs_dispatch.py\",\"mode\":\"100644\",\"bytes\":20145,\"sha256\":\"5036a5bce30cf1f74511672dbdb462a2bdb9028622446f67ef02d2bd8abcf33f\",\"git_blob\":\"025249d1cdd989bc003f0fa8448582ae1d417fb6\"},\"builder_after\":{\"path\":\"tools/build_hia_linux_vfs_dispatch.py\",\"mode\":\"100644\",\"bytes\":20347,\"sha256\":\"4c7b0727f88cef3c9919bf8dc41be5dccaa36d72f29551cac46b47bee6afc5d7\",\"git_blob\":\"cca3b93588a95dae78a3adcd703f7a8b3b5d15db\"}}")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def identity(data):
    require(type(data) is bytes, "identity requires exact bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()}

def match(data, expected):
    return identity(data) == {key: expected[key] for key in ("bytes", "sha256", "git_blob")}

def read(root, name):
    path = Path(root) / name
    require(stat.S_ISREG(path.lstat().st_mode), "not a regular source file: " + name)
    return path.read_bytes()

def pinned(root, row):
    data = read(root, row["path"])
    require(match(data, row), "fixed source identity changed: " + row["path"])
    return data

def original_function(source, name):
    matches = re.findall(r"^fn " + re.escape(name) + r"\([^\n]*\n.*?^end\n", source, re.M | re.S)
    require(len(matches) == 1, "helper must occur exactly once: " + name)
    return matches[0]

def require_unique_values(source):
    """Reject repeated SSA definitions across blocks of the same function.

    Function-signature parameters repeat the entry-block declaration by syntax;
    only block parameters and instruction results are value definitions here.
    This text gate supplements, and does not replace, the qualified compiler.
    """
    functions = re.findall(r"^fn ([A-Za-z0-9_]+)\([^\n]*\n(.*?)^end\n",
                           source, re.M | re.S)
    require(bool(functions), "missing complete functions for SSA name check")
    for function, body in functions:
        names = re.findall(r"^  ([A-Za-z0-9_]+):[A-Za-z0-9_]+ = ", body, re.M)
        for parameters in re.findall(r"^block [A-Za-z0-9_]+\(([^\n]*)\)\n", body, re.M):
            names.extend(item.split(":", 1)[0].strip()
                         for item in parameters.split(",") if item.strip())
        duplicates = sorted({name for name in names if names.count(name) > 1})
        require(not duplicates, "repeated SSA definitions in " + function +
                ": " + ", ".join(duplicates))

BODY = r"""fn native_vfs_poll_zero_v1(request:readbuf,user:mutbuf,state:readbuf) -> (u64) effects(read,write,trap) entry(start)
block start(request:readbuf,user:mutbuf,state:readbuf)
  request_length:usize = buffer.len(request)
  user_length:usize = buffer.len(user)
  state_length:usize = buffer.len(state)
  request_bytes:usize = const() {"value":128}
  user_bytes:usize = const() {"value":4096}
  state_bytes:usize = const() {"value":8992}
  request_exact:bool = compare.eq(request_length,request_bytes)
  user_exact:bool = compare.eq(user_length,user_bytes)
  state_exact:bool = compare.eq(state_length,state_bytes)
  request_user_exact:bool = bool.and(request_exact,user_exact)
  all_exact:bool = bool.and(request_user_exact,state_exact)
  branch all_exact number(request,user,state) internal()
block number(number_request:readbuf,number_user:mutbuf,number_state:readbuf)
  number_at:usize = const() {"value":0}
  syscall_number:u64 = call(number_request,number_at) {"function":"poll0_core_read_table_u64"}
  poll_number:u64 = const() {"value":7}
  number_valid:bool = compare.eq(syscall_number,poll_number)
  branch number_valid timeout(number_request,number_user,number_state) unsupported()
block timeout(timeout_request:readbuf,timeout_user:mutbuf,timeout_state:readbuf)
  timeout_at:usize = const() {"value":40}
  timeout_raw:u64 = call(timeout_request,timeout_at) {"function":"poll0_core_read_table_u64"}
  timeout_mask:u64 = const() {"value":4294967295}
  timeout_low:u64 = bit.and(timeout_raw,timeout_mask)
  timeout_zero:u64 = const() {"value":0}
  timeout_immediate:bool = compare.eq(timeout_low,timeout_zero)
  branch timeout_immediate count(timeout_request,timeout_user,timeout_state) unsupported()
block count(count_request:readbuf,count_user:mutbuf,count_state:readbuf)
  count_at:usize = const() {"value":32}
  count_raw:u64 = call(count_request,count_at) {"function":"poll0_core_read_table_u64"}
  count_mask:u64 = const() {"value":4294967295}
  count_low:u64 = bit.and(count_raw,count_mask)
  page_capacity:u64 = const() {"value":512}
  count_supported:bool = compare.le(count_low,page_capacity)
  branch count_supported empty(count_request,count_user,count_state,count_low) unsupported()
block empty(empty_request:readbuf,empty_user:mutbuf,empty_state:readbuf,empty_count:u64)
  empty_zero:u64 = const() {"value":0}
  count_empty:bool = compare.eq(empty_count,empty_zero)
  branch count_empty success(empty_zero) address(empty_request,empty_user,empty_state,empty_count)
block address(address_request:readbuf,address_user:mutbuf,address_state:readbuf,address_count:u64)
  pointer_at:usize = const() {"value":24}
  pointer_value:u64 = call(address_request,pointer_at) {"function":"poll0_core_read_table_u64"}
  user_begin:u64 = const() {"value":6291456}
  user_end:u64 = const() {"value":6295552}
  pointer_low:bool = compare.ge(pointer_value,user_begin)
  pointer_high:bool = compare.le(pointer_value,user_end)
  pointer_within:bool = bool.and(pointer_low,pointer_high)
  branch pointer_within span(address_user,address_state,address_count,pointer_value,user_begin,user_end) fault()
block span(span_user:mutbuf,span_state:readbuf,span_count:u64,span_pointer:u64,span_begin:u64,span_end:u64)
  record_bytes:u64 = const() {"value":8}
  required_bytes:u64 = int.mul.wrap(span_count,record_bytes)
  available_bytes:u64 = int.sub.wrap(span_end,span_pointer)
  span_fits:bool = compare.le(required_bytes,available_bytes)
  user_offset:u64 = int.sub.wrap(span_pointer,span_begin)
  branch span_fits graph(span_user,span_state,span_count,user_offset) fault()
block graph(graph_user:mutbuf,graph_state:readbuf,graph_count:u64,graph_offset:u64)
  graph_valid:bool = call(graph_state) {"function":"poll0_core_state_valid"}
  graph_zero:u64 = const() {"value":0}
  branch graph_valid scan(graph_user,graph_state,graph_count,graph_offset,graph_zero,graph_zero) internal()
block scan(scan_user:mutbuf,scan_state:readbuf,scan_count:u64,scan_offset:u64,scan_index:u64,scan_ready:u64)
  scan_more:bool = compare.lt(scan_index,scan_count)
  branch scan_more record(scan_user,scan_state,scan_count,scan_offset,scan_index,scan_ready) success(scan_ready)
block record(record_user:mutbuf,record_state:readbuf,record_count:u64,record_offset:u64,record_index:u64,record_ready:u64)
  record_width:u64 = const() {"value":8}
  record_delta:u64 = int.mul.wrap(record_index,record_width)
  record_at:u64 = int.add.wrap(record_offset,record_delta)
  descriptor_width:u64 = const() {"value":4}
  descriptor_raw:u64 = call(record_user,record_at,descriptor_width) {"function":"poll0_user_word"}
  descriptor_sign:u64 = const() {"value":2147483648}
  descriptor_negative:bool = compare.ge(descriptor_raw,descriptor_sign)
  record_zero:u64 = const() {"value":0}
  branch descriptor_negative publish(record_user,record_state,record_count,record_offset,record_index,record_ready,record_at,record_zero) descriptor(record_user,record_state,record_count,record_offset,record_index,record_ready,record_at,descriptor_raw)
block descriptor(fd_user:mutbuf,fd_state:readbuf,fd_count:u64,fd_offset:u64,fd_index:u64,fd_ready:u64,fd_at:u64,fd_value:u64)
  descriptor_limit:u64 = const() {"value":8}
  descriptor_in_table:bool = compare.lt(fd_value,descriptor_limit)
  invalid_descriptor:u64 = const() {"value":32}
  branch descriptor_in_table lookup(fd_user,fd_state,fd_count,fd_offset,fd_index,fd_ready,fd_at,fd_value) publish(fd_user,fd_state,fd_count,fd_offset,fd_index,fd_ready,fd_at,invalid_descriptor)
block lookup(lookup_user:mutbuf,lookup_state:readbuf,lookup_count:u64,lookup_offset:u64,lookup_index:u64,lookup_ready:u64,lookup_at:u64,lookup_fd:u64)
  fd_stride:u64 = const() {"value":32}
  fd_base:u64 = int.mul.wrap(lookup_fd,fd_stride)
  object_field:u64 = const() {"value":8}
  object_id:u64 = call(lookup_state,fd_base,object_field) {"function":"poll0_core_field"}
  object_zero:u64 = const() {"value":0}
  object_live:bool = compare.ne(object_id,object_zero)
  closed_descriptor:u64 = const() {"value":32}
  branch object_live events(lookup_user,lookup_state,lookup_count,lookup_offset,lookup_index,lookup_ready,lookup_at) publish(lookup_user,lookup_state,lookup_count,lookup_offset,lookup_index,lookup_ready,lookup_at,closed_descriptor)
block events(events_user:mutbuf,events_state:readbuf,events_count:u64,events_offset:u64,events_index:u64,events_ready:u64,events_at:u64)
  events_field:u64 = const() {"value":4}
  events_address:u64 = int.add.wrap(events_at,events_field)
  events_width:u64 = const() {"value":2}
  requested_events:u64 = call(events_user,events_address,events_width) {"function":"poll0_user_word"}
  regular_file_ready:u64 = const() {"value":325}
  selected_events:u64 = bit.and(requested_events,regular_file_ready)
  jump publish(events_user,events_state,events_count,events_offset,events_index,events_ready,events_at,selected_events)
block publish(write_user:mutbuf,write_state:readbuf,write_count:u64,write_offset:u64,write_index:u64,write_ready:u64,write_at:u64,write_events:u64)
  revents_field:u64 = const() {"value":6}
  revents_at:u64 = int.add.wrap(write_at,revents_field)
  _ = call(write_user,revents_at,write_events) {"function":"poll0_write_revents"}
  ready_zero:u64 = const() {"value":0}
  ready_one:u64 = const() {"value":1}
  write_record_ready:bool = compare.ne(write_events,ready_zero)
  ready_step:u64 = select(write_record_ready,ready_one,ready_zero)
  next_ready:u64 = int.add.wrap(write_ready,ready_step)
  next_index:u64 = int.add.wrap(write_index,ready_one)
  jump scan(write_user,write_state,write_count,write_offset,next_index,next_ready)
block success(success_count:u64)
  ret(success_count)
block internal()
  internal_status:u64 = const() {"value":18446744073709551611}
  ret(internal_status)
block unsupported()
  unsupported_status:u64 = const() {"value":18446744073709551578}
  ret(unsupported_status)
block fault()
  fault_status:u64 = const() {"value":18446744073709551602}
  ret(fault_status)
end
fn poll0_user_word(user:mutbuf,at:u64,width:u64) -> (u64) effects(read,trap) entry(start)
block start(user:mutbuf,at:u64,width:u64)
  first:u64 = const() {"value":0}
  initial:u64 = const() {"value":0}
  jump loop(user,at,width,first,initial)
block loop(loop_user:mutbuf,loop_at:u64,loop_width:u64,loop_index:u64,loop_value:u64)
  more:bool = compare.lt(loop_index,loop_width)
  branch more byte(loop_user,loop_at,loop_width,loop_index,loop_value) done(loop_value)
block byte(byte_user:mutbuf,byte_at:u64,byte_width:u64,byte_index:u64,byte_value:u64)
  address:u64 = int.add.wrap(byte_at,byte_index)
  position:usize = int.cast(address) {"mode":"wrap"}
  octet:u8 = buffer.load(byte_user,position)
  widened:u64 = int.cast(octet) {"mode":"wrap"}
  eight:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(byte_index,eight)
  part:u64 = int.shl.checked(widened,shift)
  combined:u64 = bit.or(byte_value,part)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(byte_index,one)
  jump loop(byte_user,byte_at,byte_width,next,combined)
block done(value:u64)
  ret(value)
end
fn poll0_write_revents(user:mutbuf,at:u64,value:u64) -> () effects(write,trap) entry(start)
block start(user:mutbuf,at:u64,value:u64)
  low_at:usize = int.cast(at) {"mode":"wrap"}
  low:u8 = int.cast(value) {"mode":"wrap"}
  _ = buffer.store(user,low_at,low)
  one:u64 = const() {"value":1}
  high_address:u64 = int.add.wrap(at,one)
  high_at:usize = int.cast(high_address) {"mode":"wrap"}
  eight:u64 = const() {"value":8}
  shifted:u64 = int.shr.checked(value,eight)
  high:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(user,high_at,high)
  ret()
end
"""
ROUTE_OLD = "  branch is_close_range closing(range_q,range_a,range_s) unsupported()\n"
ROUTE_NEW = "  branch is_close_range closing(range_q,range_a,range_s) poll_number(range_q,range_a,range_s,range_nr)\n"
ROUTE_ANCHOR = "block io(io_q:mutbuf,io_a:mutbuf,io_s:mutbuf)\n"
ROUTE_BLOCKS = r"""block poll_number(poll_q:mutbuf,poll_a:mutbuf,poll_s:mutbuf,poll_nr:u64)
  poll_number:u64 = const() {"value":7}
  poll_selected:bool = compare.eq(poll_nr,poll_number)
  branch poll_selected polling(poll_q,poll_a,poll_s) unsupported()
block polling(polling_q:mutbuf,polling_a:mutbuf,polling_s:mutbuf)
  poll_zero:usize = const() {"value":0}
  poll_request_size:usize = const() {"value":128}
  poll_user_size:usize = const() {"value":4096}
  poll_state_size:usize = const() {"value":8992}
  poll_request:readbuf = borrow.read_range(polling_q,poll_zero,poll_request_size)
  poll_user:mutbuf = borrow.mut_range(polling_a,poll_zero,poll_user_size)
  poll_state:readbuf = borrow.read_range(polling_s,poll_zero,poll_state_size)
  poll_result:u64 = call(poll_request,poll_user,poll_state) {"function":"native_vfs_poll_zero_v1"}
  _ = loan.end(poll_state)
  _ = loan.end(poll_user)
  _ = loan.end(poll_request)
  ret(poll_result)
"""
BUILDER_OLD = "                  supported_syscalls=[0, 1, 2, 3, 8, 16, 17, 18, 19, 20, 32, 33, 72, 77, 257, 292, 295, 296, 327, 328, 436],\n"
BUILDER_NEW = "                  supported_syscalls=[0, 1, 2, 3, 7, 8, 16, 17, 18, 19, 20, 32, 33, 72, 77, 257, 292, 295, 296, 327, 328, 436],\n                  poll_zero_timeout_only=True, poll_max_user_records=512,\n                  poll_capacity_errno=-38, poll_linux_rlimit_enforced=False,\n                  poll_added_runtime_objects=0,\n"

def generate(root=ROOT):
    inputs = {row["path"]: pinned(root, row) for row in PINS["provider_pins"]}
    provider = inputs[PROVIDER].decode("utf-8")
    helpers = []
    for row in PINS["helper_rows"]:
        original = original_function(provider, row["original"])
        require(len(original.encode()) == row["bytes"] and
                hashlib.sha256(original.encode()).hexdigest() == row["sha256"],
                "complete helper identity mismatch: " + row["original"])
        require("poll0_core_" not in original and "readbuf" not in original,
                "helper conversion is not uniquely invertible")
        require("buffer.store(" not in original and "effects(write" not in original,
                "original validator must not write")
        derived = original.replace("fr_", "poll0_core_").replace("mutbuf", "readbuf")
        require(derived.replace("poll0_core_", "fr_").replace("readbuf", "mutbuf") == original,
                "helper inverse mismatch")
        helpers.append(derived)
    result = HEADER + BODY + "".join(helpers)
    require_unique_values(result)
    require(match(result.encode(), PINS["standalone"]), "standalone author identity mismatch")
    return result

def replace_once(source, before, after, label):
    require(source.count(before) == 1, "nonunique source anchor: " + label)
    return source.replace(before, after, 1)

def production_candidates(root=ROOT):
    leaf = generate(root)
    body = leaf.split("\n", 2)[2]
    dispatcher_current = read(root, DISPATCHER)
    if match(dispatcher_current, PINS["dispatcher_before"]):
        dispatcher_before = dispatcher_current.decode("utf-8")
    else:
        require(match(dispatcher_current, PINS["dispatcher_after"]),
                "dispatcher is neither the fixed preimage nor candidate")
        current = dispatcher_current.decode("utf-8")
        require(current.endswith(body), "missing exact appended internal functions")
        dispatcher_before = current[:-len(body)]
        dispatcher_before = replace_once(dispatcher_before, ROUTE_BLOCKS + ROUTE_ANCHOR,
                                         ROUTE_ANCHOR, "remove poll route")
        dispatcher_before = replace_once(dispatcher_before, ROUTE_NEW, ROUTE_OLD,
                                         "restore original final branch")
    require(match(dispatcher_before.encode(), PINS["dispatcher_before"]),
            "dispatcher complete inverse identity mismatch")
    dispatcher_after = replace_once(dispatcher_before, ROUTE_OLD, ROUTE_NEW, "route branch")
    dispatcher_after = replace_once(dispatcher_after, ROUTE_ANCHOR,
                                    ROUTE_BLOCKS + ROUTE_ANCHOR, "route block")
    dispatcher_after += body
    require_unique_values(dispatcher_after)
    require(match(dispatcher_after.encode(), PINS["dispatcher_after"]),
            "dispatcher candidate identity mismatch")
    builder_current = read(root, BUILDER)
    if match(builder_current, PINS["builder_before"]):
        builder_before = builder_current.decode("utf-8")
    else:
        require(match(builder_current, PINS["builder_after"]),
                "builder is neither the fixed preimage nor candidate")
        builder_before = replace_once(builder_current.decode("utf-8"),
                                      BUILDER_NEW, BUILDER_OLD, "builder metadata inverse")
    require(match(builder_before.encode(), PINS["builder_before"]),
            "builder complete inverse identity mismatch")
    builder_after = replace_once(builder_before, BUILDER_OLD, BUILDER_NEW, "builder metadata")
    require(match(builder_after.encode(), PINS["builder_after"]), "builder candidate mismatch")
    return {DISPATCHER: dispatcher_after.encode(), BUILDER: builder_after.encode()}

EXPECTED_ABI = json.loads("{\"path\":\"compatibility/native-x86-vfs-poll-zero-v1-abi.json\",\"bytes\":12108,\"sha256\":\"31d75a02ad94072a57e864d223f330caa907d445a5abb7a6479855aefd6e994c\",\"git_blob\":\"18ec6e2c9460e82c3515c3b6b1125aaf56e88676\",\"mode\":\"100644\"}")
EXPECTED_PATCH = json.loads("{\"bytes\":23833,\"sha256\":\"8028990bb1a051d75a0829fb2559b45e5ab8cd7fc471419e15d343f7dc65a9bc\"}")

def render_patch(root=ROOT):
    candidates = production_candidates(root)
    body = generate(root).split("\n", 2)[2]
    dispatcher_before = candidates[DISPATCHER].decode()[:-len(body)]
    dispatcher_before = replace_once(dispatcher_before, ROUTE_BLOCKS + ROUTE_ANCHOR,
                                     ROUTE_ANCHOR, "render block inverse")
    dispatcher_before = replace_once(dispatcher_before, ROUTE_NEW, ROUTE_OLD,
                                     "render branch inverse")
    rows = dispatcher_before.rstrip("\n").split("\n")
    at = rows.index(ROUTE_OLD.rstrip("\n"))
    inserted = (ROUTE_NEW + ROUTE_BLOCKS).rstrip("\n").split("\n")
    lines = ["diff --git a/" + DISPATCHER + " b/" + DISPATCHER,
             "--- a/" + DISPATCHER, "+++ b/" + DISPATCHER,
             "@@ -" + str(at - 1) + ",4 +" + str(at - 1) + "," + str(3 + len(inserted)) + " @@"]
    lines += [" " + row for row in rows[at - 2:at]]
    lines += ["-" + rows[at]]
    lines += ["+" + row for row in inserted]
    lines += [" " + rows[at + 1]]
    body_rows = body.rstrip("\n").split("\n")
    extra = len(ROUTE_BLOCKS.rstrip("\n").split("\n"))
    lines += ["@@ -" + str(len(rows) - 2) + ",3 +" + str(len(rows) - 2 + extra) +
              "," + str(3 + len(body_rows)) + " @@"]
    lines += [" " + row for row in rows[-3:]]
    lines += ["+" + row for row in body_rows]
    builder_before = replace_once(candidates[BUILDER].decode(), BUILDER_NEW,
                                  BUILDER_OLD, "render metadata inverse")
    rows = builder_before.rstrip("\n").split("\n")
    at = rows.index(BUILDER_OLD.rstrip("\n"))
    inserted = BUILDER_NEW.rstrip("\n").split("\n")
    lines += ["diff --git a/" + BUILDER + " b/" + BUILDER,
              "--- a/" + BUILDER, "+++ b/" + BUILDER,
              "@@ -" + str(at - 1) + ",5 +" + str(at - 1) + "," + str(4 + len(inserted)) + " @@"]
    lines += [" " + row for row in rows[at - 2:at]]
    lines += ["-" + rows[at]]
    lines += ["+" + row for row in inserted]
    lines += [" " + row for row in rows[at + 1:at + 3]]
    result = ("\n".join(lines) + "\n").encode()
    require(len(result) == EXPECTED_PATCH["bytes"] and
            hashlib.sha256(result).hexdigest() == EXPECTED_PATCH["sha256"],
            "production patch bytes changed")
    return result

def source_paths(root=ROOT):
    root = Path(root)
    names = {SOURCE, ABI, PATCH, DISPATCHER, BUILDER,
             "tools/author_x86_vfs_poll_zero_v1.py"}
    names.update(row["path"] for row in PINS["provider_pins"])
    return sorted(root / name for name in names)

def check(root=ROOT, *, require_integrated=False):
    root = Path(root)
    expected = generate(root).encode()
    require(read(root, SOURCE) == expected, "authored standalone file differs")
    pinned(root, EXPECTED_ABI)
    require(read(root, PATCH) == render_patch(root), "stored production patch differs")
    candidates = production_candidates(root)
    states = {path: ("CANDIDATE" if read(root, path) == data else "ORIGINAL")
              for path, data in candidates.items()}
    if require_integrated:
        require(set(states.values()) == {"CANDIDATE"},
                "both production source candidates must be installed")
    leaf_functions = re.findall(r"^fn ([A-Za-z0-9_]+)\(", expected.decode(), re.M)
    merged = candidates[DISPATCHER].decode()
    merged_functions = re.findall(r"^fn ([A-Za-z0-9_]+)\(", merged, re.M)
    require(len(leaf_functions) == 11 and len(set(leaf_functions)) == 11,
            "standalone function set mismatch")
    require(len(merged_functions) == 14 and len(set(merged_functions)) == 14,
            "merged function set mismatch")
    require(merged.splitlines()[:17] ==
            read(root, DISPATCHER).decode().splitlines()[:17],
            "dispatcher profile/import/export header changed")
    return {"schema": "heptakernel.x86-vfs-poll-zero-v1.author-source-check.v1",
            "status": "SOURCE_BOUND", "source": identity(expected),
            "production_source_states": states,
            "require_integrated": require_integrated,
            "source_inputs": {str(path.relative_to(root)): identity(path.read_bytes())
                              for path in source_paths(root)},
            "candidate_modifications": {path: identity(data) for path, data in candidates.items()},
            "standalone_functions": leaf_functions, "production_functions": merged_functions,
            "function_scope_ssa_names_unique": True,
            "added_production_objects": 0, "selected_image_required_objects": 104,
            "original_provider_helpers": PINS["helper_rows"],
            "compilers": 0, "library_loads": 0, "target_calls": 0,
            "guest_boots": 0, "make_calls": 0,
            "scope": "Source and exact transformation only, not native or default-image qualification."}

def write(root=ROOT):
    root = Path(root)
    outputs = {SOURCE: generate(root).encode(), PATCH: render_patch(root)}
    for name, data in outputs.items():
        path = root / name
        if path.exists():
            require(read(root, name) == data, "refuse replacing a different existing output: " + name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
    return {"schema": "heptakernel.x86-vfs-poll-zero-v1.author-write.v1",
            "status": "NEW_SOURCE_FILES_BOUND",
            "outputs": {name: identity(data) for name, data in outputs.items()},
            "production_sources_written": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    parser.add_argument("--require-integrated", action="store_true",
                        help="Source-only assertion that both exact production candidates are installed")
    args = parser.parse_args()
    require(not args.require_integrated or args.check, "--require-integrated needs --check")
    result = check(args.root, require_integrated=args.require_integrated) if args.check else write(args.root)
    print(json.dumps(result, sort_keys=True, indent=2))

if __name__ == "__main__":
    main()
