#!/usr/bin/env python3
"""Author the inactive MM-policy payload source and static derivation only.

No HIA interpreter, compiler, native object, library, guest or privileged entry
is invoked. Existing admission functions and compiler locks remain frozen.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "hepta.hia.program.link-views.v1"
EXPORT = "native_disk_init_mm_policy_payload"
SOURCE_PATH = "src/disk_init_mm_policy_payload.hepta"
ABI_PATH = "compatibility/disk-init-mm-policy-payload-abi.json"
PROOF_PATH = "compatibility/disk-init-mm-policy-payload-static-proof.json"
DOC_PATH = "docs/disk-init-mm-policy-payload.md"
AUTHOR_PATH = "tools/author_disk_init_mm_policy_payload.py"
BASE_COMMIT = "ca1ff26fa72498891a666b31bd0fc8cc703a75b3"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PINNED = json.loads(r'''{
  "compatibility/disk-init-brk-plan-abi.json": {
    "bytes": 8553,
    "git_blob": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
    "sha256": "22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1"
  },
  "compatibility/disk-init-data-rlimit-snapshot-abi.json": {
    "bytes": 11904,
    "git_blob": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898",
    "sha256": "71420ae434d27ca3e7520e59eacf85d8e44041b6a810bafd33f309110724fd48"
  },
  "compatibility/disk-init-elf-accounting-abi.json": {
    "bytes": 10136,
    "git_blob": "a99484286d24d7c8a8a65c470ea187e4677856f3",
    "sha256": "91693f06872285b0a6fa23bbe5aba4e1f64914ef94d120c62c0603ee9963cd07"
  },
  "compatibility/disk-init-shared-vm-coordinator-contract.json": {
    "bytes": 10785,
    "git_blob": "80652761c06583c9b2c590777d1b789b06f7a1c4",
    "sha256": "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c"
  },
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
  },
  "compatibility/linux-mlock-future-abi.json": {
    "bytes": 11652,
    "git_blob": "7f3818b1039315042cb05cd51270f3a2cfcb6116",
    "sha256": "02aded105f117c9abf550244f9dffff2fdb99c1100f4f18d1dc058cf1b35b77f"
  },
  "compatibility/linux-source-lock.json": {
    "bytes": 2595,
    "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
    "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27"
  },
  "compatibility/task-terminal-wait-abi.json": {
    "bytes": 7285,
    "git_blob": "8f58387d296d8013efe3cdc8336e96a2c5e209c8",
    "sha256": "5adde66fd226165e619d8390e669c90e7f9b3f2a5e4dd84107c8d9418509b0fd"
  },
  "src/disk_init_brk_plan.hepta": {
    "bytes": 23253,
    "git_blob": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
    "sha256": "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29"
  },
  "src/disk_init_elf_accounting.hepta": {
    "bytes": 32146,
    "git_blob": "23fe59204a9e81c0a0f4ba15a53c42299bfa0752",
    "sha256": "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543"
  },
  "src/disk_init_shared_vm_coordinator.hepta": {
    "bytes": 194048,
    "git_blob": "6b55d9d7baa7cb4a9b60c09351446335a36e4700",
    "sha256": "34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba"
  },
  "tools/author_disk_init_data_rlimit_snapshot.py": {
    "bytes": 51400,
    "git_blob": "6156c63de69a1354cdff0b763d19fd4ac703b39d",
    "sha256": "9d858ee432b326f7ad60603f7347ce4df98cf34b7b3ea85d7fb58f80cde5b8d5"
  }
}''')
PRIVATE_HELPERS = ("mm_policy_payload_format_validate", "mm_policy_observations_validate",
                   "mm_policy_brk_valid_state", "mm_policy_read_word", "brk_read_word")
ELF_HELPERS = ["elf_accounting_header_profile","elf_accounting_publish","elf_accounting_admit","read16","read32","read64","layout_policy","layout_read","elf_accounting_store64"]
AUTHORED = r'''fn native_disk_init_mm_policy_payload(image:readbuf,observed:readbuf,payload:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(image:readbuf,observed:readbuf,payload:mutbuf)
  image_length:usize = buffer.len(image)
  image_minimum:usize = const() {"value":176}
  image_maximum:usize = const() {"value":65536}
  image_long:bool = compare.ge(image_length,image_minimum)
  image_short:bool = compare.le(image_length,image_maximum)
  observed_length:usize = buffer.len(observed)
  observed_size:usize = const() {"value":144}
  observed_exact:bool = compare.eq(observed_length,observed_size)
  payload_length:usize = buffer.len(payload)
  payload_size:usize = const() {"value":192}
  payload_exact:bool = compare.eq(payload_length,payload_size)
  image_shape:bool = bool.and(image_long,image_short)
  other_shapes:bool = bool.and(observed_exact,payload_exact)
  all_shapes:bool = bool.and(image_shape,other_shapes)
  branch all_shapes observations(image,observed,payload) shape_refusal()
block observations(obs_image:readbuf,obs_input:readbuf,obs_output:mutbuf)
  obs_base:usize = const() {"value":0}
  obs_status:u32 = call(obs_input,obs_base) {"function":"mm_policy_observations_validate"}
  obs_zero:u32 = const() {"value":0}
  obs_valid:bool = compare.eq(obs_status,obs_zero)
  branch obs_valid admission(obs_image,obs_input,obs_output) propagated_refusal(obs_status)
block admission(admit_image:readbuf,admit_input:readbuf,admit_output:mutbuf)
  admit_status:u32 = call(admit_image) {"function":"elf_accounting_admit"}
  admit_zero:u32 = const() {"value":0}
  admit_valid:bool = compare.eq(admit_status,admit_zero)
  branch admit_valid header(admit_image,admit_input,admit_output) propagated_refusal(admit_status)
block header(header_image:readbuf,header_input:readbuf,header_output:mutbuf)
  header_valid:bool = call(header_image) {"function":"elf_accounting_header_profile"}
  branch header_valid layout(header_image,header_input,header_output) header_refusal()
block layout(layout_image:readbuf,layout_input:readbuf,layout_output:mutbuf)
  layout_valid:bool = call(layout_image) {"function":"layout_policy"}
  branch layout_valid publish(layout_image,layout_input,layout_output) layout_refusal()
block publish(publish_image:readbuf,publish_input:readbuf,publish_output:mutbuf)
  accounting_status:u32 = call(publish_image,publish_output) {"function":"elf_accounting_publish"}
  copied_status:u32 = call(publish_input,publish_output) {"function":"mm_policy_copy_observations"}
  ret(copied_status)
block shape_refusal()
  shape_error:u32 = const() {"value":128}
  ret(shape_error)
block propagated_refusal(refused_status:u32)
  ret(refused_status)
block header_refusal()
  header_error:u32 = const() {"value":64}
  ret(header_error)
block layout_refusal()
  layout_error:u32 = const() {"value":65}
  ret(layout_error)
end
fn mm_policy_observations_validate(root:readbuf,base:usize) -> (u32) effects(read,trap) entry(start)
block start(root:readbuf,base:usize)
  observed_length:usize = buffer.len(root)
  observed_size:usize = const() {"value":144}
  observed_long:bool = compare.ge(observed_length,observed_size)
  branch observed_long room(root,base,observed_length) bad_shape()
block room(room_root:readbuf,room_base:usize,room_length:usize)
  room_size:usize = const() {"value":144}
  room_maximum:usize = int.sub.wrap(room_length,room_size)
  room_valid:bool = compare.le(room_base,room_maximum)
  branch room_valid brk(room_root,room_base) bad_shape()
block brk(brk_root:readbuf,brk_base:usize)
  brk_valid:bool = call(brk_root,brk_base) {"function":"mm_policy_brk_valid_state"}
  branch brk_valid fixed(brk_root,brk_base) bad_brk()
block fixed(fixed_root:readbuf,fixed_base:usize)
  minimum_at:usize = const() {"value":24}
  arena_start_at:usize = const() {"value":48}
  arena_end_at:usize = const() {"value":56}
  minimum:u64 = call(fixed_root,fixed_base,minimum_at) {"function":"mm_policy_read_word"}
  arena_start:u64 = call(fixed_root,fixed_base,arena_start_at) {"function":"mm_policy_read_word"}
  arena_end:u64 = call(fixed_root,fixed_base,arena_end_at) {"function":"mm_policy_read_word"}
  expected_start:u64 = const() {"value":1073774592}
  expected_end:u64 = const() {"value":1074036736}
  minimum_ok:bool = compare.eq(minimum,expected_start)
  arena_start_ok:bool = compare.eq(arena_start,expected_start)
  arena_end_ok:bool = compare.eq(arena_end,expected_end)
  fixed_left:bool = bool.and(minimum_ok,arena_start_ok)
  fixed_valid:bool = bool.and(fixed_left,arena_end_ok)
  branch fixed_valid limits(fixed_root,fixed_base) bad_brk()
block limits(limits_root:readbuf,limits_base:usize)
  data_soft_at:usize = const() {"value":64}
  data_hard_at:usize = const() {"value":72}
  memlock_soft_at:usize = const() {"value":80}
  memlock_hard_at:usize = const() {"value":88}
  data_soft:u64 = call(limits_root,limits_base,data_soft_at) {"function":"mm_policy_read_word"}
  data_hard:u64 = call(limits_root,limits_base,data_hard_at) {"function":"mm_policy_read_word"}
  memlock_soft:u64 = call(limits_root,limits_base,memlock_soft_at) {"function":"mm_policy_read_word"}
  memlock_hard:u64 = call(limits_root,limits_base,memlock_hard_at) {"function":"mm_policy_read_word"}
  data_pair_valid:bool = compare.le(data_soft,data_hard)
  memlock_pair_valid:bool = compare.le(memlock_soft,memlock_hard)
  limit_pairs_valid:bool = bool.and(data_pair_valid,memlock_pair_valid)
  branch limit_pairs_valid generations(limits_root,limits_base) bad_limits()
block generations(gen_root:readbuf,gen_base:usize)
  global_at:usize = const() {"value":96}
  anonymous_at:usize = const() {"value":104}
  heap_at:usize = const() {"value":112}
  active_at:usize = const() {"value":120}
  global_epoch:u64 = call(gen_root,gen_base,global_at) {"function":"mm_policy_read_word"}
  anonymous_generation:u64 = call(gen_root,gen_base,anonymous_at) {"function":"mm_policy_read_word"}
  heap_generation:u64 = call(gen_root,gen_base,heap_at) {"function":"mm_policy_read_word"}
  anonymous_active:u64 = call(gen_root,gen_base,active_at) {"function":"mm_policy_read_word"}
  generation_zero:u64 = const() {"value":0}
  anonymous_positive:bool = compare.gt(anonymous_generation,generation_zero)
  heap_positive:bool = compare.gt(heap_generation,generation_zero)
  generations_positive:bool = bool.and(anonymous_positive,heap_positive)
  branch generations_positive generation_math(gen_root,gen_base,global_epoch,anonymous_generation,heap_generation,anonymous_active) bad_vm()
block generation_math(math_root:readbuf,math_base:usize,math_global:u64,math_anonymous:u64,math_heap:u64,math_active:u64)
  unit:u64 = const() {"value":1}
  maximum:u64 = const() {"value":18446744073709551615}
  heap_delta:u64 = int.sub.wrap(math_heap,unit)
  epoch_room:u64 = int.sub.wrap(maximum,heap_delta)
  epoch_fits:bool = compare.le(math_anonymous,epoch_room)
  expected_global:u64 = int.add.wrap(math_anonymous,heap_delta)
  global_matches:bool = compare.eq(math_global,expected_global)
  anonymous_delta:u64 = int.sub.wrap(math_anonymous,unit)
  expected_active:u64 = bit.and(anonymous_delta,unit)
  active_matches:bool = compare.eq(math_active,expected_active)
  brk_epoch_at:usize = const() {"value":16}
  current_at:usize = const() {"value":32}
  brk_epoch:u64 = call(math_root,math_base,brk_epoch_at) {"function":"mm_policy_read_word"}
  current_break:u64 = call(math_root,math_base,current_at) {"function":"mm_policy_read_word"}
  heap_not_ahead:bool = compare.le(math_heap,brk_epoch)
  heap_initial:bool = compare.eq(math_heap,unit)
  heap_not_initial:bool = bool.not(heap_initial)
  initial_break:u64 = const() {"value":1073774592}
  current_initial:bool = compare.eq(current_break,initial_break)
  initial_consistent:bool = bool.or(heap_not_initial,current_initial)
  epoch_consistent:bool = bool.and(epoch_fits,global_matches)
  parity_consistent:bool = bool.and(epoch_consistent,active_matches)
  byte_consistent:bool = bool.and(parity_consistent,heap_not_ahead)
  vm_consistent:bool = bool.and(byte_consistent,initial_consistent)
  branch vm_consistent locking(math_root,math_base) bad_vm()
block locking(lock_root:readbuf,lock_base:usize)
  default_locked_at:usize = const() {"value":136}
  default_locked:u64 = call(lock_root,lock_base,default_locked_at) {"function":"mm_policy_read_word"}
  one:u64 = const() {"value":1}
  encoded:bool = compare.le(default_locked,one)
  branch encoded valid() bad_locking()
block valid()
  success:u32 = const() {"value":0}
  ret(success)
block bad_shape()
  shape_error:u32 = const() {"value":128}
  ret(shape_error)
block bad_brk()
  brk_error:u32 = const() {"value":129}
  ret(brk_error)
block bad_limits()
  limits_error:u32 = const() {"value":130}
  ret(limits_error)
block bad_vm()
  vm_error:u32 = const() {"value":131}
  ret(vm_error)
block bad_locking()
  locking_error:u32 = const() {"value":132}
  ret(locking_error)
end
fn mm_policy_payload_format_validate(root:readbuf,base:usize) -> (u32) effects(read,trap) entry(start)
block start(root:readbuf,base:usize)
  payload_length:usize = buffer.len(root)
  payload_size:usize = const() {"value":192}
  payload_long:bool = compare.ge(payload_length,payload_size)
  branch payload_long room(root,base,payload_length) bad_shape()
block room(room_root:readbuf,room_base:usize,room_length:usize)
  room_size:usize = const() {"value":192}
  room_maximum:usize = int.sub.wrap(room_length,room_size)
  room_valid:bool = compare.le(room_base,room_maximum)
  branch room_valid accounting(room_root,room_base) bad_shape()
block accounting(account_root:readbuf,account_base:usize)
  magic_at:usize = const() {"value":0}
  version_at:usize = const() {"value":8}
  start_data_at:usize = const() {"value":16}
  end_data_at:usize = const() {"value":24}
  start_brk_at:usize = const() {"value":32}
  memory_end_at:usize = const() {"value":40}
  magic:u64 = call(account_root,account_base,magic_at) {"function":"mm_policy_read_word"}
  version:u64 = call(account_root,account_base,version_at) {"function":"mm_policy_read_word"}
  start_data:u64 = call(account_root,account_base,start_data_at) {"function":"mm_policy_read_word"}
  end_data:u64 = call(account_root,account_base,end_data_at) {"function":"mm_policy_read_word"}
  start_brk:u64 = call(account_root,account_base,start_brk_at) {"function":"mm_policy_read_word"}
  memory_end:u64 = call(account_root,account_base,memory_end_at) {"function":"mm_policy_read_word"}
  expected_magic:u64 = const() {"value":3549752701481208136}
  expected_version:u64 = const() {"value":1}
  expected_data:u64 = const() {"value":1073758208}
  expected_brk:u64 = const() {"value":1073774592}
  magic_valid:bool = compare.eq(magic,expected_magic)
  version_valid:bool = compare.eq(version,expected_version)
  data_start_valid:bool = compare.eq(start_data,expected_data)
  data_end_low:bool = compare.ge(end_data,expected_data)
  data_end_high:bool = compare.le(end_data,expected_brk)
  brk_start_valid:bool = compare.eq(start_brk,expected_brk)
  memory_end_valid:bool = compare.eq(memory_end,expected_brk)
  account_valid_0:bool = bool.and(magic_valid,version_valid)
  account_valid_1:bool = bool.and(account_valid_0,data_start_valid)
  account_valid_2:bool = bool.and(account_valid_1,data_end_low)
  account_valid_3:bool = bool.and(account_valid_2,data_end_high)
  account_valid_4:bool = bool.and(account_valid_3,brk_start_valid)
  account_valid_5:bool = bool.and(account_valid_4,memory_end_valid)
  branch account_valid_5 observations(account_root,account_base) bad_accounting()
block observations(observed_root:readbuf,observed_payload_base:usize)
  observation_delta:usize = const() {"value":48}
  observation_base:usize = int.add.wrap(observed_payload_base,observation_delta)
  observation_status:u32 = call(observed_root,observation_base) {"function":"mm_policy_observations_validate"}
  ret(observation_status)
block bad_shape()
  shape_error:u32 = const() {"value":128}
  ret(shape_error)
block bad_accounting()
  accounting_error:u32 = const() {"value":133}
  ret(accounting_error)
end
fn mm_policy_read_word(root:readbuf,base:usize,offset:usize) -> (u64) effects(read,trap) entry(start)
block start(root:readbuf,base:usize,offset:usize)
  absolute:usize = int.add.wrap(base,offset)
  value:u64 = call(root,absolute) {"function":"brk_read_word"}
  ret(value)
end
fn mm_policy_copy_observations(observed:readbuf,payload:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(observed:readbuf,payload:mutbuf)
  first:usize = const() {"value":0}
  jump loop(observed,payload,first)
block loop(loop_input:readbuf,loop_output:mutbuf,loop_index:usize)
  size:usize = const() {"value":144}
  more:bool = compare.lt(loop_index,size)
  branch more byte(loop_input,loop_output,loop_index) done()
block byte(byte_input:readbuf,byte_output:mutbuf,byte_index:usize)
  octet:u8 = buffer.load(byte_input,byte_index)
  output_prefix:usize = const() {"value":48}
  output_at:usize = int.add.wrap(output_prefix,byte_index)
  _ = buffer.store(byte_output,output_at,octet)
  unit:usize = const() {"value":1}
  next:usize = int.add.wrap(byte_index,unit)
  jump loop(byte_input,byte_output,next)
block done()
  success:u32 = const() {"value":0}
  ret(success)
end
'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))


def source_paths():
    return sorted(set(PINNED) | {AUTHOR_PATH, SOURCE_PATH, ABI_PATH, PROOF_PATH, DOC_PATH})


def frozen_inputs():
    result = {}
    for name, pin in sorted(PINNED.items()):
        path = ROOT / name
        require(path.is_file() and not path.is_symlink(), "missing regular source " + name)
        raw = path.read_bytes()
        require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
                and git_blob(raw) == pin["git_blob"], "frozen source differs: " + name)
        result[name] = raw
    return result


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def functions(source):
    text = source.decode("ascii") if isinstance(source, bytes) else source
    result = {}
    for match in re.finditer(r"(?ms)^fn (\w+)\(.*?^end\n", text):
        name, body = match[1], match[0]
        require(name not in result, "duplicate function " + name)
        result[name] = body
    require(result and text.count("\nfn ") + int(text.startswith("fn ")) == len(result),
            "incomplete function parsing")
    return result


def parameters(text):
    if not text:
        return []
    parsed = []
    for item in text.split(","):
        match = re.fullmatch(r"(\w+):(readbuf|mutbuf|usize|u64|u32|u8|bool)", item)
        require(match is not None, "invalid typed parameter: " + item)
        parsed.append(match.groups())
    require(len({name for name, _ in parsed}) == len(parsed), "duplicate parameter")
    return parsed


def arguments(text):
    return text.split(",") if text else []


def static_graph(source):
    """Resolve types and graph edges only; this is not a HIA interpreter."""
    bodies = functions(source)
    signatures = {}
    blocks_by_function = {}
    for name, body in bodies.items():
        header = re.fullmatch(r"fn (\w+)\((.*?)\) -> \((u64|u32|u8|bool|usize)\) effects\((.*?)\) entry\((\w+)\)",
                              body.splitlines()[0])
        require(header is not None and header[1] == name, "function signature " + name)
        signatures[name] = dict(parameters=parameters(header[2]), result=header[3],
                                effects=set(header[4].split(",")) if header[4] else set(),
                                entry=header[5])
        blocks = {}
        label = None
        for line in body.splitlines()[1:-1]:
            block = re.fullmatch(r"block (\w+)\((.*?)\)", line)
            if block:
                label = block[1]
                require(label not in blocks, "duplicate block " + name + "/" + label)
                blocks[label] = dict(parameters=parameters(block[2]), lines=[])
            else:
                require(label is not None and line.startswith("  "),
                        "instruction outside block " + name)
                blocks[label]["lines"].append(line)
        entry = signatures[name]["entry"]
        require(entry in blocks and blocks[entry]["parameters"] == signatures[name]["parameters"],
                "entry signature mismatch " + name)
        blocks_by_function[name] = blocks

    calls, edges = [], []
    typed_instructions = 0
    for name, blocks in blocks_by_function.items():
        sig = signatures[name]
        for label, block in blocks.items():
            env = dict(block["parameters"])
            terminated = False

            def argtypes(text):
                names = arguments(text)
                require(all(value in env for value in names),
                        "undefined operand " + name + "/" + label + ": " + text)
                return [env[value] for value in names]

            def bind_edge(target, text):
                require(target in blocks, "unknown control-flow target " + target)
                require(argtypes(text) == [kind for _, kind in blocks[target]["parameters"]],
                        "control-flow types changed " + name + "/" + target)
                edges.append(dict(function=name, source=label, target=target))

            for line in block["lines"]:
                require(not terminated, "instruction after terminator " + name + "/" + label)
                jump = re.fullmatch(r"  jump (\w+)\((.*?)\)", line)
                branch = re.fullmatch(r"  branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)", line)
                ret = re.fullmatch(r"  ret\((.*?)\)", line)
                if jump:
                    bind_edge(jump[1], jump[2])
                    terminated = True
                    continue
                if branch:
                    require(branch[1] in env and env[branch[1]] == "bool", "non-bool branch")
                    bind_edge(branch[2], branch[3])
                    bind_edge(branch[4], branch[5])
                    terminated = True
                    continue
                if ret:
                    require(argtypes(ret[1]) == [sig["result"]], "return type changed")
                    terminated = True
                    continue
                instruction = re.fullmatch(
                    r"  (?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?", line)
                require(instruction is not None, "unknown instruction " + line)
                dst, kind, ignored, op, args, attrs_text = instruction.groups()
                attrs = json.loads(attrs_text) if attrs_text else {}
                types = argtypes(args)
                needed_effects = set()
                if op == "const":
                    require(not types and set(attrs) == {"value"}, "constant shape")
                    limits = dict(u64=2**64, usize=2**64, u32=2**32, u8=2**8, bool=2)
                    require(kind in limits and ((kind == "bool" and type(attrs["value"]) in (bool, int)
                            and attrs["value"] in (0, 1)) or (kind != "bool"
                            and type(attrs["value"]) is int and 0 <= attrs["value"] < limits[kind])), "constant bounds")
                    inferred = kind
                elif op == "call":
                    require(set(attrs) == {"function"} and attrs["function"] in signatures,
                            "unresolved or external call")
                    target = signatures[attrs["function"]]
                    require(types == [ty for _, ty in target["parameters"]], "call argument types")
                    inferred = target["result"]
                    needed_effects = target["effects"]
                    calls.append(dict(caller=name, block=label, callee=attrs["function"]))
                elif op == "buffer.len":
                    require(types in (["readbuf"], ["mutbuf"]) and not attrs, "buffer.len types")
                    inferred = "usize"
                elif op == "buffer.load":
                    require(types == ["readbuf", "usize"] and not attrs, "buffer.load types")
                    inferred = "u8"
                    needed_effects = {"read", "trap"}
                elif op == "buffer.store":
                    require(types == ["mutbuf", "usize", "u8"] and not attrs, "buffer.store types")
                    inferred = None
                    needed_effects = {"write", "trap"}
                elif op.startswith("compare."):
                    require(op in {"compare.eq", "compare.ne", "compare.lt", "compare.le",
                                   "compare.gt", "compare.ge"}
                            and len(types) == 2 and types[0] == types[1]
                            and types[0] in {"u64", "u32", "u8", "usize", "bool"}
                            and not attrs, "comparison types")
                    inferred = "bool"
                elif op in {"bool.and", "bool.or"}:
                    require(types == ["bool", "bool"] and not attrs, "binary boolean types")
                    inferred = "bool"
                elif op == "bool.not":
                    require(types == ["bool"] and not attrs, "bool.not types")
                    inferred = "bool"
                elif op == "select":
                    require(len(types) == 3 and types[0] == "bool" and types[1] == types[2]
                            and types[1] in {"u64", "u32", "u8", "usize", "bool"} and not attrs,
                            "select types")
                    inferred = types[1]
                elif op in {"int.add.wrap", "int.sub.wrap", "int.mul.wrap",
                            "int.shl.checked", "int.shr.checked", "bit.and", "bit.or"}:
                    require(len(types) == 2 and types[0] == types[1]
                            and types[0] in {"u64", "u32", "u8", "usize"} and not attrs,
                            "integer operation types")
                    inferred = types[0]
                    if op.endswith(".checked"):
                        needed_effects = {"trap"}
                elif op == "int.cast":
                    require(len(types) == 1 and types[0] in {"u64", "u32", "u8", "usize"}
                            and kind in {"u64", "u32", "u8", "usize"}
                            and attrs == {"mode": "wrap"}, "cast types")
                    inferred = kind
                else:
                    raise ValueError("operation outside the bounded source contract: " + op)
                require(needed_effects <= sig["effects"], "undeclared effect " + name)
                if ignored:
                    require(inferred is None, "unexpected ignored scalar result")
                else:
                    require(inferred == kind and dst not in env, "result type or SSA name")
                    env[dst] = kind
                typed_instructions += 1
            require(terminated, "unterminated block " + name + "/" + label)
        reachable = {sig["entry"]}
        while True:
            expanded = reachable | {edge["target"] for edge in edges
                                    if edge["function"] == name and edge["source"] in reachable}
            if expanded == reachable:
                break
            reachable = expanded
        require(reachable == set(blocks), "unreachable block " + name)

    adjacency = {name: {row["callee"] for row in calls if row["caller"] == name}
                 for name in signatures}
    def visit(name, active, finished):
        require(name not in active, "recursive source call graph")
        if name in finished:
            return
        for child in adjacency[name]:
            visit(child, active | {name}, finished)
        finished.add(name)
    completed = set()
    for name in signatures:
        visit(name, set(), completed)
    text = source.decode("ascii")
    require(text.startswith("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"),
            "source profile/export header")
    require(not re.search(r"(?m)^import", text), "external import introduced")
    require(not any(op in text for op in ("borrow.", "loan.", "view.", "x86.", "memory.")),
            "operator outside the released bounded source subset")
    require({name for name, body in bodies.items() if "buffer.store(" in body}
            == {"elf_accounting_store64", "mm_policy_copy_observations"}
            and text.count("buffer.store(") == 2, "unexpected store owner")
    require({name for name, body in bodies.items() if "buffer.load(" in body}
            == {"mm_policy_copy_observations", "elf_accounting_admit", "read16",
                "layout_read", "brk_read_word"}, "unexpected load owner")
    public = signatures[EXPORT]["parameters"]
    require([kind for _, kind in public] == ["readbuf", "readbuf", "mutbuf"]
            and sum(2 if kind in {"readbuf", "mutbuf"} else 1 for _, kind in public) == 6,
            "public transport exceeds six released argument words")
    public_reachable = {EXPORT}
    while True:
        expanded = public_reachable | {child for name in public_reachable for child in adjacency[name]}
        if expanded == public_reachable:
            break
        public_reachable = expanded
    return dict(functions=len(bodies), blocks=sum(map(len, blocks_by_function.values())),
                public_reachable_function_names=sorted(public_reachable),
                reuse_only_function_names=sorted(set(bodies) - public_reachable),
                indented_statement_lines=sum(line.startswith("  ") for line in text.splitlines()),
                typed_instructions=typed_instructions, local_call_sites=len(calls),
                control_flow_edges=len(edges), external_imports=0,
                all_calls_and_edges_type_checked=True, all_blocks_reachable=True,
                recursive_source_calls=False, function_names=list(bodies),
                calls=calls, edges=edges)

DOCUMENT = r'''# Inactive MM-policy payload from a complete ELF and explicit observations

The source component `native_disk_init_mm_policy_payload` builds one 192-byte
private data record. It retains the complete frozen ELF admission and fixed
layout rules, distinguishes the admitted data file end from the BSS memory end,
and joins that accounting with a validated bounded brk state, two resource-limit
pairs, VM-generation observations and two locking observations.

This is a data producer under explicit trusted-caller preconditions. It does
not resolve a current task, authenticate an MM, hold a lifetime reference,
acquire a lock, enforce a resource limit, or authorize a capability. An input
address, PID, generation or canonical Boolean is not authority. There is no
capability or "authorized" field and no default locking value.

The authored source SHA256 is `SOURCE_SHA256_TOKEN`. Its source graph has
COUNTS_TOKEN. These are static source counts. Native compilation, subject/library
execution, guest execution and runtime activation remain unqualified by this
source package.

## Public transport

The fixed public signature is:

```text
native_disk_init_mm_policy_payload(
    image: readbuf,
    observed: readbuf,
    payload: mutbuf
) -> u32
effects(read, write, trap)
```

The complete ELF input is 176 through 65,536 bytes. The observation packet is
exactly 144 bytes and the output is exactly 192 bytes. All are real, stable,
resident allocations for the whole call. The two readonly inputs may alias
each other. The mutable output must be disjoint from both readonly roots and
active frames, and must have one exclusive writer with no concurrent observer.

The released `hepta.hia.program.link-views.v1` compiler consumes six machine
argument words for these three views. Its existing lock and capacities are
unchanged. The program uses no subview instruction, allocation, external import,
privileged instruction or native terminal. Bounded base-offset readers provide
the private reuse interface.

## Exact record fields and units

Every field is one little-endian u64. The output consists of the original
48-byte ELF-accounting record followed by all 144 observation bytes, unchanged.

| Output offset | Observation offset | Field | Units or source |
| ---: | ---: | --- | --- |
| 0 | - | ELF magic HIELFAC1 | Format discriminator |
| 8 | - | ELF version 1 | Format |
| 16 | - | start_data | Admitted virtual address |
| 24 | - | end_data | Admitted p_vaddr + p_filesz maximum |
| 32 | - | start_brk | PAGE_ALIGN of admitted p_vaddr + p_memsz maximum |
| 40 | - | elf_memory_end | Admitted memory end before page alignment |
| 48 | 0 | brk magic HIABRK01 | Original format |
| 56 | 8 | brk version 1 | Original format |
| 64 | 16 | brk epoch | Byte-break history |
| 72 | 24 | minimum_break | Virtual address |
| 80 | 32 | current_break | Virtual address |
| 88 | 40 | absolute_address_ceiling | Virtual address, legacy resource_byte_limit field |
| 96 | 48 | heap_arena_start | Virtual address |
| 104 | 56 | heap_arena_end | Exclusive virtual address |
| 112 | 64 | DATA soft | Bytes, not an address |
| 120 | 72 | DATA hard | Bytes, not an address |
| 128 | 80 | MEMLOCK soft | Bytes |
| 136 | 88 | MEMLOCK hard | Bytes |
| 144 | 96 | global mapping epoch | Existing shared-VM history |
| 152 | 104 | anonymous generation | Existing mmap book history |
| 160 | 112 | heap generation | Existing heap book history |
| 168 | 120 | active anonymous table | 0/1 table selector |
| 176 | 128 | locked_vm_pages | Caller observation, pages |
| 184 | 136 | default_locked | Caller observation, canonical 0/1 encoding |

The fixed accepted image is ET_EXEC, zero bias, two PT_LOAD records and no
randomized break. Its data starts at 0x40004000 and its memory ends at
0x40008000. The actual data file size remains derived from the same complete
image. An all-BSS data segment has end_data equal to start_data, while start_brk
still reflects memory size. A caller cannot substitute three numeric ELF
accounting fields for this image admission.

The original brk validator remains logically unchanged. A mechanical base
argument adapts its eight word reads; the original reader is retained verbatim.
The additional fixed-profile checks require minimum_break and arena_start to be
0x40008000 and arena_end to be 0x40048000. The old absolute ceiling remains
inside that arena and is never converted into a byte soft limit.

Each soft limit must be unsigned-less-than-or-equal to its corresponding hard
limit. Zero, UINT64_MAX and a soft limit below existing usage remain
representable. Neither pair is compared with current_break, the absolute
ceiling or inferred data usage. The record is not a setrlimit/prlimit request,
and pair validity does not authorize a hard-limit increase.

The generation projection requires nonzero anonymous and heap generations,
a nonoverflowing `global = anonymous + (heap - 1)`, and
`active = (anonymous - 1) & 1`. It also retains the existing shared-VM
projection `heap_generation <= brk_epoch` and
`heap_generation == 1 => current_break == 0x40008000`.
This validates the supplied projection, not the complete 5,184-byte owner
union, page tables or physical backing. An exhausted but valid epoch may be
copied; this component increments no generation.

locked_vm_pages is retained at full width without deriving it from the mmap
book, heap book or PMM allocation count. Those are different kinds of
accounting. default_locked is checked only for canonical encoding. Its truth
must come from the actual MM policy owner; zero is not silently supplied to
skip a locking check.

## Refusal and publication order

The public function checks exact shapes, then all observation constraints.
It next calls the unchanged complete ELF admission, original fixed-header
profile and original layout policy, in that order. Only then does the original
accounting publisher write output bytes 0 through 47. A fixed loop copies
observation bytes 0 through 143 into output bytes 48 through 191.

All ordinary status refusals precede the first output store. Both inputs
remain readonly on every path. Successful output covers every byte, including
all original brk fields and both limit pairs. The input packet need not be
pre-zeroed and the old output is not required to be empty.

The two publication routines have no fallible decision after their stores
begin under the stated allocation and stability preconditions. The copy loop
has indices 0 through 143, so the maximum output index is 191. This is a
source-level bounds argument, not observed native behavior or a hardware-fault
rollback claim.

| Status | Public builder meaning |
| ---: | --- |
| 0 | Complete 192-byte payload written |
| 1 through 13 | Original complete ELF admission refusal, unchanged |
| 64 | Original fixed program-header geometry refusal |
| 65 | Original fixed layout refusal |
| 128 | Root shape refusal |
| 129 | Original brk-state or added fixed heap geometry refusal |
| 130 | DATA or MEMLOCK soft/hard pair order refusal |
| 131 | VM-generation projection refusal |
| 132 | default_locked is outside 0/1 |

These are private u32 component diagnostics, not Linux syscall results.
There is no partial-success status and no physical commit result. The complete
record is written bytewise; no magic word creates atomic publication. The
caller must hold the appropriate guard throughout every read and copy.

## Private format-validation interface

The same source includes five functions for exact reuse by the separate,
inactive task/MM policy lifetime component:

```text
mm_policy_payload_format_validate(root:readbuf, base:usize) -> u32
mm_policy_observations_validate(root:readbuf, base:usize) -> u32
mm_policy_brk_valid_state(root:readbuf, base:usize) -> bool
mm_policy_read_word(root:readbuf, base:usize, offset:usize) -> u64
brk_read_word(buffer:readbuf, at:usize) -> u64
```

The first validator checks a 192-byte interval and the second checks a 144-byte
interval. Both first establish sufficient root length and then
`base <= length - extent`, before any payload read. The format validator
reuses the observation validator at base+48. This admits the agreed lifetime
proposal payload at base 128 in a 320-byte root and the stored payload at base
160 in a 352-byte root without requiring an unsupported subview operation.

The brk validator and offset reader are private callees of those checked
paths; their bounds rely on the preceding interval checks. They are not
independent arbitrary-address APIs. The final original word reader is
unchanged. Function hashes and the precise brk adaptation are recorded in the
ABI and derivation.

The format validator additionally checks the complete six-word ELF record:
fixed magic/version/start_data/start_brk/memory_end, and end_data between the
fixed data start and memory end. It returns private status 133 for an
inconsistent ELF record. It cannot establish that those numeric fields came
from an admitted image. Only the public builder performs complete ELF
admission. The format validator is a reuse-only private function, not an
additional public export or a function executed by the public builder.

## Real producer and lifetime obligations

The source audit is pinned to HeptaKernel commit
`ca1ff26fa72498891a666b31bd0fc8cc703a75b3`. It found these concrete boundaries:

| Data or association | Existing producer or field | Remaining actual caller obligation |
| --- | --- | --- |
| Accepted ELF accounting | native_disk_init_elf_accounting; complete input image | Hold the same admitted executable image and bind it to the selected task/MM lifetime |
| Current brk state | shared-VM context [752,816) | Obtain it from the MM-owned context under the same guard as all other observations |
| Mapping projection | context offsets 360, 272, 8752 and 280 | Validate the complete live shared owner/context; these four integers alone cannot authenticate it |
| DATA/MEMLOCK pairs | Existing DATA snapshot represents a supplied pair; no live group limit owner | Resolve the same task's limit owner, serialize updates, and provide both actual pairs |
| locked_vm/default_locked | No live producer in the current bounded VM ABI | Add an MM accounting/flag owner; do not infer defaults from allocation geometry |
| Task incarnation | task-terminal ledger128 carries parent/child incarnations | Authenticate the actual executing child and keep its lifetime pinned |
| Current process state | frame bridge's process32 has state/status/syscall/cleanup only | It is not a task/MM identity or a resource-policy root |
| Scheduler generation | IRQ frame publication selects a frame slot | It is not a task incarnation, MM identity or limit generation |

The relevant current sources are
[src/x86_vfs_frame_bridge.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ca1ff26fa72498891a666b31bd0fc8cc703a75b3/src/x86_vfs_frame_bridge.hepta),
[src/task_terminal_wait.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ca1ff26fa72498891a666b31bd0fc8cc703a75b3/src/task_terminal_wait.hepta),
and
[src/disk_init_shared_vm_coordinator.hepta](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ca1ff26fa72498891a666b31bd0fc8cc703a75b3/src/disk_init_shared_vm_coordinator.hepta).
In the last source, sc_global_valid, ac_state and sc_heap_state define the
projection used here; native_disk_init_brk_syscall still has no current-task,
resource-limit or credential resolver.

The intended future producer sequence is to resolve and pin the real current
task/MM and associated limit/credential roots, hold exclusive serialization,
validate the live owner union/context, capture the observation packet, build
this payload from the same immutable executable image, and publish or replace
the private lifetime record while retaining that guard. A later consumer must
check the complete expected record and maintain the same protected lifetime
through its policy decision. Detached snapshots cannot authorize later work.

The separate lifetime component may advance a checked private association
epoch, retain a tombstone and reject a stale expected record. That counter is
neither an MM identity nor the existing global mapping epoch, brk epoch, live
limit generation or credential generation. Those real producer/lifecycle
associations remain open. Comparing two unauthenticated buffers, pointers,
PID numbers or generation values cannot establish them.

Linux's actual owners are distinct: the pinned task_struct references its MM
and signal state; limits reside in signal_struct, while MM accounting carries
start_data/end_data/start_brk/brk/locked_vm and the default VMA flags. The
pinned do_prlimit uses a task lifetime reference and serialization, permits
soft limits below current use, and separately checks permission for a hard
limit increase. capable(CAP_IPC_LOCK) derives from current credentials and
namespace policy. No input Boolean here replaces any of those mechanisms.

Primary source references are pinned to Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
[mm/mmap.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mmap.c),
[kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c),
[include/linux/mm_types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm_types.h),
[include/linux/sched/signal.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/signal.h),
and
[kernel/capability.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/capability.c).
This proposed exclusive snapshot protocol is a bounded implementation choice,
not a claim that Linux uses one atomic cross-domain snapshot.

## Reproduction and evidence boundary

```sh
python3 -I -S -B tools/author_disk_init_mm_policy_payload.py --check
```

The deterministic author checks frozen source/ABI/compiler-lock identities,
reconstructs the source, resolves every SSA operand, type-checks all calls and
control-flow edges, checks effects and fixed interval/copy-loop assertions, and
rereads inputs and
generated text. It preserves nine original ELF helper bodies and the complete
original word reader, and reverses the mechanical brk base adaptation to
confirm its original predicates.

It does not interpret the HIA program, call a compiler or linker, load a native
library, run a subject or guest, change the shared VM/runtime route, or update
any coverage level. A separate source-model check, compilation receipt or
native qualification must retain its own identity and cannot be inferred from
this author's PASS. Actual MM/task ownership, concurrent snapshot safety,
resource-limit enforcement, capability checks, physical effects, complete
caller stacks and syscall/architectural return remain unqualified. Full Linux
acceptance remains HOLD.
'''

def compose(frozen):
    elf_functions = functions(frozen["src/disk_init_elf_accounting.hepta"])
    brk_functions = functions(frozen["src/disk_init_brk_plan.hepta"])
    require([name for name in elf_functions if name != "native_disk_init_elf_accounting"]
            == ELF_HELPERS, "retained ELF helper set changed")
    retained_elf = "".join(elf_functions[name] for name in ELF_HELPERS)
    original_brk = brk_functions["brk_valid_state"]
    adapted_brk = original_brk.replace(
        "fn brk_valid_state(state:readbuf)",
        "fn mm_policy_brk_valid_state(state:readbuf,base:usize)").replace(
        "block start(state:readbuf)", "block start(state:readbuf,base:usize)")
    pattern = r'call\(state,(\w+)\) \{"function":"brk_read_word"\}'
    adapted_brk, changes = re.subn(pattern,
        lambda match: 'call(state,base,' + match[1] + ') {"function":"mm_policy_read_word"}',
        adapted_brk)
    require(changes == 8, "brk reader adaptation count")
    reversed_brk = adapted_brk.replace(
        "fn mm_policy_brk_valid_state(state:readbuf,base:usize)",
        "fn brk_valid_state(state:readbuf)").replace(
        "block start(state:readbuf,base:usize)", "block start(state:readbuf)")
    reversed_brk, reversed_changes = re.subn(
        r'call\(state,base,(\w+)\) \{"function":"mm_policy_read_word"\}',
        lambda match: 'call(state,' + match[1] + ') {"function":"brk_read_word"}',
        reversed_brk)
    require(reversed_changes == 8 and reversed_brk == original_brk,
            "original brk predicates or control flow changed")
    source = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"
              + AUTHORED + retained_elf + adapted_brk + brk_functions["brk_read_word"]).encode("ascii")
    bodies = functions(source)
    require(all(bodies[name] == elf_functions[name] for name in ELF_HELPERS),
            "retained ELF function bytes differ")
    require(bodies["brk_read_word"] == brk_functions["brk_read_word"],
            "original word reader changed")
    graph = static_graph(source)
    wanted_counts = dict(functions=16, blocks=98, indented_statement_lines=797,
                         typed_instructions=699, local_call_sites=89, control_flow_edges=100)
    require(all(graph[name] == value for name, value in wanted_counts.items()),
            "fixed source graph changed")
    require(graph["reuse_only_function_names"] == ["mm_policy_payload_format_validate"],
            "unexpected reuse-only private function")
    public_calls = [row for row in graph["calls"] if row["caller"] == EXPORT]
    require([(row["block"], row["callee"]) for row in public_calls] == [
        ("observations", "mm_policy_observations_validate"),
        ("admission", "elf_accounting_admit"),
        ("header", "elf_accounting_header_profile"),
        ("layout", "layout_policy"),
        ("publish", "elf_accounting_publish"),
        ("publish", "mm_policy_copy_observations")],
        "public validation/publication sequence changed")
    for name in PRIVATE_HELPERS:
        require("buffer.store(" not in bodies[name] and "effects(read,trap)" in bodies[name],
                "readonly private helper gained a store")
    require('size:usize = const() {"value":144}' in bodies["mm_policy_copy_observations"]
            and 'output_prefix:usize = const() {"value":48}' in bodies["mm_policy_copy_observations"]
            and "compare.lt(loop_index,size)" in bodies["mm_policy_copy_observations"]
            and "int.add.wrap(byte_index,unit)" in bodies["mm_policy_copy_observations"],
            "fixed 144-byte copy bound changed")

    elf_abi = json.loads(frozen["compatibility/disk-init-elf-accounting-abi.json"])
    brk_abi = json.loads(frozen["compatibility/disk-init-brk-plan-abi.json"])
    vm_contract = json.loads(frozen["compatibility/disk-init-shared-vm-coordinator-contract.json"])
    views_lock = json.loads(frozen["compatibility/hia-link-views-toolchain-lock.json"])
    require(elf_abi["source_sha256"] == sha(frozen["src/disk_init_elf_accounting.hepta"])
            and elf_abi["record"]["bytes"] == 48
            and elf_abi["fixed_profile"]["start_data"] == 1073758208
            and elf_abi["fixed_profile"]["start_brk"] == 1073774592
            and elf_abi["linux_basis"]["commit"] == LINUX_COMMIT,
            "frozen accepted-image contract changed")
    require(brk_abi["source_sha256"] == sha(frozen["src/disk_init_brk_plan.hepta"])
            and brk_abi["state"]["bytes"] == 64
            and brk_abi["state"]["fields"] == dict(
                magic=0, version=8, epoch=16, minimum_break=24, current_break=32,
                resource_byte_limit=40, heap_arena_start=48, heap_arena_end=56),
            "original brk record changed")
    context = vm_contract["context"]
    require(context["brk_state"] == [752,64] and context["global_epoch"] == 360
            and context["anonymous_generation"] == 272 and context["anonymous_active"] == 280
            and context["heap_book"] == [8736,544]
            and context["official_combined_owner"] == [4096,5184]
            and vm_contract["epoch"]["expression"] == "anonymous_generation + (heap_generation - 1)",
            "VM observation projection changed")
    require(views_lock["profile"] == PROFILE and views_lock["metadata_contract"] == 1
            and views_lock["compiler_sha256"] ==
            "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
            "released views lock changed")
    capacity = views_lock["link_payload_limits"]
    require(graph["functions"] <= capacity["functions"] and graph["blocks"] <= capacity["blocks"]
            and graph["indented_statement_lines"] <= capacity["instructions"],
            "source exceeds the unchanged released capacity")

    observation_specs = [
        ("brk.magic","format"), ("brk.version","format"), ("brk.epoch","byte-break epoch"),
        ("brk.minimum_break","virtual address"), ("brk.current_break","virtual address"),
        ("brk.absolute_address_ceiling","virtual address"),
        ("brk.heap_arena_start","virtual address"), ("brk.heap_arena_end","exclusive virtual address"),
        ("data_soft","bytes"), ("data_hard","bytes"), ("memlock_soft","bytes"), ("memlock_hard","bytes"),
        ("mapping_epoch","mapping epoch"), ("anonymous_generation","anonymous book generation"),
        ("heap_generation","heap book generation"), ("anonymous_active","table selector"),
        ("locked_vm_pages","pages"), ("default_locked","0/1 data encoding, not authority")]
    observations = [dict(name=name, offset=8*i, bytes=8, units=units)
                    for i,(name,units) in enumerate(observation_specs)]
    elf_fields = [dict(name="elf."+row["name"], offset=row["offset"], bytes=8,
                       units="format" if row["offset"] < 16 else "virtual address")
                  for row in elf_abi["record"]["fields"]]
    payload_fields = elf_fields + [dict(row, offset=row["offset"]+48,
                                       observed_offset=row["offset"]) for row in observations]
    require([row["offset"] for row in observations] == list(range(0,144,8))
            and [row["offset"] for row in payload_fields] == list(range(0,192,8)),
            "record field coverage")
    helper_identities = {name:dict(bytes=len(bodies[name].encode("ascii")),
                                  sha256=sha(bodies[name].encode("ascii")))
                         for name in PRIVATE_HELPERS}
    retained = dict(
        elf_source="src/disk_init_elf_accounting.hepta",
        unchanged_elf_helpers={name:sha(elf_functions[name].encode("ascii")) for name in ELF_HELPERS},
        original_public_entry_replaced=True,
        original_public_entry_sha256=sha(elf_functions["native_disk_init_elf_accounting"].encode("ascii")),
        public_entry_delta="New root shapes/observation gate precede the same complete ELF admission/header/layout; original publisher writes the first 48 bytes of the larger output.",
        brk_source="src/disk_init_brk_plan.hepta",
        original_brk_validator_sha256=sha(original_brk.encode("ascii")),
        adapted_brk_validator_sha256=sha(adapted_brk.encode("ascii")),
        brk_adaptation="Definition/entry receive base:usize; eight calls pass base through mm_policy_read_word. Every original field predicate, constant and CFG edge is unchanged.",
        brk_adaptation_reversed_exactly=True,
        original_reader_sha256=sha(brk_functions["brk_read_word"].encode("ascii")),
        original_reader_unchanged=True)
    scope = dict(
        source_and_static_derivation_only=True, native_compilation=False, native_entries_executed=0,
        native_libraries_loaded=0, native_prelink_entries_executed=0, privileged_executions=0,
        guest_executions=0, runtime_activation=False, shared_vm_integrated=False,
        process_identity_authenticated=False, actual_MM_identity_implemented=False,
        real_current_task_resolver_implemented=False, lifetime_reference_owner_implemented=False,
        same_task_MM_live_association_authenticated=False, live_limit_generation_available=False,
        actual_locked_vm_producer_implemented=False, actual_default_locked_producer_implemented=False,
        capability_authentication_performed=False, concurrent_snapshot_qualified=False,
        atomic_publication_qualified=False, physical_ownership_qualified=False,
        physical_effects_qualified=False, resource_limit_enforcement=False,
        full_runtime_stack_qualified=False, syscall_12_qualified=False,
        architectural_return_qualified=False, full_linux_acceptance="HOLD")
    preconditions = [
        "All declared roots are stable resident allocations throughout the entire synchronous call.",
        "Readonly roots may alias each other; mutable output is disjoint from both inputs and active frames.",
        "The caller owns output exclusively and admits no concurrent observer or writer during byte stores.",
        "A future trusted producer supplies observations from the same pinned task/MM and matching limit/MM-accounting owners under one continuing serialization protocol.",
        "Complete ELF byte admission does not establish which process/MM owns the image; that association requires the real executable/lifetime owner.",
        "Observed generation values and canonical default_locked encoding are data consistency fields, not kernel credentials, locks or proof of freshness.",
        "No default capability or locking fact is supplied; locked_vm is not inferred from heap/mmap/PMM occupancy.",
        "The private format validator establishes format only; only the public builder checks the complete ELF bytes."]
    abi = dict(
        schema="heptakernel.disk-init-mm-policy-payload-abi.v1",
        status="AUTHORED_SOURCE_AND_STATIC_DERIVATION_ONLY", source=SOURCE_PATH,
        source_sha256=sha(source), profile=PROFILE, export=EXPORT,
        parameters=["readbuf","readbuf","mutbuf"], result="u32", effects=["read","write","trap"],
        machine_argument_words=6, imports=[],
        roots=dict(image=dict(bytes_min=176,bytes_max=65536,complete_image=True,readonly=True),
                   observations=dict(bytes=144,readonly=True), payload=dict(bytes=192,readonly=False)),
        observations=dict(bytes=144,encoding="little-endian-u64",fields=observations,
                          facts_authenticated=False,fields_are_not_an_authorized_policy_update=True),
        payload=dict(bytes=192,encoding="little-endian-u64",fields=payload_fields,
                     elf_record=[0,48],complete_observation_copy=[48,144],
                     public_success_writes_all_bytes=True,ordinary_refusal_preserves_all_roots=True,
                     original_output_need_not_be_zero=True,atomic_publication=False),
        fixed_geometry=dict(start_data=1073758208,start_brk=1073774592,memory_end=1073774592,
                            minimum_break=1073774592,arena_start=1073774592,arena_end=1074036736,
                            p_filesz_and_p_memsz_distinct=True),
        rules=dict(original_brk_predicates_retained=True,
                   limit_pairs="Each soft <= its hard, unsigned; no comparison against addresses or current usage.",
                   infinity_u64_decimal="18446744073709551615", zero_limits_representable=True,
                   lowered_limits_below_usage_representable=True, absolute_ceiling_is_not_a_soft_limit=True,
                   mapping_epoch="anonymous_generation + (heap_generation - 1), without overflow",
                   anonymous_active="(anonymous_generation - 1) & 1",
                   heap_generation_not_ahead_of_brk_epoch=True,
                   initial_heap_generation_implies_initial_current_break=True,
                   maximum_epochs_readable=True,epochs_incremented=False,
                   default_locked="Encoding must be 0 or 1; its truth is not authenticated.",
                   locked_vm="Full u64 page count retained unchanged; no PMM or book-count derivation.",
                   capability_parameters=0),
        status_codes=dict(success=0,retained_ELF_admission="original u32 values 1 through 13",
                          fixed_headers=64,fixed_layout=65,shape=128,brk=129,limit_pairs=130,
                          VM_projection=131,locking_encoding=132,linux_errno=False),
        private_format_validator=dict(name=PRIVATE_HELPERS[0],result="u32",
            parameters=["readbuf","usize"],extent=192,
            shapes="length >= 192, base <= length - 192 before any read",
            observed_subinterval=[48,144],ELF_fields_status=133,
            image_provenance_authenticated=False,public_builder_calls_this_helper=False,
            reuse_payload_bases=dict(proposed320=128,record352=160),
            all_helpers=helper_identities),
        validation_order=["public shapes","original brk validator","fixed heap geometry",
                          "two unsigned limit pairs","nonwrapping VM projection and parity",
                          "canonical locking encoding","complete retained ELF admission",
                          "original fixed headers","original fixed layout",
                          "original ELF48 publisher","copy exact observations144"],
        retained=retained, source_inputs=PINNED,
        compiler=dict(lock="compatibility/hia-link-views-toolchain-lock.json",
                      compiler_sha256=views_lock["compiler_sha256"],capacity_unchanged=True,
                      source_limits=capacity,source_counts=wanted_counts,
                      source_expressibility_only=True,subview_operators_used=False),
        expected_metadata_not_observed=dict(magic="HIALVW01",version=1,contract=1,records=1,
            kind=2,parameters=[6,6,7],result=3,effects=14,external_call_sites=0),
        same_owner_protocol="External real owner resolves/pins/serializes roots; this builder produces data, and a separate private association epoch never becomes task/MM/credential authority.",
        caller_preconditions=preconditions,scope=scope,
        baseline=dict(repository="TrillionniumFoundation/HeptaKernel",commit=BASE_COMMIT,
                      linux_repository="gregkh/linux",linux_commit=LINUX_COMMIT))
    abi_raw = json_bytes(abi)

    proof = dict(
        schema="heptakernel.disk-init-mm-policy-payload-static-proof.v1",
        status="SOURCE_STATIC_DERIVATION_ONLY",
        source=SOURCE_PATH, source_sha256=sha(source), abi_sha256=sha(abi_raw),
        baseline=dict(heptakernel_commit=BASE_COMMIT, linux_commit=LINUX_COMMIT),
        checks=dict(
            frozen_dependencies_exact=True, public_export_unique=True,
            source_profile_unchanged=True, no_external_imports=True,
            calls_and_control_flow_edges_type_checked=True,
            every_SSA_operand_resolved=True, declared_effects_checked=True,
            every_function_block_structurally_reachable=True,
            recursive_calls=False, unsupported_subview_operators=False,
            released_compiler_capacity_unchanged=True,
            public_machine_argument_words=6,
            retained_original_ELF_helpers_byte_identical=True,
            original_brk_validator_recovered_by_reversing_adapter=True,
            original_brk_word_reader_byte_identical=True,
            private_reuse_helper_is_not_additional_export=True),
        source_graph=graph,
        private_helper_identities=helper_identities,
        retained=retained,
        interval_derivation=[
            dict(name="observation packet", extent=144,
                 preceding_guards=["root_length >= 144", "base <= root_length - 144"],
                 largest_word_offset=136, largest_byte_offset=143,
                 consequence="base + 136 + 7 <= root_length - 1; every reader addition is nonwrapping"),
            dict(name="payload format", extent=192,
                 preceding_guards=["root_length >= 192", "base <= root_length - 192"],
                 ELF_word_offsets=list(range(0,48,8)),
                 observation_interval=[48,144], largest_byte_offset=191,
                 consequence="base + 48 is nonwrapping and its complete 144-byte observation interval remains in the root"),
            dict(name="public observation copy", input_extent=144, output_extent=192,
                 index_initial=0,index_limit_exclusive=144,increment=1,output_prefix=48,
                 input_indices=[0,143],output_indices=[48,191],
                 consequence="all copied bytes are within admitted roots; loop terminates at 144 without wrap"),
            dict(name="retained word reader", byte_index_initial=0,byte_index_limit_exclusive=8,
                 increment=1,shift_multiplier=8,maximum_shift=56,
                 consequence="eight retained byte reads reconstruct one little-endian u64 under the enclosing interval guard"),
            dict(name="complete ELF image",image_minimum=176,image_maximum=65536,
                 retained_admission=True,retained_fixed_header_profile=True,
                 retained_layout=True,retained_accounting_publisher=True,
                 consequence="all original file-span and segment admission checks precede the original publisher on the same input root")],
        publication_derivation=dict(
            readonly_input_names=["image","observed"],
            observations_checked_before_ELF_admission=True,
            public_call_sequence=[row["callee"] for row in public_calls],
            public_calls_by_block=[dict(block=row["block"],callee=row["callee"]) for row in public_calls],
            store_owner_functions=["elf_accounting_store64","mm_policy_copy_observations"],
            ordinary_refusal_precedes_all_output_stores=True,
            first_public_write_stage="publish",
            successful_output_intervals=[[0,48],[48,144]],
            output_bytes_written=192,
            original_output_need_not_be_zero=True,
            post_store_status="Both publication routines return u32 zero only under the admitted stable allocation preconditions.",
            magic_is_not_atomic_publication=True,
            observations_are_copied_under_continuing_stability=True,
            full_observation_packet_not_captured_before_first_store=True,
            hardware_fault_rollback_not_established=True),
        ELF_and_brk_derivation=dict(
            complete_input_required=True,
            file_and_memory_ends_derived_separately=True,
            accounting_expression=dict(
                start_data="max(code p_vaddr, data p_vaddr)",
                end_data="max(code p_vaddr + p_filesz, data p_vaddr + p_filesz)",
                memory_end="max(code p_vaddr + p_memsz, data p_vaddr + p_memsz)",
                start_brk="PAGE_ALIGN(memory_end) within the fixed ET_EXEC/zero-bias/nonrandomized profile"),
            fixed_values=dict(start_data=1073758208,start_brk=1073774592,
                              memory_end=1073774592,arena_start=1073774592,arena_end=1074036736),
            brk_absolute_ceiling_retained=True,
            brk_absolute_ceiling_not_reinterpreted_as_RLIMIT_DATA=True,
            unsigned_pair_order_only=True,
            soft_below_current_usage_allowed=True,
            zero_and_u64_max_limits_retained=True,
            no_resource_admission_decision=True),
        generation_derivation=dict(
            existing_VM_projection_only=True,
            both_book_generations_nonzero=True,
            mapping_sum_nonwrapping=True,
            mapping_expression="anonymous_generation + (heap_generation - 1)",
            active_expression="(anonymous_generation - 1) & 1",
            heap_generation_le_brk_epoch=True,
            heap_generation_one_implies_initial_break=True,
            maximum_valid_epochs_readable=True,
            epoch_increments=0,
            separate_private_association_epoch_not_present_in_payload=True,
            full_owner_union_not_checked=True,
            stale_live_owner_not_detected_by_format=True),
        producer_mapping=[
            dict(field="complete image",existing="disk_init_elf_accounting complete readonly image",
                 missing="actual selected task/MM executable association and lifetime pin"),
            dict(field="brk64",existing="shared VM context [752,816)",
                 missing="same-MM authenticated context and continuing serialization"),
            dict(field="global/anonymous/heap/active",existing="context offsets 360/272/8752/280",
                 missing="complete owner/context validation; these values alone carry no ownership"),
            dict(field="DATA/MEMLOCK pairs",existing="explicit supplied limits; no live group-limit owner in this ABI",
                 missing="current task limit-owner resolution, lifetime and update serialization"),
            dict(field="locked_vm_pages/default_locked",existing="explicit observations only",
                 missing="real MM accounting/default-VMA-flags producer"),
            dict(field="task incarnation",existing="complete task-terminal ledger128",
                 missing="actual active-task binding and MM lifetime ownership"),
            dict(field="process32",existing="state/status/syscall/cleanup only",
                 missing="task identity, incarnation, MM and policy-owner roots")],
        caller_preconditions=preconditions,scope=scope)
    document = DOCUMENT.replace("SOURCE_SHA256_TOKEN", sha(source)).replace(
        "COUNTS_TOKEN",
        "16 functions, 98 blocks, 699 typed instructions, 89 local call sites and 100 control-flow edges")
    require("SOURCE_SHA256_TOKEN" not in document and "COUNTS_TOKEN" not in document,
            "unresolved generated documentation token")
    outputs = {SOURCE_PATH:source, ABI_PATH:abi_raw, PROOF_PATH:json_bytes(proof),
               DOC_PATH:document.encode("ascii")}
    require(all(raw.endswith(b"\n") and b"\r" not in raw for raw in outputs.values()),
            "noncanonical generated text")
    return outputs, graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--check", action="store_true")
    choice.add_argument("--output-root", type=Path)
    args = parser.parse_args()
    author_path = Path(__file__).resolve()
    author_before = author_path.read_bytes()
    try:
        frozen_before = frozen_inputs()
        outputs, graph = compose(frozen_before)
        destination = ROOT if args.check else args.output_root.resolve()
        if not args.check:
            require(not destination.exists(), "--output-root must be a fresh directory")
            destination.mkdir(parents=True)
            for name, raw in sorted(outputs.items()):
                path = destination / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
        rows = {}
        for name, raw in sorted(outputs.items()):
            path = destination / name
            require(path.is_file() and not path.is_symlink(), "missing regular output " + name)
            require(path.read_bytes() == raw, "generated output differs: " + name)
            rows[name] = identity(path)
        require(frozen_inputs() == frozen_before, "input changed during source reproduction")
        require(author_path.read_bytes() == author_before, "author changed during reproduction")
        for name, raw in sorted(outputs.items()):
            require((destination / name).read_bytes() == raw, "final output changed: " + name)
        result = dict(
            schema="heptakernel.disk-init-mm-policy-payload-author.v1",
            status="PASS", operation="check" if args.check else "write-fresh",
            root=str(ROOT), output_root=str(destination),
            author=dict(path=str(author_path),bytes=len(author_before),
                        sha256=sha(author_before),git_blob=git_blob(author_before)),
            source_inputs=PINNED,
            output_files=rows,
            source_graph_counts={name:graph[name] for name in (
                "functions","blocks","typed_instructions","indented_statement_lines",
                "local_call_sites","control_flow_edges")},
            source_static_checks=True,
            complete_input_readback=True,complete_generated_output_readback=True,
            author_reread_unchanged=True,
            source_interpreter_invocations=0, compiler_invocations=0, linker_invocations=0,
            subject_native_calls=0,native_prelink_calls=0,native_libraries_loaded=0,
            privileged_executions=0,guest_executions=0,
            runtime_activation=False,full_linux_acceptance="HOLD")
        print(json.dumps(result, sort_keys=True, separators=(",",":")))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps(dict(
            schema="heptakernel.disk-init-mm-policy-payload-author.v1",
            status="FAILED", error=str(error),
            source_interpreter_invocations=0,compiler_invocations=0,linker_invocations=0,
            subject_native_calls=0,native_prelink_calls=0,native_libraries_loaded=0,
            privileged_executions=0,guest_executions=0,runtime_activation=False),
            sort_keys=True,separators=(",",":")))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
