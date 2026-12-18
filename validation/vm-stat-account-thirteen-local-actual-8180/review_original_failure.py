#!/usr/bin/env python3
"""Read the complete frozen local13 failure in place; never execute its source.
The decoded saved transcript is checked against all original objdump spans and
the original ELF .text bytes. Reported stack arithmetic and call recurrences are
checked as saved data; this is not a second Analyzer proof or runtime execution.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("assertions must remain enabled")

ROOT = Path("/tmp/heptakernel-8180-actual13-local/attempt-01")
OUT = Path("/tmp/heptakernel-8180-local13-failure-review-01")
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
FIXED = json.loads("{\"controller\":{\"bytes\":49176,\"sha256\":\"3ff64465861618f402035e5ffd3a6d3618e8cb0a2bc82a145408226c07f10d84\",\"git_blob\":\"44ee0d94ddcf65ec7fc045ae3d8ce6baa2468021\"},\"staged\":[{\"save\":\"data/input-recipe.json\",\"path\":\"validation/vm-stat-account-thirteen-stack-bound-8180/input-recipe.json\",\"identity\":{\"bytes\":72266,\"sha256\":\"089300b1a943212adf40fa8aa0a32a7072573c3da9a99f691dd37b6462856ce6\",\"git_blob\":\"e37de2c944b2fe0d4caa391c426a232967f65382\"}},{\"save\":\"data/transport.py\",\"path\":\"tools/transport_vm_account_guest_prefix_budgeted.py.in\",\"identity\":{\"bytes\":20221,\"sha256\":\"480d4dff78413b7d5674a7214383af0ba12240156d1193a9dfaab076f2ab3ffb\",\"git_blob\":\"d2e2ae1dff549b1d1b5d8b3046eecb9bcaffde98\"}},{\"save\":\"data/inspector-manifest.json\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/original-archive-manifest.json\",\"identity\":{\"bytes\":15064,\"sha256\":\"f9462e24d37902050d2d816cf15635f23ee30565aa00bff6e6fc3511ded79daf\",\"git_blob\":\"fa271d659e1a651da23a56d5005d752de0cb4182\"}},{\"save\":\"data/graph-0.b64\",\"path\":\"validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-objects-a.tar.gz.b64\",\"identity\":{\"bytes\":449061,\"sha256\":\"5f7403a772250af57b8191368025e15411e2e177d3dd7bd9776b5210286d41d7\",\"git_blob\":\"301881b18aabba25d76e7d40e1bc6309a746398e\"}},{\"save\":\"data/graph-1.b64\",\"path\":\"validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-objects-b.tar.gz.b64\",\"identity\":{\"bytes\":223257,\"sha256\":\"d9f471e29b1eaf1755f105231af4137f73a3bafdd1a6b457b7ee09de66805d29\",\"git_blob\":\"34d771ad903c236bc4ba78f5c6980047aab77380\"}},{\"save\":\"data/graph-2.b64\",\"path\":\"validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-other.tar.gz.b64\",\"identity\":{\"bytes\":2918349,\"sha256\":\"8be0b2510ed3378e1fddb99bff283bcdf09ae4df0e42211cb310df207ec55aa2\",\"git_blob\":\"dd0ea819438e1135dd5404e57d7c0d3b6e4cd2ef\"}},{\"save\":\"data/archive-part-00.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-00.b64\",\"identity\":{\"bytes\":1398105,\"git_blob\":\"7efc0477b3cebba4307bf5a9c3e4f63f3c7659ac\",\"sha256\":\"f36e5a970c46c5df3bc9a568cc71b3e9631fc80c2b71a76232841c7a87a3e251\"}},{\"save\":\"data/archive-part-01.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-01.b64\",\"identity\":{\"bytes\":1398105,\"git_blob\":\"0ad01d6a3d9a5c616174aa265d91b69179961b0a\",\"sha256\":\"869869fe09ea709d32a610e21f216882add445d7f800384a868a17e0f85bd5af\"}},{\"save\":\"data/archive-part-02.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-02.b64\",\"identity\":{\"bytes\":1398105,\"git_blob\":\"ad474897517a4ce4739f538ecb098a0fa120d8d9\",\"sha256\":\"87168ea6d6a0c87186150cea71a1c184df9a46bea82baaa05aee4a4185541ddf\"}},{\"save\":\"data/archive-part-03.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-03.b64\",\"identity\":{\"bytes\":1398105,\"git_blob\":\"e67f53712de9fb1d671e1d3733b3b2c143d3be2b\",\"sha256\":\"aa15eada5ae3d092867c38334f4741db1dbde3475b017b24636e1376de8fe444\"}},{\"save\":\"data/archive-part-04.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-04.b64\",\"identity\":{\"bytes\":1398105,\"git_blob\":\"d1f27298f01f942cea3cd6e4d478b58e722c5582\",\"sha256\":\"eef3477375a602f45ee24a9c567e55335d6f4fa6c35c8df791d85c5d264bcf81\"}},{\"save\":\"data/archive-part-05.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-05.b64\",\"identity\":{\"bytes\":1398105,\"git_blob\":\"f5585ab4161bc2382719b70622eb6e78c7b8e675\",\"sha256\":\"d3e415d5d7705676b82d2cf9b2d47d0b4dc39e7ce34b1535a4f4a8420523336d\"}},{\"save\":\"data/archive-part-06.b64\",\"path\":\"validation/vm-stat-account-new99-inspector-ci-50198039402/archive-part-06.b64\",\"identity\":{\"bytes\":818241,\"git_blob\":\"1d876e20528aee2d41557b385b9c1a861275798a\",\"sha256\":\"dc8493bc335fc2a3eb072be27bc076816d3f45ca091ee94bf4fb04d8bcecc22e\"}},{\"save\":\"inputs/support/driver.py\",\"path\":\"tools/check_disk_init_vm_stat_account_thirteen_component_stack_bound.py.in\",\"identity\":{\"bytes\":73723,\"sha256\":\"a07467b06b5fe0360d950bc4b77696e3aa45120259fe54e76af70f4da682e7d7\",\"git_blob\":\"a156c07fe865fea96803ff46f4df52911153115d\"}},{\"save\":\"inputs/support/views-helper.py\",\"path\":\"tools/check_disk_init_views_component_stack.py\",\"identity\":{\"bytes\":43635,\"sha256\":\"f462d99ca20f42ec04ebc25ac215df024a8d4fbd81b54ff6aba0cc1444586d07\",\"git_blob\":\"6e9e75f1a4e3293e481e36c28636c350fd8a39bc\"}},{\"save\":\"inputs/support/analyzer.py\",\"path\":\"tools/check_disk_init_boot_stack.py\",\"identity\":{\"bytes\":32251,\"sha256\":\"bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37\",\"git_blob\":\"21dc285a6edaff200e0207a59ad6c95a097646c6\"}},{\"save\":\"inputs/support/policy.json\",\"path\":\"compatibility/disk-init-boot-stack-abi.json\",\"identity\":{\"bytes\":2251,\"sha256\":\"a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972\",\"git_blob\":\"69d99ca24efd3b8eae23675a713657bfe5342869\"}},{\"save\":\"inputs/support/graph-independent-review.json\",\"path\":\"validation/vm-stat-account-thirteen-stack-bound-8180/inputs/graph-independent-review.json\",\"identity\":{\"bytes\":344162,\"sha256\":\"effa22eada4351465bc56611af2815b34927b7cccc738245dffcc28d33695370\",\"git_blob\":\"848e9286df4741ac91cd542c54d05c15b9d6a598\"}}],\"quota\":{\"bytes\":8676,\"sha256\":\"9284aa8b88a2a7800079e8484af2d27b9f56aeabb323bf362b00678eddebcffe\",\"git_blob\":\"a8dbf33edb0b5d0224b1d615e5c192c254c62e39\"},\"manifest\":{\"bytes\":56978,\"sha256\":\"9267826f1a37b9741635cb06b538b01591f62ef7863b8f5fcfb316a126e64eaa\",\"git_blob\":\"cd4ef447820b52b3ee2dc73ae501b78a67e9ebeb\"}}")

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def serial(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def parse_elf(raw):
    """Independent bounded ELF64 byte reader; no image mapping or project import."""
    need(len(raw) >= 64, 'short ELF')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    need(header[0][:7] == b'\x7fELF\x02\x01\x01' and header[2] == 62
         and header[3] == 1 and header[8] == 64 and header[11] == 64,
         'ELF64 little-endian x86_64 header')
    count, at = header[12], header[6]
    need(count > 0 and at <= len(raw) and count <= (len(raw)-at)//64
         and header[13] < count, 'section table bounds')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, at+64*i) for i in range(count)]
    def data(row):
        start, size = row[4:6]
        need(start <= len(raw) and (row[1] == 8 or size <= len(raw)-start), 'section file bounds')
        return b'' if row[1] == 8 else raw[start:start+size]
    strings = data(rows[header[13]])
    def string(table, offset):
        need(offset < len(table), 'string offset')
        end = table.find(b'\0', offset)
        need(end >= 0, 'unterminated string')
        return table[offset:end].decode('ascii')
    sections = {}
    for index, row in enumerate(rows):
        name = string(strings, row[0])
        need(name not in sections, 'duplicate section name')
        sections[name] = dict(index=index, row=row, data=data(row), address=row[3], size=row[5])
    symbols = {}
    for name, section in sections.items():
        row = section['row']
        if row[1] not in (2, 11):
            continue
        need(row[9] == 24 and row[5] % 24 == 0 and row[6] < count, 'symbol table fields')
        names = data(rows[row[6]])
        items = []
        for off in range(0, row[5], 24):
            n, info, other, index, value, size = struct.unpack_from('<IBBHQQ', section['data'], off)
            items.append(dict(name=string(names,n), info=info, other=other,
                              section=index, value=value, size=size))
        symbols[name] = items
    return dict(header=header, sections=sections, symbols=symbols)


def stable(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, "canonical file path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "regular unique-link file")
    need(0 <= before.st_size <= MAX_FILE, "single original file bound")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(MAX_FILE + 1)
        closed = os.fstat(stream.fileno())
    after = path.lstat()
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(fields(before) == fields(opened) == fields(closed) == fields(after)
         and len(raw) == before.st_size, "whole stable file read")
    return raw, stat.S_IMODE(before.st_mode)

def unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, "duplicate JSON key")
        value[key] = item
    return value

def object_file(relative):
    raw, mode = stable(ROOT / relative)
    need(mode == 0o600, "receipt mode0600")
    return json.loads(raw, object_pairs_hook=unique)

def scan(root):
    need(root.is_absolute() and root.resolve() == root and not root.is_symlink(), "canonical root")
    files, directories = {}, []
    for current, dirs, names in os.walk(root, followlinks=False):
        for name in sorted(dirs):
            p = Path(current) / name
            need(stat.S_ISDIR(p.lstat().st_mode) and p.resolve() == p, "ordinary directory")
            directories.append(p.relative_to(root).as_posix())
        for name in sorted(names):
            p = Path(current) / name
            raw, mode = stable(p)
            files[p.relative_to(root).as_posix()] = dict(mode=mode, **identity(raw))
    return files, sorted(directories)

def whole_budget(pending=0):
    paths = {}
    for root in (ROOT, OUT):
        files, _ = scan(root)
        for relative, row in files.items():
            paths[str(root / relative)] = row
    environment = object_file("environment.json")
    for row in environment["tools"].values():
        p = Path(row["path"])
        raw, mode = stable(p)
        got = dict(path=str(p), mode=mode, **identity(raw))
        need(got == row, "current measured tool unchanged")
        paths[str(p)] = dict(mode=mode, **identity(raw))
    total = sum(row["bytes"] for row in paths.values())
    need(pending >= 0 and total + pending <= MAX_TOTAL, "whole physical saved-data budget")
    return dict(files=len(paths), bytes=total, pending=pending,
                total_with_pending=total+pending, maximum=MAX_TOTAL)

def main():
    need(Path(__file__).resolve().parent == OUT and not (OUT / "review.json").exists(),
         "fresh fixed review output; original task untouched")
    manifest_raw, mode = stable(OUT / "original-files.json")
    need(mode == 0o600 and identity(manifest_raw) == FIXED["manifest"], "frozen complete originals table")
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    need(manifest["original_root"] == str(ROOT), "exact original root")
    expected = {r["relative_path"]: {k:r[k] for k in ("mode","bytes","sha256","git_blob")}
                for r in manifest["files"]}
    need(len(expected) == len(manifest["files"]) == manifest["file_count"] == 198,
         "198 complete original files")
    before, dirs = scan(ROOT)
    need(before == expected and dirs == manifest["directories"], "whole original inventory unchanged")
    need(sum(x["bytes"] for x in before.values()) == manifest["payload_bytes"] == 112396065,
         "complete original payload size")
    need("result.json" not in before and "failure.json" in before,
         "preserve failed parent; no successful parent exists")
    need({k:before["controller.py"][k] for k in ("bytes","sha256","git_blob")} == FIXED["controller"],
         "original44ee controller")
    for row in FIXED["staged"]:
        need(before[row["save"]] == dict(mode=0o600, **row["identity"]), "one of18 staged identities")
    need(before["data/quota-launcher.py"] == dict(mode=0o600, **FIXED["quota"]), "original a8db quota")
    budget_before = whole_budget()
    recipe = object_file("data/input-recipe.json")
    restored = object_file("restored-inputs.json")
    child = object_file("output/analysis/report.json")
    invocation = object_file("execution/result.json")
    start = object_file("execution/start.json")
    spawn = object_file("execution/spawn.json")
    quota = object_file("output/quota.json")
    failure = object_file("failure.json")
    environment = object_file("environment.json")
    maps = {
      "LINK_DIRECTORY": ("inputs/graph", "/stage/inputs/graph"),
      "REVIEW_INPUT_ROOT": ("inputs/support", "/stage/inputs/support"),
      "EXACT_RECORDED_INSPECTION_DIRECTORY":
        ("inputs/inspection", "/__w/_temp/heptakernel-vm-account-new99-inspector/run/inspection")}
    ledger, restored_expected = {}, {}
    roles = recipe["required_input_roles"]
    need(len(roles) == recipe["input_role_count"] == 172, "172 input roles")
    for row in roles:
        host, virtual = maps[row["relative_to"]]
        relative = (Path(host) / row["path"]).as_posix()
        vp = (Path(virtual) / row["path"]).as_posix()
        need(not Path(row["path"]).is_absolute() and ".." not in Path(row["path"]).parts,
             "safe original role path")
        need(vp not in ledger and before[relative] == dict(mode=row["mode"], **row["identity"]),
             "whole original role identity and mode")
        ledger[vp] = dict(path=vp, **row["identity"])
        restored_expected[vp] = dict(host_path=str(ROOT/relative), role=row["role"],
                                    identity=row["identity"], mode=row["mode"])
    need(sum(row["identity"]["bytes"] for row in roles) == recipe["input_payload_bytes"] == 54099875,
         "all172 payload")
    need(restored["inputs"] == restored_expected and restored["count"] == 172
         and restored["bytes"] == 54099875 and restored["all56_inspector_members_checked"] is True,
         "original restoration ledger")
    decoded_path = "/stage/output/analysis/decoded-instructions.jsonl"
    decoded_id = {k:before["output/analysis/decoded-instructions.jsonl"][k]
                  for k in ("bytes","sha256","git_blob")}
    ledger[decoded_path] = dict(path=decoded_path, **decoded_id)
    need(child["input_and_saved_output_identities"] == ledger and len(ledger) == 173,
         "all173 original saved read identities")
    need(child["schema"] == "heptakernel.vm-stat-account-thirteen-component-stack.v1"
         and child["status"] == "FAIL" and child["secondary_failure_errors"] == [],
         "original complete failure report retained")
    need(child["error"] == dict(type="ValueError",
         message="every requested root must fit original 65536-byte boot policy"), "exact policy failure")
    need(failure["status"] == "FAIL" and failure["child_started"] is True
         and failure["no_automatic_retry"] is True and failure["original_files_preserved"] is True,
         "original parent failure preserved")
    need(invocation["started"] is True and invocation["exit_code"] == quota["child_exit_code"] == 1
         and invocation["complete_pipe_EOF"] == dict(stdout=True, stderr=True)
         and invocation["cleanup_errors"] == [] and 0 <= invocation["elapsed_seconds"] < 600
         and invocation["timeout_seconds"] == 600 and spawn["pid"] == invocation["pid"],
         "one terminal non-timeout child and complete pipes")
    for name in ("stdout", "stderr"):
        need(invocation["streams"][name] == {k:before["execution/"+name][k]
             for k in ("bytes","sha256","git_blob")}, "full raw stream identity")
    need(before["execution/stderr"]["bytes"] == 0, "original empty stderr")
    need(start["timeout_seconds"] == 600 and start["reap_seconds"] == 10
         and start["environment"] == dict(PATH="",LC_ALL="C",PYTHONHASHSEED="0")
         and start["quota_launcher"] == FIXED["quota"]
         and start["new_objdump_compiler_linker_native_or_guest_processes"] == 0,
         "unchanged invocation limits/source")
    need(start["argv"][:4] == ["/usr/bin/bwrap","--unshare-all","--share-net","--die-with-parent"]
         and environment["namespace_flags"] == ["--unshare-all","--share-net"]
         and environment["network_namespace_shared"] is True and environment["host"] == "codex-local"
         and environment["runtime_distinct_from_CI"] is True
         and environment["runtime_distinct_from_ai395"] is True
         and environment["controller"] == FIXED["controller"]
         and environment["network_event_refusal_source"] == FIXED["quota"],
         "record actual shared-network local boundary")
    need(quota["child_error"] is None and quota["original_source_bytes_modified"] is False
         and quota["one_writer_at_each_admission"] is True
         and quota["hard_file_limit"] == MAX_FILE
         and quota["shared_allowance_bytes"] == start["two_output_allowance"] == 55955962,
         "original shared output quota")
    need(quota["final_output_bytes"] == {
         "/stage/output/analysis/report.json": before["output/analysis/report.json"]["bytes"],
         decoded_path: decoded_id["bytes"]}, "exact output sizes")
    need(sum(quota["final_output_bytes"].values()) == 45205358
         and sum(quota["final_output_bytes"].values()) <= quota["shared_allowance_bytes"]
         and failure["observed_peak_bytes"] == 119307231 < MAX_TOTAL, "actual reported peak and quota")
    image_raw, _ = stable(ROOT/"inputs/inspection/inputs/analysis.elf")
    image = parse_elf(image_raw)
    text = image["sections"][".text"]
    original_stdout, _ = stable(ROOT/"inputs/inspection/objdump.stdout")
    decoded_raw, _ = stable(ROOT/"output/analysis/decoded-instructions.jsonl")
    decoded_lines = iter(decoded_raw.splitlines(keepends=True))
    pattern = re.compile(rb"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$")
    cursor, count, mnemonics, instructions = text["address"], 0, {}, {}
    for line in original_stdout.splitlines():
        match = pattern.fullmatch(line)
        if not match:
            continue
        address = int(match[1],16)
        octets = bytes.fromhex(match[2].decode("ascii"))
        rendering = match[3].split(b"#",1)[0].strip().decode("ascii")
        need(address == cursor and 1 <= len(octets) <= 15 and rendering, "complete ordered spans")
        off = address - text["address"]
        need(text["data"][off:off+len(octets)] == octets, "original complete ELF text bytes")
        parts = rendering.split(None,1)
        row = dict(address=address,raw_hex=octets.hex(),operation=parts[0],
                   operands=parts[1] if len(parts)>1 else "")
        canonical = (json.dumps(row,sort_keys=True,separators=(",",":"))+"\n").encode()
        need(next(decoded_lines,None) == canonical, "exact original complete decoded JSONL record")
        instructions[address] = (octets, parts[0])
        mnemonics[parts[0]] = mnemonics.get(parts[0],0)+1
        count += 1
        cursor += len(octets)
    need(next(decoded_lines,None) is None and cursor == text["address"]+len(text["data"])
         and count == 393952 and len(text["data"]) == 2529793, "all spans and both EOFs")
    disassembly = child["disassembly"]
    need(disassembly["decoded_transcript"] == dict(path=decoded_path, **decoded_id)
         and disassembly["decoded_instruction_count"] == count
         and disassembly["complete_text_bytes"] == len(text["data"])
         and disassembly["text_base"] == text["address"]
         and disassembly["decoded_mnemonics"] == mnemonics
         and disassembly["complete_original_image_text_covered"] is True,
         "original disassembly report whole correspondence")
    stack = child["stack"]
    need(stack["analyzer_limit"] == 262144 and stack["linked_external_CALL_operands_bound"] == 136
         and stack["all_99_objects_byte_bound"] is True
         and stack["component_stack_analysis_only"] is True
         and stack["whole_runtime_stack_qualified"] is False, "original analysis scope")
    functions = {row["start"]:row for row in stack["functions"]}
    need(len(functions) == len(stack["functions"]), "unique saved functions")
    call_count = 0
    for row in functions.values():
        addresses = row["cfg_addresses"]
        need(addresses == sorted(set(addresses)) and row["instructions"] == len(addresses),
             "saved CFG addresses")
        need(all(a in instructions for a in addresses)
             and row["instruction_bytes"] == sum(len(instructions[a][0]) for a in addresses),
             "saved CFG bytes are actual decoded records")
        need(row["chain"][0] == row["start"], "saved chain starts at function")
        for call in row["calls"]:
            address,target = call["address"],call["target"]
            need(address in addresses and target in functions, "saved call closure")
            raw,operation = instructions[address]
            need(operation == "call" and len(raw)==5 and raw[0]==0xe8
                 and address+5+int.from_bytes(raw[1:],"little",signed=True)==target,
                 "saved direct call is the actual E8 operand")
            need(call["bound"] == call["caller_debt"]+8+functions[target]["bytes"]
                 and call["bound"] <= row["bytes"], "saved call arithmetic recurrence")
            call_count += 1
        for left,right in zip(row["chain"],row["chain"][1:]):
            need(right in {x["target"] for x in functions[left]["calls"]}, "saved longest chain edges")
    roots = stack["roots"]
    expected_addresses = recipe["thirteen_roots"]
    acceptance = []
    need(len(roots)==13 and {r["export"]:r["entry_address"] for r in roots} == expected_addresses,
         "thirteen original roots exactly bound to the frozen recipe")
    bound_addresses = child["independent_link_readback"]["entry_addresses"]
    for row in roots:
        name,entry=row["export"],row["entry_address"]
        need(bound_addresses[name] == entry and entry in functions, "saved root ELF address")
        public = [x for x in image["symbols"][".dynsym"] if x["name"]==name]
        need(len(public)==1 and public[0]["value"]==entry, "root actual ELF export")
        incoming=functions[entry]["bytes"]+8
        required=incoming*3+4096
        need(row["component_bound_bytes"]==functions[entry]["bytes"]
             and row["incoming_call_return_address_bytes"]==8
             and row["incoming_call_inclusive_bytes"]==incoming
             and row["minimum_capacity_multiple"]==3 and row["additional_reserve_bytes"]==4096
             and row["required_standalone_capacity_bytes"]==required, "unchanged root policy arithmetic")
        for cap in row["capacities"]:
            need(cap["bytes"]=={"boot":65536,"syscall":262144}[cap["name"]]
                 and cap["component_only_policy_fits"]==(required<=cap["bytes"])
                 and cap["component_only_margin_bytes"]==cap["bytes"]-required
                 and cap["full_runtime_qualified"] is False, "both unchanged original capacities")
        acceptance.append(dict(export=name,incoming=incoming,required=required,boot_bytes=65536,
                               margin=65536-required,fits=required<=65536))
    need(acceptance==child["thirteen_root_boot_policy_acceptance"], "all thirteen reported policy rows")
    failed=[r for r in acceptance if not r["fits"]]
    need(failed==[dict(export="native_disk_init_vm_frame",incoming=36640,required=114016,
                      boot_bytes=65536,margin=-48480,fits=False)], "exact single failing root")
    for key in ("compiler_invocations","linker_invocations","subject_entries","provider_entries",
                "native_prelink_entries","native_libraries_loaded","guest_executions"):
        need(child[key]==0, "no target/runtime execution claimed")
    need(child["full_linux_acceptance"]=="HOLD" and child["whole_boot_stack_qualified"] is False
         and child["whole_syscall_stack_qualified"] is False, "all original HOLD scope")
    after, after_dirs = scan(ROOT)
    need(after==before and after_dirs==dirs, "every original whole byte and mode final reread")
    result = dict(schema="heptakernel.vm-account-thirteen-local-failure-saved-data-review.v1",
        status="COMPLETE_ORIGINAL_FAILURE_SAVED_DATA_REVIEW_PASS",
        original_parent_status="FAIL",original_child_status="FAIL",original_child_exit_code=1,
        no_failure_promoted_to_PASS=True,original_root=str(ROOT),original_manifest=FIXED["manifest"],
        method=identity(stable(Path(__file__).resolve())[0]), original_files=len(before),
        original_payload_bytes=manifest["payload_bytes"],all198_originals_full_before_after_read=True,
        all18_staged_originals_exact=True,all172_frozen_input_identities_and_modes_exact=True,
        all173_child_ledger_entries_exact=True, complete_decoded_records=count,
        complete_text_bytes=len(text["data"]), decoded=decoded_id,
        original_report={k:before["output/analysis/report.json"][k] for k in ("bytes","sha256","git_blob")},
        original_failure={k:before["failure.json"][k] for k in ("bytes","sha256","git_blob")},
        saved_function_rows=len(functions),saved_direct_call_recurrences=call_count,
        stack_arithmetic_is_saved_data_consistency_not_new_Analyzer_proof=True,
        thirteen_policy_rows=acceptance,failed_roots=failed,
        original_quota_receipt={k:before["output/quota.json"][k] for k in ("bytes","sha256","git_blob")},
        original_elapsed_seconds=invocation["elapsed_seconds"],
        actual_reported_original_peak_bytes=failure["observed_peak_bytes"],
        saved_review_budget_before=budget_before, source_imports_or_Analyzer_calls=0,
        original_tool_or_native_or_guest_processes=0,raw_originals_rewritten_or_deleted=False,
        duplicated_original_transport_files=0,actual_external_callers=None,actual_guest=None,
        full_linux_acceptance="HOLD")
    raw=serial(result)
    result["saved_review_write_budget"]=whole_budget(len(raw)+2048)
    raw=serial(result)
    whole_budget(len(raw))
    fd=os.open(OUT/"review.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    need(stable(OUT/"review.json")[0]==raw, "complete saved review readback")
    whole_budget()
    print(json.dumps(dict(status=result["status"],report=identity(raw),failed_roots=failed),sort_keys=True))

if __name__=="__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps(dict(status="SAVED_DATA_REVIEW_FAILED",type=type(error).__name__,
                              message=str(error),originals_untouched=True),sort_keys=True))
        raise
