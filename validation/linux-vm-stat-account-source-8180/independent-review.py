#!/usr/bin/env python3
"""Independent byte/AST/integer review; never import or evaluate authored HIA."""
import argparse
import ast
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

MANIFEST = "validation/linux-vm-stat-account-source-8180/delivery-manifest.json"
AUTHOR = "tools/author_linux_vm_stat_account.py"
MANIFEST_PIN = "dd11be8604b8bb5dec381f89e7560583c050723d"
READY_PIN = "7316fedcc48844c9d2823d3d5756f9f839e5d626"
AUTHOR_PIN = "f8faa97e9d457c9afe346bf3c22a593d0d4521db"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def ident(raw):
    return dict(bytes=len(raw), git_blob_sha=hashlib.sha1(
        b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
        sha256=hashlib.sha256(raw).hexdigest())


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def parsed(raw):
    return json.loads(raw, object_pairs_hook=unique_json)


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def functions(raw):
    # Text ranges only: no HIA opcode dispatch, value evaluation or buffer access.
    rows = re.findall(rb"(?m)^fn ([A-Za-z_][A-Za-z0-9_]*)\([^\n]*\n.*?^end\n", raw, re.S)
    result = {}
    for name in rows:
        marker = b"fn " + name + b"("
        start = raw.index(marker)
        end = raw.index(b"\nend\n", start) + 5
        need(name.decode() not in result, "duplicate textual function")
        result[name.decode()] = raw[start:end]
    return result


def text_blocks(body):
    result = {}
    for match in re.finditer(rb"(?m)^block (\w+)\(([^\n]*)\)\n(.*?)(?=^block |^end\n)", body, re.S):
        name = match[1].decode("ascii")
        need(name not in result, "duplicate textual block")
        result[name] = match[3].decode("ascii").splitlines()
    return result


def review(root, output):
    need(not output.exists(), "fresh review output required")
    output.mkdir(parents=True)
    read_bytes = {}
    def read(relative):
        p = root / relative
        need(not p.is_symlink() and p.is_file(), "regular input required")
        raw = p.read_bytes()
        if relative in read_bytes:
            need(raw == read_bytes[relative], "input changed")
        else:
            read_bytes[relative] = raw
        return raw
    manifest_raw, ready_raw = read(MANIFEST), read("ready-tree.json")
    need(ident(manifest_raw)["git_blob_sha"] == MANIFEST_PIN and
         ident(ready_raw)["git_blob_sha"] == READY_PIN, "frozen manifests")
    manifest, ready = parsed(manifest_raw), parsed(ready_raw)
    files = manifest["files"]
    need(len(files) == len({r["path"] for r in files}) == 33 and len(ready) == 34,
         "complete package sizes")
    for row in files:
        need(ident(read(row["path"])) == {k:row[k] for k in ("bytes", "git_blob_sha", "sha256")},
             "whole file identity: " + row["path"])
    need(sum(r["bytes"] for r in files) == 846105, "complete source package byte count")
    ready_map = {r["path"]:r for r in ready}
    need(len(ready_map) == 34 and set(ready_map) == {r["path"] for r in files} | {MANIFEST},
         "exact ready tree")
    for name, row in ready_map.items():
        need(row == dict(mode="100644", path=name, sha=ident(read(name))["git_blob_sha"], type="blob"),
             "ready-tree bytes")

    author_raw = read(AUTHOR)
    need(ident(author_raw)["git_blob_sha"] == AUTHOR_PIN, "frozen author")
    tree = ast.parse(author_raw, filename=AUTHOR)
    literals = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        key = node.targets[0].id
        if isinstance(node.value, ast.Constant):
            literals[key] = ast.literal_eval(node.value)
        elif (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) and
              isinstance(node.value.func.value, ast.Name) and node.value.func.value.id == "json" and
              node.value.func.attr == "loads"):
            need(len(node.value.args) == 1 and not node.value.keywords and isinstance(node.value.args[0], ast.Constant),
                 "inert JSON literal")
            literals[key] = parsed(ast.literal_eval(node.value.args[0]))
    need(set(literals) == {"PROFILE", "DOC_PATH", "INPUT_MANIFEST_PATH", "SPECS", "COMMON_ABI",
         "COMMON_PROOF", "INPUT_MANIFEST", "BODY_PINS", "EXPECTED_OUTPUTS", "PUBLIC_TEMPLATE", "DOCUMENT"},
         "complete author literal inventory")
    imported = []
    for node in tree.body:
        if isinstance(node, ast.Import): imported.extend(x.name for x in node.names)
        elif isinstance(node, ast.ImportFrom): imported.append(node.module)
    need(imported == ["__future__", "argparse", "copy", "hashlib", "json", "os", "pathlib", "re", "stat", "sys"],
         "author standard-library imports")
    author_functions = {n.name:n for n in tree.body if isinstance(n, ast.FunctionDef)}
    need(len(author_functions) == 15, "complete author function inventory")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            need(node.func.id not in {"exec", "eval", "compile", "__import__"}, "no authored dynamic code load")
    writer = author_functions["write_fresh_verified"]
    need(any(isinstance(n, ast.ExceptHandler) and isinstance(n.type, ast.Name) and n.type.id == "BaseException"
             for n in ast.walk(writer)), "author catches interrupted unverified writes")
    need('path.open("xb")' in ast.get_source_segment(author_raw.decode(), writer), "author fresh-only output")

    input_manifest = parsed(read(literals["INPUT_MANIFEST_PATH"]))
    need(input_manifest == literals["INPUT_MANIFEST"] and input_manifest["input_count"] == 22 and
         input_manifest["input_bytes"] == 589044, "all 22 exact premise inputs")
    premise_rows = []
    for row in input_manifest["files"]:
        raw = read(row["retained_input_path"])
        need(ident(raw) == {k:row[k] for k in ("bytes", "git_blob_sha", "sha256")}, "whole premise bytes")
        premise_rows.append(dict(path=row["path"], retained_input_path=row["retained_input_path"],
            repository=row["repository"], commit=row["ref"], **ident(raw)))
    need(len({r["retained_input_path"] for r in premise_rows}) == 22 and
         sum(r["bytes"] for r in premise_rows) == 589044, "input inventory totals")

    linux = "validation/linux-vm-mapping-class-source-8180/inputs/linux/"
    mmap = read(linux + "mm/mmap.c").decode()
    expected_c = '''void vm_stat_account(struct mm_struct *mm, vm_flags_t flags, long npages)
{
\tWRITE_ONCE(mm->total_vm, READ_ONCE(mm->total_vm)+npages);

\tif (is_exec_mapping(flags))
\t\tmm->exec_vm += npages;
\telse if (is_stack_mapping(flags))
\t\tmm->stack_vm += npages;
\telse if (is_data_mapping(flags))
\t\tmm->data_vm += npages;
}'''
    need(mmap.count(expected_c) == 1, "whole original C update function")
    vma = read(linux + "mm/vma.h").decode()
    for expression in ["return (flags & (VM_EXEC | VM_WRITE | VM_STACK)) == VM_EXEC;",
                       "return ((flags & VM_STACK) == VM_STACK) || (flags & VM_SHADOW_STACK);",
                       "return (flags & (VM_WRITE | VM_SHARED | VM_STACK)) == VM_WRITE;"]:
        need(vma.count(expression) == 1, "whole original classifier expression")
    mmh = read(linux + "include/linux/mm.h").decode()
    for fact in ["DECLARE_VMA_BIT(WRITE, 1)", "DECLARE_VMA_BIT(EXEC, 2)",
                 "DECLARE_VMA_BIT(SHARED, 3)", "DECLARE_VMA_BIT(GROWSDOWN, 8)",
                 "DECLARE_VMA_BIT(HIGH_ARCH_5, 37)", "DECLARE_VMA_BIT_ALIAS(STACK, GROWSDOWN)",
                 "DECLARE_VMA_BIT_ALIAS(SHADOW_STACK, HIGH_ARCH_5)", "#define VM_SHADOW_STACK\tVM_NONE"]:
        need(fact in mmh, "Linux fixed flag relation")
    types = read(linux + "include/linux/mm_types.h").decode()
    need("typedef unsigned long vm_flags_t;" in types, "Linux flag width type")
    for field in ("total_vm", "exec_vm", "stack_vm", "data_vm"):
        need(re.search(r"unsigned long " + field + r";", types), "unsigned counter type")
    x86 = read(linux + "arch/x86/Kconfig").decode()
    section = x86.split("config X86_USER_SHADOW_STACK\n", 1)[1].split("\nconfig ", 1)[0]
    need("depends on X86_64" in section and "select ARCH_USES_HIGH_VMA_FLAGS" in section,
         "explicit enabled x86 configuration")
    need("#if defined(__x86_64__) && !defined(__ILP32__)" in
         read(linux + "arch/x86/include/uapi/asm/bitsperlong.h").decode(), "LP64 premise")

    retained = {}
    for row in literals["BODY_PINS"]:
        original = functions(read(row["retained_input_path"]))[row["name"]]
        need(ident(original) == row["body"], "exact original helper body")
        retained[row["name"]] = original
    need(len(retained) == 4, "four exact private helpers")
    reconstructed = {}
    inventory = {}
    normalized = []
    for spec in literals["SPECS"]:
        public = literals["PUBLIC_TEMPLATE"].replace("@EXPORT@", spec["symbol"]).replace("@SHADOW@", spec["shadow_mask"]).encode()
        source = ("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(" + spec["symbol"] + ")\n").encode() + public
        for key in ("native_linux_is_exec_mapping", "native_linux_is_data_mapping", "data_rlimit_read_word", "data_rlimit_write_word"):
            source += retained[key]
        need(source == read(spec["source"]), "independent complete source-literal composition")
        fns = functions(source)
        need(list(fns) == [spec["symbol"], "native_linux_is_exec_mapping", "native_linux_is_data_mapping",
                          "data_rlimit_read_word", "data_rlimit_write_word"], "five fixed function bodies")
        for key, body in retained.items(): need(fns[key] == body, "copied body remains byte exact")
        need(source.endswith(b"\n") and b"\r" not in source and
             all(line and line.rstrip() == line for line in source.splitlines()), "canonical nonblank source lines")
        text = source.decode("ascii")
        public_blocks = text_blocks(public)
        need(list(public_blocks) == ["shape", "read_values", "exec_update", "stack_kind", "stack_update",
             "data_kind", "data_update", "publish", "refused"], "nine public blocks")
        need(public_blocks["shape"][-1] == "  branch shape_valid read_values(observation,output) refused()" and
             not any("call(" in line or "buffer.load" in line or "buffer.store" in line for line in public_blocks["shape"]),
             "shape guard has no content access")
        need(public_blocks["refused"] == ['  shape_refused:u32 = const() {"value":1}', '  ret(shape_refused)'],
             "private refusal value and no content access")
        expected_terms = {
            "read_values": "  branch exec_selected exec_update(next_record,next_total,old_exec,old_stack,old_data,delta_bits) stack_kind(next_record,next_total,old_exec,old_stack,old_data,mapping_flags,delta_bits)",
            "exec_update": "  jump publish(exec_output,exec_total,next_exec,exec_stack,exec_data)",
            "stack_kind": "  branch stack_selected stack_update(stack_output,stack_total,stack_exec,stack_count,stack_data,stack_delta) data_kind(stack_output,stack_total,stack_exec,stack_count,stack_data,stack_flags,stack_delta)",
            "stack_update": "  jump publish(update_output,update_total,update_exec,next_stack,update_data)",
            "data_kind": "  branch data_selected data_update(data_output,data_total,data_exec,data_stack,data_count,data_delta) publish(data_output,data_total,data_exec,data_stack,data_count)",
            "data_update": "  jump publish(update_data_output,update_data_total,update_data_exec,update_data_stack,next_data)",
            "publish": "  ret(success)",
        }
        for block, term in expected_terms.items():need(public_blocks[block][-1] == term, "ordered branch/argument transport")
        calls = re.findall(r'= call\([^)]*\) \{"function":"([^"]+)"\}', text)
        need(calls == ["data_rlimit_read_word"] * 6 + ["native_linux_is_exec_mapping", "native_linux_is_data_mapping"] +
             ["data_rlimit_write_word"] * 4, "complete local call order")
        need(len(re.findall(r"(?m)^block ", text)) == 23 and
             len(re.findall(r"(?m)^  \w+:\w+ = ", text)) == 85 and
             len(re.findall(r"(?m)^  _ = ", text)) == 1 and
             len(re.findall(r"(?m)^  (?:ret\(|branch |jump )", text)) == 23, "whole source counts")
        need(text.count("exports(") == 1 and "imports(" not in text and "borrow." not in text and "x86." not in text,
             "ordinary closed source")
        fn_words = {}
        for fn_name, body in fns.items():
            args = body.split(b"\n", 1)[0].decode().split("(", 1)[1].split(")", 1)[0]
            fn_words[fn_name] = sum(2 if item.split(":")[1] in ("readbuf", "mutbuf") else 1
                                    for item in args.split(",") if item)
        need(list(fn_words.values()) == [4, 1, 1, 3, 4], "actual function ABI word sizes")
        norm = source.replace(spec["symbol"].encode(), b"VMSTAT_PROFILE")
        norm = norm.replace(('shadow_stack_mask:u64 = const() {"value":' + spec["shadow_mask"] + '}').encode(),
                            b'shadow_stack_mask:u64 = const() {"value":SHADOW}')
        need(ident(norm)["sha256"] == literals["COMMON_PROOF"]["profile_inverse"]["normalized_sha256"], "profile inverse bytes")
        normalized.append(norm)
        abi = copy.deepcopy(literals["COMMON_ABI"])
        abi.update(schema="heptakernel.linux-vm-stat-account-" + spec["key"] + "-abi.v1",
                   source=spec["source"], source_sha256=ident(source)["sha256"], exports=[spec["symbol"]])
        abi["architecture"].update(CONFIG_X86_USER_SHADOW_STACK=spec["shadow_enabled"],
            shadow_stack_mask_u64_decimal=spec["shadow_mask"], profile_selection_is_explicit_and_not_a_runtime_input=True)
        abi["numeric_relation"]["SHADOW_MASK"] = spec["shadow_mask"]
        abi["metadata"]["exports"] = [dict(name=spec["symbol"], kind=2, parameters=["readbuf", "mutbuf"],
            result="u32", effects=14, call_sites=0, contract=1)]
        abi_raw = canonical(abi)
        need(abi_raw == read(spec["abi"]), "whole ABI literal reconstruction")
        proof = copy.deepcopy(literals["COMMON_PROOF"])
        proof.update(schema="heptakernel.linux-vm-stat-account-" + spec["key"] + "-source-proof.v1",
            source=spec["source"], source_sha256=ident(source)["sha256"], abi=spec["abi"],
            abi_sha256=ident(abi_raw)["sha256"], shadow_profile=dict(CONFIG_X86_USER_SHADOW_STACK=spec["shadow_enabled"],
            SHADOW_MASK=spec["shadow_mask"], automatically_selected=False))
        proof_raw = canonical(proof)
        need(proof_raw == read(spec["proof"]), "whole conditional proof literal reconstruction")
        need(abi["parameters"] == ["readbuf", "mutbuf"] and abi["root_bytes"] == [48, 32] and
             abi["result"] == "u32" and abi["machine_argument_words"] == 4 and abi["imports"] == [] and
             abi["effects"] == ["read", "write", "trap"], "ordinary disjoint-view ABI")
        need(abi["metadata"]["parameter_type_codes"] == [6, 7] and abi["metadata"]["effects_mask"] == 14 and
             abi["metadata"]["result_type_code"] == 3 and abi["metadata"]["expected_section_bytes"] == 352 and
             abi["metadata"]["contract"] == 1 and abi["metadata"]["record_count"] == 1,
             "complete expected views metadata shape")
        reconstructed.update({spec["source"]:source, spec["abi"]:abi_raw, spec["proof"]:proof_raw})
        inventory[spec["key"]] = dict(source=ident(source), ABI=ident(abi_raw), proof=ident(proof_raw),
            functions=5, blocks=23, typed_values=85, effect_statements=1, terminators=23,
            total_instructions=109, local_calls=12, imports=0, function_machine_words=fn_words,
            shape_refusal_explicit_content_loads=0, shape_refusal_explicit_buffer_stores=0,
            success_read_offsets=list(range(0,48,8)), success_write_offsets=list(range(0,32,8)),
            first_write_block="publish", derived_private_helper_iterations=8,
            complete_six_word_read_precedes_first_store=True)
    need(normalized[0] == normalized[1], "two profiles differ only in symbol and one constant")
    reconstructed[literals["DOC_PATH"]] = literals["DOCUMENT"].encode("ascii")
    reconstructed[literals["INPUT_MANIFEST_PATH"]] = canonical(literals["INPUT_MANIFEST"])
    expected = {r["path"]:{k:r[k] for k in ("bytes", "git_blob_sha", "sha256")}
                for r in literals["EXPECTED_OUTPUTS"]}
    need(set(reconstructed) == set(expected) and len(expected) == 8, "eight static generated outputs")
    for path, raw in reconstructed.items():need(raw == read(path) and ident(raw) == expected[path], "full reconstructed output identity")

    # Independent finite projection and ordinary integer reasoning, not HIA execution.
    M = 1 << 64
    bit_positions = (1, 2, 3, 8, 37)
    tables, totals, arithmetic_cases = [], {}, 0
    old_values = (0, 1, 2, (1 << 63) - 1, 1 << 63, M - 2, M - 1)
    deltas = (0, 1, 2, 4095, 4096, (1 << 63) - 1, 1 << 63, M - 2, M - 1)
    for enabled in (False, True):
        shadow_mask = (1 << 37) if enabled else 0
        counts = Counter()
        for projection in range(32):
            flags = sum(1 << b for index,b in enumerate(bit_positions) if projection & (1 << index))
            linux_exec = (flags & (4 | 2 | 256)) == 4
            linux_stack = ((flags & 256) == 256) or bool(flags & shadow_mask)
            linux_data = (flags & (2 | 8 | 256)) == 2
            category = "exec" if linux_exec else "stack" if linux_stack else "data" if linux_data else "none"
            write, execute, shared, grows_down, shadow = [bool(flags & (1 << b)) for b in bit_positions]
            explicit_category = ("exec" if execute and not write and not grows_down else
                "stack" if grows_down or (enabled and shadow) else
                "data" if write and not shared and not grows_down else "none")
            need(category == explicit_category, "independent bit-predicate priority")
            counts[category] += 1
            selected = {"exec":1, "stack":2, "data":3, "none":None}[category]
            tables.append(dict(shadow_enabled=enabled, flags_decimal=str(flags), category=category,
                predicate_values=dict(exec=linux_exec, stack=linux_stack, data=linux_data)))
            for idx in range(len(old_values)):
                old = tuple(old_values[(idx + j) % len(old_values)] for j in range(4))
                for delta in deltas:
                    signed_delta = delta if delta < (1 << 63) else delta - M
                    by_C = list(old)
                    by_C[0] = (old[0] + (signed_delta % M)) % M
                    if selected is not None: by_C[selected] = (old[selected] + (signed_delta % M)) % M
                    by_bit_vectors = [((value + delta) & (M - 1)) if j == 0 or j == selected else value
                                      for j,value in enumerate(old)]
                    need(by_C == by_bit_vectors, "signed-long unsigned conversion and modulo arithmetic")
                    arithmetic_cases += 1
        totals[str(enabled)] = dict(counts)
    need(totals == {"False":{"none":8,"data":4,"exec":4,"stack":16},
                    "True":{"none":4,"data":2,"exec":4,"stack":22}}, "independent complete category partition")
    need(arithmetic_cases == 4032, "ordinary integer witness count")
    input_octets = [at + i for at in range(0,48,8) for i in range(8)]
    output_octets = [at + i for at in range(0,32,8) for i in range(8)]
    need(input_octets == list(range(48)) and output_octets == list(range(32)) and
         max(i * 8 for i in range(8)) == 56, "complete source-derived byte ranges")

    report = dict(schema="heptakernel.linux-vm-stat-account-independent-source-review.v1",
        status="STATIC_SOURCE_REVIEW_PASS", blocking_findings=[], nonblocking_findings=[],
        reviewer="kernel_state_audit", inputs={p:ident(b) for p,b in sorted(read_bytes.items())},
        complete_package_files=33, package_bytes=846105, read_paths_with_manifests=35,
        original_premise_inputs=premise_rows, original_premise_input_count=22,
        original_premise_input_bytes=589044, profiles=inventory,
        source_body_preservation={k:ident(v) for k,v in retained.items()},
        normalized_profile=ident(normalized[0]), complete_author_literal_outputs_reconstructed=8,
        author_review=dict(author=ident(author_raw), AST_parse_pass=True, author_functions=15,
            only_standard_library_imports=imported, project_code_imported=False,
            arbitrary_code_execution_path=False, fresh_output_and_report_write=True,
            complete_input_output_readback=True, interrupted_unverified_write_cleanup=True,
            original_author_executed=False),
        numeric_review=dict(original_C_function=expected_c, scoped_word_bits=64,
            signed_delta_conversion="long -> unsigned long of equal LP64 rank before addition",
            wrap_not_saturation=True, category_priority=["exec","stack","data","none"],
            complete_five_relevant_flag_bit_projections=64, partition_counts=totals,
            projection_table=tables, ordinary_integer_witnesses=arithmetic_cases,
            other_59_bits_do_not_affect_either_relation=True,
            source_or_native_execution_in_these_checks=False),
        alias_and_shape_scope=dict(roots=[48,32], root_kinds=["readbuf","mutbuf"],
            distinct_fully_allocated_roots_required=True, output_disjoint_from_input_and_active_stack=True,
            stable_input_and_exclusive_output_required=True, runtime_alias_check_inferred=False,
            complete_pre_read_does_not_relax_alias_contract=True,
            malformed_shape_content_loads_source_derived=0, malformed_shape_buffer_stores_source_derived=0,
            private_status_codes={"0":"full separate output", "1":"shape refusal"},
            status_is_not_Linux_errno_or_C_void_ABI=True),
        limitations=["The result is an inactive serialized numeric snapshot relation, not a live mm_struct mutation.",
            "READ_ONCE/WRITE_ONCE concurrency semantics, barriers and intermediate observations are not implemented.",
            "No authoritative counter/VMA/event/task/MM producer, lifetime guard, mapping commit or rollback is provided.",
            "The two explicit shadow profiles do not authenticate or select a current runtime configuration.",
            "No compiler, machine relation, stack bound, runtime transport or full Linux qualification is established."],
        actual_execution=dict(Python_AST_parse_of_author=1, pure_data_integer_review=True,
            Python_author_calls=0,HIA_source_model_calls=0,compiler_calls=0,linker_calls=0,
            native_subject_entries=0,provider_entries=0,native_library_loads=0,guest_executions=0,
            runtime_activation=False,refs_changed=False),
        review_script=ident(Path(__file__).read_bytes()), python=sys.version)
    for path, original in read_bytes.items():need((root/path).read_bytes() == original, "final complete input readback")
    raw_report = canonical(report)
    destination = output / "review.json"
    with destination.open("xb") as handle: need(handle.write(raw_report) == len(raw_report), "complete review write")
    need(destination.read_bytes() == raw_report, "complete review receipt readback")
    print(json.dumps(dict(status=report["status"], report=ident(raw_report), files_read=len(read_bytes),
        author_AST_parses=1, ordinary_integer_witnesses=arithmetic_cases, HIA_or_compiler_calls=0), sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    review(options.root.resolve(strict=True), options.output.absolute())
