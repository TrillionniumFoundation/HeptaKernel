#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit static loader-alias caller variants of the fault-controls runtime."""
from __future__ import annotations
import ast
from pathlib import Path
import re
import struct
import time
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_cr3_support as cr3

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-alias-variant.v1"
WORKFLOW = ROOT / ".github/workflows/native-ext2-vfs-syscall.yml"
MAKEFILE = ROOT / "tools/disk_init_runtime.mk"
TARGET = "test-disk-init-loader-alias-retire-refusal"
OBSERVER = "test_disk_init_loader_alias_retire_refusal"
CATALOG = {
    "unaligned-request": dict(calls=1, status=6, retired=False, request_delta=1),
    "occupied-receipt-replay": dict(calls=2, status=17, retired=True, request_delta=0),
}
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require


def workflow_inventory(workflow=WORKFLOW, makefile=MAKEFILE):
    matches = re.findall(r"requested_runtime_targets=(\[[^\n]+\])", Path(workflow).read_text())
    require(len(matches) == 1, "Loader-alias workflow inventory missing or ambiguous")
    targets = ast.literal_eval(matches[0])
    require(type(targets) is list and all(type(t) is str for t in targets) and
            len(targets) == len(set(targets)) and TARGET in targets, "Loader-alias target inventory differs")
    text = Path(makefile).read_text().replace("\\\n", " ")
    blocks = re.findall(r"^" + TARGET + r":[^\n]*\n((?:\t[^\n]*\n)+)", text, re.M)
    require(len(blocks) == 1 and re.search(r"\$\(disk_init_runtime_consumer\)\s+tests/" +
            OBSERVER + r"\.py(?:\s|$)", blocks[0]), "Loader-alias consumer recipe differs")
    return dict(workflow=identity(workflow), makefile=identity(makefile), target_count=len(targets),
                targets=targets, selected_targets=[TARGET])


def cases():
    return [dict(name="alias-" + name + "-" + board, group="loader-alias-refusal", refusal=name,
        board=board, variant="a", kind="positive", block_size=1024, ram_mib=64,
        module_bytes=0, readonly=True) for name in CATALOG for board in ("pc", "q35")]


def select(report_path):
    candidate, matrix, built, baseline = roles.select(report_path)
    path = candidate.BASELINE_ROOT / "tests" / (OBSERVER + ".py")
    require(path.read_bytes() == (ROOT / "tests" / path.name).read_bytes(), "Retained loader-alias observer changed")
    observer = roles.load_module(OBSERVER, path)
    require(observer.support is matrix.support and observer.CASES == CATALOG,
            "Original loader-alias observer support or cases differ")
    source = candidate.BOOT.read_bytes()
    require(source.count(observer.ARGUMENTS) == source.count(observer.GUARD) == 1 and
            b"loader_alias_replay_arguments_site:" not in source,
            "Candidate loader-alias source anchors differ")
    selection = dict(schema="heptakernel.disk-init-fault-controls-alias-selection.v1",
        runtime_report=baseline["runtime_report"], baseline_selection=baseline,
        observer=identity(path), argument_source=identity(candidate.BOOT), adapter=identity(__file__),
        workflow=workflow_inventory(), original_cases=CATALOG, candidate_native_objects=102,
        original_observer_body_reused=True, original_consumer_main_executed=False,
        original101_variant_builder_executed=False, validator_functions_replaced=False,
        unaligned_operand_only_derivation=True, replay_uses_original_source_insertion=True)
    return candidate, matrix, built, observer, selection


def source_inputs(candidate, matrix, built, observer, runner):
    result = roles.source_inputs(candidate, matrix, built, runner)
    for path in (Path(__file__), Path(cr3.__file__), Path(observer.__file__), WORKFLOW, MAKEFILE):
        path = path.resolve()
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def source_replay(raw, observer):
    require(raw.count(observer.ARGUMENTS) == raw.count(observer.GUARD) == 1 and
            b"loader_alias_replay_arguments_site:" not in raw, "Loader-alias source anchors differ")
    changed = raw.replace(observer.GUARD, observer.GUARD + observer.REPLAY)
    require(changed != raw and changed.replace(observer.GUARD + observer.REPLAY, observer.GUARD) == raw,
            "Replay source changed beyond original insertion")
    return changed


def read_image_symbols(raw, bits, symbols, elf):
    parsed = elf(raw)
    require(type(bits) is int and bits in (32, 64) and parsed["bits"] == bits and parsed["kind"] == 2 and
            set(parsed["symbols"]) == set(symbols) and
            all(type(v) is int and 0 <= v < (1 << 64) for v in symbols.values()),
            "Loader-alias image symbols differ")
    expected = {name: (value & 0xffffffff if bits == 32 and
        parsed["symbols"][name]["section"] == 0xfff1 else value) for name, value in symbols.items()}
    require({name: row["value"] for name, row in parsed["symbols"].items()} == expected,
            "Loader-alias image symbols differ")
    conversions = {name: dict(elf64=value, elf32=expected[name]) for name, value in symbols.items()
                   if value != expected[name]}
    return parsed, conversions


def caller_bytes(symbols, prefix, delta):
    site = symbols[prefix + "_arguments_site"]
    arguments = bytearray()
    for opcode, target, offset in ((b"\x48\x8d\x3d", "paging_request", delta),
        (b"\x48\x8d\x35", "pml4", 0), (b"\x48\x8d\x15", "loader_alias_retire_receipt", 0),
        (b"\x48\x8d\x0d", "loader_alias_retire_state", 0)):
        arguments.extend(opcode + struct.pack("<i", symbols[target] + offset - (site + len(arguments) + 7)))
    called, returned = symbols[prefix + "_call_site"], symbols[prefix + "_call_return"]
    require(called == site + 28 and returned == called + 5 and symbols[prefix + "_guard_return"] == returned + 9,
            "Loader-alias caller geometry differs")
    call = b"\xe8" + struct.pack("<i", symbols["native_disk_init_loader_alias_retire_start"] - returned)
    guard = b"\x48\x85\xc0\x0f\x85" + struct.pack("<i", symbols["fatal_status"] - (returned + 9))
    return bytes(arguments) + call + guard


def bind_caller(raw, bits, symbols, case, elf, native_ranges):
    parsed, conversions = read_image_symbols(raw, bits, symbols, elf)
    section = parsed["sections"][".text"]
    require(section["type"] == 1 and section["flags"] == 6 and
            symbols["loader_alias_retire_arguments_site"] == symbols["elf_pages_guard_return"] and
            "loader_alias_retire_count_site" not in symbols, "Loader-alias entry boundary differs")
    prefixes = [("loader_alias_retire", case["request_delta"])]
    if case["calls"] == 2:
        require(symbols["loader_alias_retire_guard_return"] == symbols["loader_alias_replay_arguments_site"] and
                symbols["loader_alias_replay_guard_return"] == symbols["anon_init_arguments_site"] and
                "loader_alias_replay_count_site" not in symbols, "Loader-alias replay adjacency differs")
        prefixes.append(("loader_alias_replay", 0))
    else:
        require(case["calls"] == 1 and not any(name.startswith("loader_alias_replay_") for name in symbols) and
                symbols["loader_alias_retire_guard_return"] == symbols["anon_init_arguments_site"],
                "Loader-alias single-call continuation differs")
    rows = []
    for prefix, delta in prefixes:
        site = symbols[prefix + "_arguments_site"]
        wanted = caller_bytes(symbols, prefix, delta)
        offset = section["offset"] + site - section["address"]
        require(section["address"] <= site and site + len(wanted) <= section["address"] + section["size"] and
                bool(native_ranges) and all(site + len(wanted) <= lo or hi <= site for lo, hi in native_ranges),
                "Loader-alias caller overlaps a native object or leaves text")
        require(raw[offset:offset + len(wanted)] == wanted, "Loader-alias exact caller bytes differ")
        rows.append(dict(prefix=prefix, address=site, bytes=len(wanted), file_offset=offset, hex=wanted.hex()))
    return dict(bits=bits, caller_segments=rows, retirement_calls_bound=case["calls"],
        request_pointer_delta=case["request_delta"], four_full64_arguments=True, status_guard_bits=64,
        count_and_status_publication_owned_by_hia=True, assembly_observation_publications=0,
        repeated_call_uses_identical_valid_arguments=case["calls"] == 2,
        absolute_symbol_width_conversions=conversions, section_relative_symbol_values_exact=True)


def derive_unaligned(raw, bits, symbols, elf, native_ranges):
    parent_case = dict(calls=1, request_delta=0)
    parent = bind_caller(raw, bits, symbols, parent_case, elf, native_ranges)
    row = parent["caller_segments"][0]
    before, after = bytes.fromhex(row["hex"]), caller_bytes(symbols, "loader_alias_retire", 1)
    require(len(before) == len(after) == 42 and before != after, "Loader-alias operand derivation differs")
    offset = row["file_offset"]
    changed = raw[:offset] + after + raw[offset + len(before):]
    differences = [dict(file_offset=offset + i, address=row["address"] + i, old=a, new=b)
                   for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
    require(differences and all(3 <= r["address"] - row["address"] < 7 for r in differences),
            "Loader-alias derivation changed more than request displacement")
    binding = bind_caller(changed, bits, symbols, CATALOG["unaligned-request"], elf, native_ranges)
    return changed, dict(binding=binding, complete_file_bytes_compared=len(raw), changed_bytes=differences,
        all_other_file_bytes_identical=True, native_object_bytes_unchanged=True,
        all_symbols_and_section_layout_unchanged=True)


def compile_replay(output, built, observer, candidate):
    """Assemble the original extra call and link only sealed retained objects."""
    source, obj = output / "caller.S", output / "caller.o"
    source.write_bytes(source_replay(candidate.BOOT.read_bytes(), observer))
    tools = {name: built["tools"][name] for name in ("cc", "ld", "objcopy")}
    for row in tools.values():
        read_receipt(row)
    journal = []
    candidate.command(output, "assemble-replay", [tools["cc"]["path"], "-m64", "-c", "-nostdlib",
        "-fno-pie", source, "-o", obj], journal)
    linked, image, linker = output / "guest.elf", output / "guest32.elf", output / "runtime.ld"
    linker.write_bytes(read_receipt(built["executable"]["linker"]))
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    paths, hashes = candidate.selected_objects(base, built["component"])
    snapshots = candidate.snapshots
    with snapshots.sealed_objects([obj], [candidate.sha(obj.read_bytes())]) as boot, \
            snapshots.sealed_objects(paths, hashes) as native, \
            snapshots.sealed_objects([linker], [candidate.sha(linker.read_bytes())]) as script:
        candidate.command(output, "link", [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack",
            "-z", "max-page-size=0x1000", "-T", script["paths"][0], "-o", linked,
            *boot["paths"], *native["paths"]], journal,
            pass_fds=boot["descriptors"] + native["descriptors"] + script["descriptors"])
        snapshots.verify_originals([obj], boot["payloads"])
        snapshots.verify_originals(paths, native["payloads"])
        snapshots.verify_originals([linker], script["payloads"])
        seals = dict(objects=102, object_sha256=native["sha256"], native_seals=native["seals"],
                     observer_seals=boot["seals"], linker_seals=script["seals"])
    candidate.command(output, "convert", [tools["objcopy"]["path"], "-O", "elf32-i386", linked, image], journal)
    executable = dict(linked=identity(linked), image=identity(image), observer=identity(obj), linker=identity(linker))
    return executable, dict(caller_source=identity(source), tools=tools, commands=journal, sealed_inputs=seals)


def verify_replay_commands(output, replay, executable, built, observer, candidate):
    require(read_receipt(replay["caller_source"]) == source_replay(candidate.BOOT.read_bytes(), observer) and
            replay["caller_source"]["path"] == str(output / "caller.S") and
            executable["observer"]["path"] == str(output / "caller.o") and
            executable["linker"]["path"] == str(output / "runtime.ld") and
            read_receipt(executable["linker"]) == read_receipt(built["executable"]["linker"]),
            "Loader-alias replay source, object or linker role differs")
    require(replay["tools"] == {name: built["tools"][name] for name in ("cc", "ld", "objcopy")},
            "Loader-alias replay build tools differ")
    for row in replay["tools"].values():
        read_receipt(row)
    read_receipt(executable["observer"])
    journal = roles.strict_json((output / "commands.json").read_bytes())
    require(journal == replay["commands"] and [row["label"] for row in journal] ==
            ["assemble-replay", "link", "convert"], "Loader-alias build command inventory differs")
    descriptors = journal[1]["inherited_descriptors"]
    require(type(descriptors) is list and len(descriptors) == len(set(descriptors)) == 104 and
            all(type(value) is int and value >= 3 for value in descriptors),
            "Loader-alias sealed descriptor inventory differs")
    fds = ["/proc/self/fd/" + str(value) for value in descriptors]
    tools = replay["tools"]
    expected = [
        [tools["cc"]["path"], "-m64", "-c", "-nostdlib", "-fno-pie", str(output / "caller.S"),
         "-o", str(output / "caller.o")],
        [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", fds[-1], "-o", executable["linked"]["path"], *fds[:-1]],
        [tools["objcopy"]["path"], "-O", "elf32-i386", executable["linked"]["path"], executable["image"]["path"]],
    ]
    for index, (row, argv) in enumerate(zip(journal, expected, strict=True)):
        require(row["command"] == argv and row["cwd"] == str(output) and row["returncode"] == 0 and
                row["timeout_seconds"] == 900 and row["elapsed_seconds"] >= 0 and
                (index == 1 or row["inherited_descriptors"] == []), "Loader-alias build command differs")
        for stream in ("stdout", "stderr"):
            require(row[stream]["path"] == str(output / (row["label"] + "." + stream)),
                    "Loader-alias build output role differs")
            read_receipt(row[stream])
    base = roles.strict_json(read_receipt(built["baseline"]["report"]))
    _, hashes = candidate.selected_objects(base, built["component"])
    seals = replay["sealed_inputs"]
    require(seals == dict(objects=102, object_sha256=hashes,
        native_seals=candidate.snapshots.ALL_SEALS, observer_seals=candidate.snapshots.ALL_SEALS,
        linker_seals=candidate.snapshots.ALL_SEALS), "Loader-alias sealed original objects differ")


def storage_binding(executable, physical, built, observer):
    parent = observer.support.elf(read_receipt(built["executable"]["linked"]))
    expected = {name: {key: parent["sections"][name][key] for key in ("type", "flags", "address", "size", "data")}
                for name in (".data", ".bss")}
    for key in ("linked", "image"):
        parsed = observer.support.elf(read_receipt(executable[key]))
        require({name: {field: parsed["sections"][name][field] for field in row} for name, row in expected.items()} == expected,
                "Loader-alias initial writable storage changed")
    roots = [row for row in physical["resident_roots"] if row["kind"] != "readonly"]
    require(roots == [row for row in built["physical_binding"]["resident_roots"] if row["kind"] != "readonly"] and
            physical["ownership_reservations"] == built["physical_binding"]["ownership_reservations"],
            "Loader-alias resident state or physical reservations changed")
    return dict(original_writable_storage_identical=True, resident_state_roots=roots,
                original_ownership_reservations_identical=True)


def variant_bindings(executable, physical, built, observer, candidate, name):
    symbols = physical["symbols"]
    native = executable["executable_binding"]["images"][0]["native"]
    require(len(native) == 102, "Loader-alias native object inventory differs")
    intervals = [(row["text_base"], row["text_base"] + row["text_bytes"]) for row in native]
    calls = {key: bind_caller(read_receipt(executable[key]), bits, symbols, CATALOG[name], observer.support.elf, intervals)
             for key, bits in (("linked", 64), ("image", 32))}
    common = [{k: v for k, v in row.items() if k != "file_offset"} for row in calls["linked"]["caller_segments"]]
    require(common == [{k: v for k, v in row.items() if k != "file_offset"}
                       for row in calls["image"]["caller_segments"]], "Loader-alias ELF32/ELF64 callers differ")
    linked, image = executable["linked"]["path"], executable["image"]["path"]
    original_calls = candidate.runtime.call_binding(linked, image, symbols)
    require(len(original_calls) == 25, "Loader-alias original direct-call inventory differs")
    helper_site, helper_return = symbols["fault_controls_call_site"], symbols["fault_controls_call_return"]
    helper = b"\xe8" + struct.pack("<i", symbols[candidate.EXPORT] - helper_return)
    require(helper_site + 5 == helper_return and all(candidate.section_bytes(observer.support.elf(read_receipt(executable[key])),
        helper_site, 5) == helper for key in ("linked", "image")), "Loader-alias fault-controls helper call changed")
    return dict(caller_images=calls, original_direct_calls=original_calls,
        fault_controls_call=dict(site=helper_site, returned=helper_return, target=candidate.EXPORT, bytes_hex=helper.hex()),
        direct_assembly_call_sites=25 + 1 + int(CATALOG[name]["calls"] == 2),
        original_stack_transport=candidate.runtime.stack_binding(linked, image, symbols),
        original_boot_policy=candidate.runtime.boot_policy_binding(linked, image, symbols),
        original_anon_start_transport=candidate.runtime.anon_start_binding(linked, image, symbols),
        storage=storage_binding(executable, physical, built, observer))


def verify_variant(variant, built, observer, candidate, *, rerun_stack=True):
    name = variant["variant"]
    require(variant["schema"] == SCHEMA and variant["status"] == "PREPARED" and name in CATALOG and
            variant["parent_image"] == built["executable"]["image"] and
            variant["test_only_caller_variant"] is True and variant["standard_caller_binding_claimed"] is False and
            variant["native_implementation_changed"] is False and
            all(type(variant[key]) is int and variant[key] == 0 for key in
                ("new_native_compiler_executions", "live_guest_modifications", "privileged_host_calls")),
            "Loader-alias variant scope differs")
    replay = name == "occupied-receipt-replay"
    require(all(type(variant[key]) is int and variant[key] == int(replay) for key in
            ("new_boot_assembler_executions", "new_linker_executions", "new_elf_converter_executions")),
            "Loader-alias variant tool counts differ")
    output, executable = Path(variant["output"]), variant["executable"]
    require(output.is_absolute() and set(executable) ==
            ({"linked", "image", "executable_binding", "observer", "linker"} if replay else
             {"linked", "image", "executable_binding"}), "Loader-alias executable inventory differs")
    for key, filename in (("linked", "guest.elf"), ("image", "guest32.elf")):
        require(executable[key]["path"] == str(output / filename), "Loader-alias image path role differs")
        read_receipt(executable[key])
    if replay:
        require(variant["derivation_kind"] == "original-source-replay-insertion" and variant["operand_derivation"] is None,
                "Loader-alias replay was labeled operand-only")
        verify_replay_commands(output, variant["replay_build"], executable, built, observer, candidate)
        require(variant["observer_binding"] == candidate.observer_binding(executable["observer"]["path"],
            executable["linked"]["path"], executable["image"]["path"]), "Whole replay bootstrap binding differs")
    else:
        require(variant["derivation_kind"] == "request-displacement-only" and
                variant["replay_build"] is None and variant["observer_binding"] is None,
                "Loader-alias unaligned derivation scope differs")
        proof = {}
        for key, bits in (("linked", 64), ("image", 32)):
            expected, proof[key] = derive_unaligned(read_receipt(built["executable"][key]), bits,
                built["physical_binding"]["symbols"], observer.support.elf, cr3.ranges(built))
            require(read_receipt(executable[key]) == expected, "Loader-alias image differs outside declared operand")
        require(proof == variant["operand_derivation"], "Loader-alias operand proof differs")
    require(executable["executable_binding"] == cr3.native_binding(executable, built, candidate),
            "Whole loader-alias native binding differs")
    physical = candidate.runtime.physical_binding(executable["linked"]["path"])
    require(physical == variant["physical_binding"] and
            (replay or physical == built["physical_binding"]), "Loader-alias physical graph differs")
    require(variant["caller_binding"] == variant_bindings(executable, physical, built, observer, candidate, name),
            "Loader-alias caller, storage or original policy binding differs")
    proofs = variant["stack_proofs"]
    require(set(proofs) == {"boot", "fault", "syscall", "callback"} and
            all(row["status"] == "PASS" and row["native_regions"] == 102 for row in proofs.values()),
            "Loader-alias stack proofs omit original objects")
    if rerun_stack:
        require(proofs == candidate.stack_proofs(executable, physical), "Loader-alias complete stack proofs changed")
    require(type(variant["image_frozen_monotonic_ns"]) is int and
            variant["image_frozen_monotonic_ns"] > built["image_frozen_monotonic_ns"],
            "Loader-alias image freeze differs")
    return variant


def build_variant(output, name, built, observer, candidate):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    require(name in CATALOG, "Unknown loader-alias refusal")
    replay = name == "occupied-receipt-replay"
    executable, operand, compiled = {}, None, None
    if replay:
        executable, compiled = compile_replay(output, built, observer, candidate)
    else:
        operand = {}
        for key, bits, filename in (("linked", 64, "guest.elf"), ("image", 32, "guest32.elf")):
            raw, operand[key] = derive_unaligned(read_receipt(built["executable"][key]), bits,
                built["physical_binding"]["symbols"], observer.support.elf, cr3.ranges(built))
            path = output / filename
            path.write_bytes(raw)
            executable[key] = identity(path)
    executable["executable_binding"] = cr3.native_binding(executable, built, candidate)
    physical = candidate.runtime.physical_binding(executable["linked"]["path"])
    result = dict(schema=SCHEMA, status="PREPARED", output=str(output), variant=name,
        parent_image=built["executable"]["image"], executable=executable, physical_binding=physical,
        derivation_kind="original-source-replay-insertion" if replay else "request-displacement-only",
        operand_derivation=operand, replay_build=compiled,
        observer_binding=candidate.observer_binding(executable["observer"]["path"],
            executable["linked"]["path"], executable["image"]["path"]) if replay else None,
        caller_binding=variant_bindings(executable, physical, built, observer, candidate, name),
        stack_proofs=candidate.stack_proofs(executable, physical),
        image_frozen_monotonic_ns=time.monotonic_ns(), test_only_caller_variant=True,
        standard_caller_binding_claimed=False, native_implementation_changed=False,
        new_native_compiler_executions=0, privileged_host_calls=0, live_guest_modifications=0,
        new_boot_assembler_executions=int(replay), new_linker_executions=int(replay),
        new_elf_converter_executions=int(replay))
    verify_variant(result, built, observer, candidate, rerun_stack=False)
    candidate.write_json(output / "variant.json", result)
    return result


def scope(report, built):
    roles.built_scope(built)
    require(report["original_image"] == built["executable"]["image"] and report["full_linux_acceptance"] == "HOLD" and
            report["test_only_caller_variants"] is True and report["original_observer_body_reused"] is True and
            all(report[key] is False for key in ("standard_caller_binding_claimed", "default_profile_changed",
                "runtime_qualified", "full_runtime_consumer_matrix_qualified", "native_implementation_changed",
                "live_guest_memory_modified", "live_cpu_control_state_modified", "initial_frame_release_qualified",
                "general_recovery_or_smp_claimed", "historical_reports_rewritten", "validator_functions_replaced")),
            "Loader-alias campaign scope differs")
    require([row["case"] for row in report["results"]] == cases() and set(report["variants"]) == set(CATALOG),
            "Loader-alias campaign inventory differs")
    for row in report["results"]:
        expected = CATALOG[row["case"]["refusal"]]
        observed = row["result"]["observations"]
        retirement = observed["native_loader_alias_retire"]
        require(row["result"]["status"] == observed["status"] == retirement["status"] == "PASS" and
                observed["phase"] == 8 and observed["native_refusal_status"] == expected["status"] and
                all(type(retirement[key]) is int and retirement[key] == value for key, value in
                    dict(native_calls=expected["calls"], native_status=expected["status"],
                         native_successes=int(expected["retired"]), native_refusals=1).items()) and
                retirement["retired"] is expected["retired"] and retirement["occupied_receipt_replay_refused"] is expected["retired"] and
                retirement["page_free_or_smp_shootdown_qualified"] is False and
                observed["all_six_claims_retained"] is True and observed["backing_disk_unchanged"] is True and
                observed["standard_caller_binding_claimed"] is False and
                all(type(observed[key]) is int and observed[key] == value for key, value in
                    dict(actual_syscalls=0, completed_returns=0, kernel_page_allocations=6, kernel_page_frees=0,
                         initialized_physical_bytes_compared=20480).items()),
                "Loader-alias refusal or retained page observation differs")
    totals = dict(boots=4, actual_native_retirement_calls=6, native_successes=2, native_refusals=4,
        actual_syscalls=0, completed_returns=0, candidate_native_objects=102,
        actual_user_page_allocations=24, actual_page_frees=0, initialized_code_data_bytes_compared=81920,
        opaque_stack_pages=4, privileged_host_calls=0, new_native_compiler_executions=0,
        new_boot_assembler_executions=1, new_linker_executions=1, new_elf_converter_executions=1,
        user_program_assembler_executions=4)
    require(report["full_alias4_matrix_qualified"] is True and report["native_statuses_exercised"] == [0, 6, 17] and
            all(type(report[key]) is int and report[key] == value for key, value in totals.items()),
            "Loader-alias aggregate totals differ")
