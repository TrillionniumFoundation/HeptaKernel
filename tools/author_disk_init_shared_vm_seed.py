#!/usr/bin/env python3
"""Author an inactive, metadata-only VM v2 pre-init seed from pinned source.

Only source generation, exact-byte input checks and bounded grammar/type
parsing run here. No HIA entry, compiler, linker, native library or guest runs.
"""
from __future__ import annotations
import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/disk_init_shared_vm_seed.hepta"
ABI = "compatibility/disk-init-shared-vm-seed-abi.json"
PROOF = "compatibility/disk-init-shared-vm-seed-static-proof.json"
DOC = "docs/disk-init-shared-vm-seed.md"
PROFILE = "hepta.hia.program.link-views.v1"
EXPORT = "native_disk_init_shared_vm_seed"
PINS = {
 "arch/x86_64/disk_init_boot.S": [22101, "6f7a99506b8b09f75a577c0a24078073077e515ff686ba341ab2f99e5a71ea0f", "1d47d0f3d0ad61a241a55cf111b840a7236d21a5"],
 "compatibility/disk-init-shared-vm-coordinator-contract.json": [10785, "3831852810f8e696d43fb1ec937eb69246c083a8dade11164b434df28ae65e3c", "80652761c06583c9b2c590777d1b789b06f7a1c4"],
 "compatibility/disk-init-shared-vm-v2.json": [3484, "da5ca5224f70c3230b9d625ac7b54bd3d3620603ac211ceb1e8a82476b74460a", "c105b91ba8ba7ee3dadf2f460b0ae74981a3969a"],
 "compatibility/hia-link-views-toolchain-lock.json": [2823, "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67", "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"],
 "src/disk_init_anon_coordinator.hepta": [112335, "d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504", "76a1f7b18442f0e85dc0532e9eaa0b3b91f0084d"],
 "src/disk_init_elf_accounting.hepta": [32146, "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543", "23fe59204a9e81c0a0f4ba15a53c42299bfa0752"],
 "src/disk_init_exec_start.hepta": [7916, "6a3942781fcd66b487ce81dd87d5cc34442730c503ecc0f79ff56af6b01e5957", "fcc21221e7b030fe9ddcc40eb42027a6b99b18b6"],
 "src/disk_init_pages_start.hepta": [7841, "f3321b2672f7a9138caed72f316acca07eb1ed7a7065df2548f8731991cbd505", "1d6e03448a029216574193e904b46768afa24413"],
 "src/disk_init_shared_vm_coordinator.hepta": [194048, "34374d2c10796fd8090998484b062b99cdb248922be7c58d4558a8c0da7e55ba", "6b55d9d7baa7cb4a9b60c09351446335a36e4700"],
 "tools/build_disk_init_runtime.py": [132238, "e9e556c9c5028faa12814b818227d9de5391484802adf27ca9c97d59e4cb9032", "24d28b92b8632e2453de290613e2b689262e2bad"],
 "tools/check_mm_policy_source_model.py": [44786, "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b", "17640f77dd5ccaeb1a67042ca2006145cf1b286d"]
}
ELF_HELPERS = ("elf_accounting_header_profile", "elf_accounting_admit",
               "read16", "read32", "read64", "layout_policy", "layout_read",
               "elf_accounting_store64")
ZERO_RANGES = ((256, 3840), (8192, 32768))
FIXED_FIELDS = ((184, 752), (192, 8736), (200, 16928), (208, 2048),
                (216, 24576), (240, 5184))
STATUS = {"success_seed_prepared_only": 0, "shape_refused": 128,
          "v1_configuration_or_envelope_refused": 129,
          "fresh_boot_zero_regions_refused": 130, "absolute_ceiling_refused": 131,
          "original_ELF_admission": "unchanged codes1..13",
          "original_ELF_header_profile": 64, "original_ELF_layout_profile": 65}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def checked_write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    if path.read_bytes() != raw:
        path.unlink()
        raise ValueError("written bytes differ: " + str(path))


class Function:
    def __init__(self, name, params, result, effects):
        self.name, self.params, self.result, self.effects = name, list(params), result, effects
        self.lines, self.counter = [], 0

    def block(self, label, params=None):
        params = self.params if params is None and label == "start" else (params or [])
        values = {name: label + "_" + name for name, _ in params}
        self.lines.append("block " + label + "(" + ",".join(values[name] + ":" + typ for name, typ in params) + ")")
        return values

    def value(self, typ, op, *args, attrs=None):
        self.counter += 1
        name = "seed_v" + str(self.counter)
        line = "  " + name + ":" + typ + " = " + op + "(" + ",".join(args) + ")"
        if attrs is not None:
            line += " " + json.dumps(attrs, separators=(",", ":"))
        self.lines.append(line)
        return name

    def const(self, value, typ="u64"):
        return self.value(typ, "const", attrs={"value": value})

    def call(self, typ, name, *args):
        return self.value(typ, "call", *args, attrs={"function": name})

    def both(self, *conditions):
        require(conditions, "nonempty condition")
        value = conditions[0]
        for other in conditions[1:]:
            value = self.value("bool", "bool.and", value, other)
        return value

    def branch(self, condition, yes, yes_args, no, no_args=()):
        self.lines.append("  branch " + condition + " " + yes + "(" + ",".join(yes_args) +
                          ") " + no + "(" + ",".join(no_args) + ")")

    def jump(self, target, *args):
        self.lines.append("  jump " + target + "(" + ",".join(args) + ")")

    def ret(self, value):
        self.lines.append("  ret(" + value + ")")

    def status(self, label, value):
        self.block(label, [])
        self.ret(self.const(value, "u32"))

    def render(self):
        arguments = ",".join("start_" + name + ":" + typ for name, typ in self.params)
        return ("fn " + self.name + "(" + arguments + ") -> (" + self.result +
                ") effects(" + ",".join(self.effects) + ") entry(start)\n" +
                "\n".join(self.lines) + "\nend\n")


def seed_entry():
    params = [("image", "readbuf"), ("owners", "mutbuf"), ("ceiling", "u64")]
    f = Function(EXPORT, params, "u32", ("read", "write", "trap"))
    p = f.block("start")
    image_bytes = f.value("usize", "buffer.len", p["image"])
    owners_bytes = f.value("usize", "buffer.len", p["owners"])
    shape = f.both(f.value("bool", "compare.ge", image_bytes, f.const(176, "usize")),
                   f.value("bool", "compare.le", image_bytes, f.const(65536, "usize")),
                   f.value("bool", "compare.eq", owners_bytes, f.const(65600, "usize")))
    f.branch(shape, "configuration", tuple(p.values()), "shape_refusal")
    p = f.block("configuration", params)
    v1 = f.call("bool", "seed_v1_config", p["owners"])
    envelope = f.call("bool", "seed_owner_layout", p["owners"])
    f.branch(f.both(v1, envelope), "empty", tuple(p.values()), "configuration_refusal")
    p = f.block("empty", params)
    checks = [f.call("bool", "seed_zero_range", p["owners"], f.const(at), f.const(size))
              for at, size in ZERO_RANGES]
    f.branch(f.both(*checks), "admit", tuple(p.values()), "nonempty_refusal")
    p = f.block("admit", params)
    status = f.call("u32", "elf_accounting_admit", p["image"])
    okay = f.value("bool", "compare.eq", status, f.const(0, "u32"))
    f.branch(okay, "header", tuple(p.values()), "ELF_refusal", (status,))
    p = f.block("header", params)
    header = f.call("bool", "elf_accounting_header_profile", p["image"])
    f.branch(header, "layout", tuple(p.values()), "header_refusal")
    p = f.block("layout", params)
    layout = f.call("bool", "layout_policy", p["image"])
    f.branch(layout, "derive", tuple(p.values()), "layout_refusal")
    p = f.block("derive", params)
    code_start = f.call("u64", "read64", p["image"], f.const(80, "usize"))
    code_size = f.call("u64", "read64", p["image"], f.const(104, "usize"))
    data_start = f.call("u64", "read64", p["image"], f.const(136, "usize"))
    data_size = f.call("u64", "read64", p["image"], f.const(160, "usize"))
    code_end = f.value("u64", "int.add.wrap", code_start, code_size)
    data_end = f.value("u64", "int.add.wrap", data_start, data_size)
    later = f.value("bool", "compare.ge", data_end, code_end)
    high = f.value("u64", "select", later, data_end, code_end)
    aligned = f.value("u64", "int.add.wrap", high, f.const(4095))
    minimum = f.value("u64", "bit.and", aligned, f.const((1 << 64) - 4096))
    arena_end = f.value("u64", "int.add.wrap", minimum, f.const(64 * 4096))
    allowed = f.both(f.value("bool", "compare.ge", p["ceiling"], minimum),
                     f.value("bool", "compare.le", p["ceiling"], arena_end))
    commit_args = (p["owners"], p["ceiling"], code_start, code_end, data_start, data_end, minimum, arena_end)
    f.branch(allowed, "commit", commit_args, "ceiling_refusal")
    commit_params = [("owners", "mutbuf"), ("ceiling", "u64"), ("code_start", "u64"),
                     ("code_end", "u64"), ("data_start", "u64"), ("data_end", "u64"),
                     ("minimum", "u64"), ("arena_end", "u64")]
    p = f.block("commit", commit_params)
    for at, value in FIXED_FIELDS:
        f.call("u32", "elf_accounting_store64", p["owners"], f.const(at, "usize"), f.const(value))
    for at, key in ((224, "minimum"), (232, "arena_end"), (1168, "code_start"),
                    (1176, "code_end"), (1184, "data_start"), (1192, "data_end"), (1200, "ceiling")):
        f.call("u32", "elf_accounting_store64", p["owners"], f.const(at, "usize"), p[key])
    f.call("u32", "elf_accounting_store64", p["owners"], f.const(8, "usize"), f.const(2))
    f.call("u32", "elf_accounting_store64", p["owners"], f.const(0, "usize"),
           f.const(int.from_bytes(b"HKVMC002", "little")))
    f.ret(f.const(0, "u32"))
    p = f.block("ELF_refusal", [("status", "u32")])
    f.ret(p["status"])
    for label, value in (("shape_refusal", 128), ("configuration_refusal", 129),
                         ("nonempty_refusal", 130), ("header_refusal", 64),
                         ("layout_refusal", 65), ("ceiling_refusal", 131)):
        f.status(label, value)
    return f.render()


def zero_range():
    f = Function("seed_zero_range", [("owners", "mutbuf"), ("base", "u64"), ("size", "u64")],
                 "bool", ("read", "trap"))
    p = f.block("start")
    f.jump("loop", p["owners"], p["base"], p["size"], f.const(0))
    params = f.params + [("index", "u64")]
    p = f.block("loop", params)
    more = f.value("bool", "compare.lt", p["index"], p["size"])
    f.branch(more, "byte", tuple(p.values()), "yes")
    p = f.block("byte", params)
    offset = f.value("u64", "int.add.wrap", p["base"], p["index"])
    at = f.value("usize", "int.cast", offset, attrs={"mode": "wrap"})
    byte = f.value("u8", "buffer.load", p["owners"], at)
    okay = f.value("bool", "compare.eq", byte, f.const(0, "u8"))
    f.branch(okay, "next", tuple(p.values()), "no")
    p = f.block("next", params)
    successor = f.value("u64", "int.add.wrap", p["index"], f.const(1))
    f.jump("loop", p["owners"], p["base"], p["size"], successor)
    for label, value in (("yes", True), ("no", False)):
        f.block(label, [])
        f.ret(f.const(value, "bool"))
    return f.render()


def function_bodies(raw):
    text = raw.decode("ascii")
    matches = list(re.finditer(r"^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n", text, re.M | re.S))
    result = {match[1]: match[0] for match in matches}
    require(len(matches) == len(result), "unique source function names")
    require(all("\n\n" not in body for body in result.values()), "canonical helper separators")
    return result


def mut_transport(original, before, after, reader=False):
    adapted = original.replace("fn " + before + "(", "fn " + after + "(", 1)
    adapted = adapted.replace(":readbuf", ":mutbuf")
    if not reader:
        adapted = adapted.replace('{"function":"ac_read"}', '{"function":"seed_context_read"}')
    restored = adapted.replace("fn " + after + "(", "fn " + before + "(", 1)
    restored = restored.replace(":mutbuf", ":readbuf")
    if not reader:
        restored = restored.replace('{"function":"seed_context_read"}', '{"function":"ac_read"}')
    require(restored == original, "inverse read-capability transport changed predicates: " + before)
    return adapted


def v2_config_derivation(old_body, new_body):
    expected = {37: (int.from_bytes(b"HKVMC001", "little"), int.from_bytes(b"HKVMC002", "little")),
                42: (1, 2), 121: (0, 752), 126: (0, 8736), 131: (0, 16928),
                136: (0, 2048), 141: (0, 24576), 146: (0, 0x40008000),
                151: (0, 0x40048000), 156: (0, 5184)}
    restored = new_body
    changes = []
    for name, (old, new) in expected.items():
        needle = "  ac_config__v" + str(name) + ':u64 = const() {"value":' + str(new) + "}"
        replacement = "  ac_config__v" + str(name) + ':u64 = const() {"value":' + str(old) + "}"
        require(restored.count(needle) == 1, "fixed v2 config literal")
        restored = restored.replace(needle, replacement, 1)
        changes.append(dict(SSA="ac_config__v" + str(name), old_value=old, new_value=new))
    suffix = ('  sc_configuration_extra:bool = call(context) {"function":"sc_config_extra"}\n'
              '  sc_configuration_complete:bool = bool.and(ac_config__v247,sc_configuration_extra)\n'
              '  ret(sc_configuration_complete)\n')
    require(restored.count(suffix) == 1, "exact v2 additional predicate")
    restored = restored.replace(suffix, "  ret(ac_config__v247)\n", 1)
    require(restored == old_body, "v1/v2 configuration relation differs")
    return changes


def bound_inputs():
    result = {}
    for name, (size, digest, blob) in PINS.items():
        raw = (ROOT / name).read_bytes()
        require(identity(raw) == dict(bytes=size, sha256=digest, git_blob=blob), "frozen dependency differs: " + name)
        result[name] = raw
    lock = json.loads(result["compatibility/hia-link-views-toolchain-lock.json"])
    require(lock["profile"] == PROFILE and lock["compiler_sha256"] ==
            "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4", "views source contract")
    require(lock["metadata_contract"] == 1 and lock["public_view_runtime_alias_check"] is False, "caller alias contract")
    return result


def source_program(inputs):
    old = function_bodies(inputs["src/disk_init_anon_coordinator.hepta"])
    shared = function_bodies(inputs["src/disk_init_shared_vm_coordinator.hepta"])
    elf = function_bodies(inputs["src/disk_init_elf_accounting.hepta"])
    replacements = v2_config_derivation(old["ac_config"], shared["ac_config"])
    adapted = {
        "seed_v1_config": ("src/disk_init_anon_coordinator.hepta", "ac_config",
                           mut_transport(old["ac_config"], "ac_config", "seed_v1_config")),
        "seed_owner_layout": ("src/disk_init_shared_vm_coordinator.hepta", "sc_config_extra",
                              mut_transport(shared["sc_config_extra"], "sc_config_extra", "seed_owner_layout")),
        "seed_context_read": ("src/disk_init_anon_coordinator.hepta", "ac_read",
                              mut_transport(old["ac_read"], "ac_read", "seed_context_read", reader=True))}
    parts = [seed_entry(), zero_range(), *(row[2] for row in adapted.values()),
             old["ac_numeric"], old["ac_disjoint"], *(elf[name] for name in ELF_HELPERS)]
    raw = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n" + "".join(parts)).encode("ascii")
    require(raw.endswith(b"\n") and all(line.strip() for line in raw.splitlines()), "canonical source text")
    copied = {name: dict(source="src/disk_init_elf_accounting.hepta", **identity(elf[name].encode()), byte_identical=True)
              for name in ELF_HELPERS}
    for name in ("ac_numeric", "ac_disjoint"):
        copied[name] = dict(source="src/disk_init_anon_coordinator.hepta", **identity(old[name].encode()), byte_identical=True)
    transports = {name: dict(source=row[0], original_name=row[1],
                             original=identity(function_bodies(inputs[row[0]])[row[1]].encode()),
                             adapted=identity(row[2].encode()), inverse_byte_equal=True,
                             changes="function name, readbuf formal capability to mutbuf, and matching read-helper call target only")
                  for name, row in adapted.items()}
    parser_raw = inputs["tools/check_mm_policy_source_model.py"]
    module = types.ModuleType("_seed_fixed_source_parser_17640f77")
    module.__file__ = str(ROOT / "tools/check_mm_policy_source_model.py")
    sys.modules[module.__name__] = module
    exec(compile(parser_raw, module.__file__, "exec"), module.__dict__)
    program = module.parse_program(raw)
    require(program.exports == (EXPORT,), "one fixed export")
    signature = program.functions[EXPORT]
    require(tuple(typ for _, typ in signature.params) == ("readbuf", "mutbuf", "u64") and signature.result == "u32",
            "five-word public signature")
    counts = dict(program.structure)
    counts["value_instructions"] = len(re.findall(rb"^  (?:\w+:\w+|_) = ", raw, re.M))
    counts["terminators"] = counts["blocks"]
    counts["buffer_load_sites"] = raw.count(b"buffer.load(")
    counts["buffer_store_sites"] = raw.count(b"buffer.store(")
    counts["typed_cfg_edges"] = len(re.findall(rb"^  branch ", raw, re.M)) * 2 + len(re.findall(rb"^  jump ", raw, re.M))
    require(counts["imports"] == 0 and counts["buffer_store_sites"] == 1, "no imports; original single store helper")
    operators = Counter(op.decode() for op in re.findall(rb"^  (?:\w+:\w+|_) = ([\w.]+)\(", raw, re.M))
    return raw, counts, dict(sorted(operators.items())), copied, transports, replacements


def source_inventory(raw):
    bodies = function_bodies(raw)
    graph = {name: re.findall(r'"function":"(\w+)"', body) for name, body in bodies.items()}
    require(all(child in bodies for children in graph.values() for child in children), "internal call closure")
    stores = [name for name, body in bodies.items() if "buffer.store(" in body]
    require(stores == ["elf_accounting_store64"], "only original byte writer stores")
    public = bodies[EXPORT]
    before, commit = public.split("block commit(", 1)
    commit, after = commit.split("block ELF_refusal(", 1)
    require('"function":"elf_accounting_store64"' not in before + after, "all writer calls are in commit")
    require(commit.count('"function":"elf_accounting_store64"') == 15, "fifteen disjoint u64 writes")
    require("branch " not in commit and "jump " not in commit, "no post-write refusal path")
    return graph


def dependency_identities():
    return {name: dict(zip(("bytes", "sha256", "git_blob"), row)) for name, row in sorted(PINS.items())}


def scope():
    return dict(status="INACTIVE_SOURCE_ONLY",
                native_compiler_invocations=0, linker_invocations=0, native_subject_entries=0,
                native_libraries_loaded=0, native_prelink_entries=0, guest_runs=0,
                privileged_operations=0, HIA_source_interpreter_entries=0,
                actual_owner_union_or_initialization_validated=False,
                image_to_live_MM_authority_established=False,
                RLIMIT_DATA_or_other_process_policy_produced=False,
                runtime_route_installed=False, full_linux_acceptance="HOLD")


def abi_document(source, counts, operators, copied, transports, replacements):
    return dict(
        schema="heptakernel.disk-init-shared-vm-seed-abi.v1",
        profile=PROFILE, source=SOURCE, source_bytes=len(source), source_sha256=identity(source)["sha256"],
        exports=[dict(name=EXPORT, parameters=["readbuf", "mutbuf", "u64"], result="u32",
                      effects=["read", "write", "trap"], effects_mask=14, result_type_id=3,
                      parameters_type_ids=[6, 7, 1], machine_argument_words=5, view_contract=1)],
        imports=[], parameters=[
            dict(name="image", type="readbuf", minimum_bytes=176, maximum_bytes=65536,
                 supplied_bytes="exact file_size prefix of the same immutable fetched image"),
            dict(name="owners", type="mutbuf", bytes=65600,
                 actual_current_root="system_context[0:65600], including context40960/pool12288/paging64/claim12288"),
            dict(name="initial_address_ceiling", type="u64", units="absolute virtual byte address",
                 minimum=0x40008000, maximum=0x40048000,
                 is_RLIMIT_DATA_byte_count=False, has_RLIM_INFINITY_special_case=False)],
        result="u32", effects=["read", "write", "trap"], machine_argument_words=5,
        compiler_contract=dict(profile=PROFILE, compiler_sha256=
            "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
            expected_metadata_magic="HIALVW01", expected_export_records=1,
            expected_record_bytes=320, expected_header_bytes=32, expected_metadata_bytes=352,
            source_contract_only=True, native_object_not_built_by_author=True),
        admission_order=["exact root shapes", "unchanged v1 config predicates plus contiguous owner-envelope geometry",
                         "fresh default-boot zero regions", "original whole-image ELF admission",
                         "original ELF header profile", "original accepted two-load layout",
                         "derive ranges from immutable image", "absolute ceiling within fixed heap arena", "commit"],
        statuses=STATUS, first_store_after_all_status_refusals=True,
        zero_regions=[dict(offset=at, bytes=size, end=at + size) for at, size in ZERO_RANGES],
        zero_region_reason="The pinned default boot declares these complete context intervals zero and all prior startup owners preserve them. This seed refuses live or previously used v1 state.",
        official_metadata_preserved=[4096, 4096],
        declared_owner_geometry=dict(context=[0, 40960], pool=[40960, 12288], paging_header=[53248, 64],
                                     claim=[53312, 12288], envelope_bytes=65600,
                                     extra_conditions="pool_pointer=context_base+40960; claim_pointer=context_base+53312; complete65600 is contained in kernel extent and disjoint from paging slab"),
        success=dict(meaning="v2 configuration and boot initializer inputs prepared; publication remains uninitialized",
                     exact_written_ranges=[[0, 16], [184, 64], [1168, 40]], bytes_stored=120,
                     per_byte_store_count=1, reserved_word248_untouched=True,
                     header_last_writes=[[8, 2], [0, "HKVMC002"]],
                     new_configuration_words={str(at): value for at, value in
                       ((184, 752), (192, 8736), (200, 16928), (208, 2048), (216, 24576),
                        (224, 0x40008000), (232, 0x40048000), (240, 5184))},
                     accepted_ranges=dict(offset=1168, bytes=32,
                         expression="[p_vaddr0,p_vaddr0+p_memsz0,p_vaddr1,p_vaddr1+p_memsz1]",
                         actual_image_word_offsets=[80, 104, 136, 160],
                         accepted_values=[0x40000000, 0x40001000, 0x40004000, 0x40008000]),
                     absolute_ceiling_offset=1200,
                     untouched_live_fields=dict(publication=[256, 128], global_epoch=[360, 8],
                         heap_live=[368, 8], brk_state=[752, 64], anonymous_book=[8192, 544], heap_book=[8736, 544])),
        failure=dict(all_65600_owner_bytes_preserved=True, no_stores=True,
                     image_never_written=True, output_not_precleared=True),
        aliases=dict(image_disjoint_from_mutable_owners_and_active_frames=True,
                     owners_exclusive_throughout=True, image_stable_throughout=True,
                     public_view_runtime_alias_check=False, actual_address_identity_not_authenticated_by_numeric_fields=True),
        current_default_ELF_transport=dict(source="src/disk_init_exec_start.hepta: exec_start_prepare/prefix",
            image_base="startup+1256 == elf_file", allocated_image_capacity=65536,
            actual_file_size_source="runtime_state+160", image_view_bytes="actual file_size, not capacity",
            prior_pages_source="src/disk_init_pages_start.hepta: pages_start_prefix uses envelope40+file_size",
            caller_must_bind_same_prepared_and_loaded_image=True),
        following_owner="native_disk_init_shared_anon_init(pool12288,claim12288,context40960)",
        following_owner_obligations=["prepare both generation1 books in stage", "invoke original brk initializer into private state1216",
            "validate original pool/claim and staged combined5184 owner union", "perform real initial publication",
            "only after full-u64 successful publication copy official combined5184 and brk64; publish v2 state with global epoch1 and heap_live0"],
        copied_functions=copied, read_capability_transports=transports,
        v1_to_v2_config_literal_derivation=replacements,
        source_structure=counts, operators=operators, dependencies=dependency_identities(), scope=scope())


def proof_document(source, abi, counts, graph, copied, transports, replacements):
    return dict(
        schema="heptakernel.disk-init-shared-vm-seed-static-derivation.v1",
        proof_kind="conditional source derivation plus pinned byte lineage and bounded grammar/type parsing",
        source=SOURCE, source_sha256=identity(source)["sha256"],
        abi=ABI, abi_sha256=identity(abi)["sha256"],
        assumptions=["complete resident input views and correct fixed-width source operators",
                     "image stable until return, exclusive owners, disjoint image/owners/active frames",
                     "caller binds declared context_base to this actual65600 allocation and the exact fetched file_size prefix",
                     "same accepted immutable ELF remains associated with startup; source geometry is not authority"],
        first_write_boundary="Only commit contains the15 calls to the sole buffer.store helper. Every status-bearing refusal precedes commit.",
        shape_refusal_no_payload_reads=True,
        zero_scan=dict(calls=[list(row) for row in ZERO_RANGES], loop="i starts0, loads only while i<size, then increments",
                       maximum_index=40959, owner_bytes=65600, allocation_or_mapping_operations=False),
        word_writer=dict(source="original elf_accounting_store64 body unchanged", lanes=8,
                         shift_counts=[0, 8, 16, 24, 32, 40, 48, 56],
                         destination_word_offsets=[184, 192, 200, 208, 216, 240, 224, 232, 1168, 1176, 1184, 1192, 1200, 8, 0],
                         distinct_destination_bytes=120, last_word="magic HKVMC002 at0", writes_atomic=False),
        arithmetic=dict(
            accepted_LOAD_ranges="original admission plus header and layout limit ranges to [0x40000000,0x40001000) and [0x40004000,0x40008000)",
            maximum_accepted_memory_end=0x40008000, aligned_initial_break=0x40008000, heap_arena_end=0x40048000,
            all_postadmission_additions_fit_u64=True,
            ceiling="full-u64 inclusive comparison; no narrowing, saturation or infinity convention"),
        v1_config=dict(original_predicates_preserved=True, adapted_transport_inverse_byte_equal=True,
                       complete_v1_source=transports["seed_v1_config"],
                       no_accept_both_versions_switch=True),
        v2_config=dict(exact_literal_changes=replacements,
                       normalization="Reverse ten exact expected-value literals and remove the exact sc_config_extra conjunction; result equals complete original ac_config bytes.",
                       extra_owner_geometry_checked_before_first_store=True,
                       installed_values_equal_v2_contract=True, published_live_state_not_inferred=True),
        untouched=dict(initial_publication_stays_zero=True, initial_brk_state_stays_zero=True,
                       both_live_books_stay_zero=True, tables_and_scratch_stay_zero=True,
                       original_PMM_metadata_pool_claim_and_paging_header_unchanged=True,
                       actual_combined_owner_union_validated_here=False),
        caller_remaining=["authenticate pointer/root identities and actual fetched file prefix",
                          "keep all old v1 consumers unchanged or select the separate v2 consumer closure",
                          "execute and qualify actual shared initializer/publication before user entry",
                          "provide actual process policy/guard/limit owners; absolute ceiling is not RLIMIT_DATA",
                          "qualify full caller stack and architectural effects before any runtime activation"],
        copied_functions=copied, read_capability_transports=transports,
        source_structure=counts, complete_call_graph=graph,
        source_parser=dict(git_blob=PINS["tools/check_mm_policy_source_model.py"][2],
                           same_verified_Python_bytes_compiled=True, pyc_lookup=False,
                           HIA_only_parsed=True, HIA_entry_calls=0, complete_HIA_effect_inference=False),
        machine_or_compiler_correctness_proved=False, scope=scope())


def documentation(source, counts):
    return f"""# VM v2 pre-init seed: inactive source component

This component fills a concrete missing producer step: it derives the shared
initializer's two accepted load ranges from the same complete immutable ELF
image and prepares v2 configuration in a fresh default-boot owner allocation.
It does not initialize PMM ownership, either live book, brk64 or the publication
record. Those operations remain with the existing shared initializer and its
actual providers.

The export is `{EXPORT}(image:readbuf, owners:mutbuf,
initial_address_ceiling:u64)->u32`. It occupies five machine argument words,
declares read/write/trap, and has no imports or privileged operations.
This is an inactive source artifact, with no native or source-model entry
execution attributed to its author.

## Exact inputs from the current boot

The pinned exec-start source places the ELF allocation at `startup+1256`
(`elf_file`) with capacity65536. Its actual file size is recorded at
`runtime_state+160`. Both exec preparation and page construction use this
size to select the actual image prefix. A future seed caller must pass that
same stable prefix, length176..65536; capacity is not a substitute for actual
file length or image identity.

The mutable root is exactly `system_context[0:65600]`. Its context occupies
0..40960, pool40960..53248, paging header53248..53312 and retained claim
53312..65600. The source validates the original v1 configuration predicates
without removing any, plus the fixed contiguous owner-envelope checks already
used by the v2 coordinator. Numeric pointer fields do not authenticate the
actual caller pointer: the future boot binding must establish that relation.

The scalar ceiling is an absolute virtual byte address in the inclusive range
0x40008000..0x40048000. It is not a DATA soft-limit byte count, not a derived
permission and not an infinity-aware RLIMIT value. The component does not
invent a process resource limit.

## Admission and refusal

The order is exact shape, v1 configuration and envelope, fresh zero intervals,
original whole-image ELF admission, original fixed header, original accepted
LOAD layout, range derivation and ceiling admission. The original ELF refusal
codes1..13,64 and65 are retained. Component shape/configuration/nonempty/ceiling
refusals are128/129/130/131. Success0 means seed prepared only.

The current default boot and prior startup owners leave these context
intervals entirely zero:

| Offset | Length | End |
|---:|---:|---:|
| 256 | 3840 | 4096 |
| 8192 | 32768 | 40960 |

These intervals include publication128, all new brk/receipt/publisher scratch,
both live books, both staged books, shadow space and both anonymous tables.
Official PMM metadata4096..8192 is deliberately excluded and preserved. The
pool, paging header and retained claim are outside the scanned intervals and
remain unchanged. This is a fresh-boot operation; it refuses a live or
previously used v1 context rather than treating it as a hot conversion.

All ordinary refusals occur before the sole write phase. Every byte of the
complete65600 mutable root remains unchanged on refusal. The immutable image
is never written. As with the fixed view profile, resident roots, stable input
and exclusive/disjoint mutable ownership are external prerequisites.

## Exactly120 output bytes

Successful output changes only `[0,16)`, `[184,248)` and
`[1168,1208)`. Each destination byte is written exactly once.

The v2 fields at184,192,200,208,216,224,232,240 become
752,8736,16928,2048,24576,0x40008000,0x40048000,5184.
Reserved word248 stays zero. The four range words at1168 come from the
accepted image's actual p_vaddr and p_memsz fields at80,104,136,160; they are
not treated as observations obtained from reserved storage. The full-u64
ceiling is written at1200. Version2 and magic`HKVMC002` are the final two
word writes, with magic last. Bytewise publication is not atomic.

Publication128 at256, global epoch360, heap_live368, brk64 at752 and both
live books remain zero after this entry. A valid v2 configuration is therefore
not a valid live v2 publication. A repeated seed is refused because its strict
v1 configuration gate no longer matches.

## Relation to the existing v2 initializer

A future boot sequence can call this seed after the existing successful
fetch/prepare/pages/alias-retirement chain and before the shared anonymous
initializer. The seed is source-only; no such call is installed here.

The existing shared initializer stages the original official metadata,
constructs generation1 anonymous and heap books, and invokes original brk_init
into private state1216. It checks the retained pool and claim against the full
5184-byte staged owner union. Only after real initial publisher success does
it copy official5184 and brk64, then publish v2 state with anonymous/heap/global/
byte generations1 and heap_live0. Seed success does not stand in for any of
these operations or authorize a fake publisher result.

Subsequent mapping changes must commit the complete union and advance the
selected book plus global epoch. Heap-only transitions preserve anonymous
parity/history; byte-only brk changes advance only the byte-state epoch.
The existing v2 coordinator already spells out those rules. Its physical
qualification remains a separate gate.

## Lineage and conditional checks

Ten helpers are copied byte-for-byte: eight ELF/accounting helpers including
the original writer, plus original numeric/disjoint predicates. Three
read-only helpers are adapted only by function name, read-root capability
to a mutable-root read, and matching reader target. Reversing those transports
must recover their complete original bytes.

The author also normalizes the v2 configuration back to v1 by reversing ten
exact literal checks and removing its exact extra-envelope conjunction.
The result must equal the full original v1 configuration body. Thus the seed
retains the old requirements, supplies exactly the new constants and checks
the extra geometry before writing; it does not weaken v1 to accept two
versions.

The generated source is parsed by the unchanged pinned bounded source parser,
loaded from its same verified Python bytes without cached-import lookup.
No HIA entry is interpreted by the author. Source counts are
{counts["functions"]} functions, {counts["blocks"]} blocks and
{counts["statements"]} statements, with
{counts["internal_call_sites"]} internal call sites. Source SHA256:
`{identity(source)["sha256"]}`.

This is a conditional source argument and grammar/type check, not native
machine or compiler correctness. Complete effect inference is not claimed.

## Remaining migration components

Old default v1 assembly, configuration, frame, usercopy and validators remain
unchanged. A separate inactive v2 VM frame must route9/10/11 to shared anonymous
operations and12 to shared brk. A separate v2 usercopy frame must select the
shared planner and transfer, retaining request64/plan192/owner65600 views.

The original path selector excludes the heap window: its first upper bound is
0x40008000. The v2 copy must extend that bound to0x40048000, after which the
shared planner checks actual initial/heap ownership and holes. Merely renaming
provider symbols would leave heap paths unreachable. Plan192 keeps its layout
but uses v2 magic/version and global epoch at56; request64 remains v1 with
reserved40/48/56 zero.

Boot call bindings, explicit region names within existing padding, whole
caller stacks, actual PMM/publication/zeroing/usercopy effects, process/MM
authority, limits and lifetime/guard producers are separate work. Nothing in
this source enables syscall12 or claims full Linux acceptance.
"""


def compose(inputs):
    source, counts, operators, copied, transports, replacements = source_program(inputs)
    graph = source_inventory(source)
    abi = json_bytes(abi_document(source, counts, operators, copied, transports, replacements))
    proof = json_bytes(proof_document(source, abi, counts, graph, copied, transports, replacements))
    doc = documentation(source, counts).encode("utf-8")
    return {SOURCE: source, ABI: abi, PROOF: proof, DOC: doc}, counts, copied, transports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1, "run source author with -I")
    own_path = Path(__file__).resolve()
    own_raw = own_path.read_bytes()
    ast.parse(own_raw)
    inputs = bound_inputs()
    generated, counts, copied, transports = compose(inputs)
    output = args.output_root.resolve()
    for name, raw in generated.items():
        path = output / name
        if args.check:
            require(path.read_bytes() == raw, "generated artifact differs: " + name)
        else:
            checked_write(path, raw)
    for name, raw in inputs.items():
        require((ROOT / name).read_bytes() == raw, "input changed during source authoring")
    require(own_path.read_bytes() == own_raw, "author bytes changed")
    for name, raw in generated.items():
        require((output / name).read_bytes() == raw, "generated output changed")
    receipt = dict(schema="heptakernel.disk-init-shared-vm-seed-author.v1",
                   status="SOURCE_AUTHOR_AND_STATIC_STRUCTURE_PASS", mode="check" if args.check else "write",
                   author=dict(path=str(own_path), **identity(own_raw)),
                   inputs={name: identity(raw) for name, raw in inputs.items()},
                   generated={name: identity(raw) for name, raw in generated.items()},
                   source_structure=counts, byte_identical_helper_count=len(copied),
                   inverse_checked_capability_transports=len(transports),
                   all_input_and_output_bytes_reread=True,
                   source_parser_loaded_from_verified_bytes=True,
                   source_parser_calls=1, HIA_source_interpreter_entries=0,
                   scope=scope())
    raw_receipt = json_bytes(receipt)
    checked_write(args.receipt.resolve(), raw_receipt)
    print(json.dumps(dict(status=receipt["status"], mode=receipt["mode"], source_structure=counts,
                          receipt=dict(path=str(args.receipt.resolve()), **identity(raw_receipt))), sort_keys=True))


if __name__ == "__main__":
    main()

