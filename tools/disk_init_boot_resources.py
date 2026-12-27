# SPDX-License-Identifier: GPL-2.0-only
"""One native startup call from physical allocation through device admission."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_device_activate as device
import disk_init_memory_paging as memory
import check_disk_init_fault_stack as binding
from hia_link_views_support import abi_records

SYMBOL = "native_disk_init_boot_resources"
ALLOCATE, PUBLISH = memory.PROVIDERS
SOURCE = ROOT / "src/disk_init_boot_resources.inc.hepta"
PHASE = ROOT / "src/disk_init_boot_phase.inc.hepta"
IMPORTS = {**device.IMPORTS, ALLOCATE: ([6, 7, 7], 1, 14, 1), PUBLISH: ([7, 7], 1, 14, 1)}
EXPORTS = {SYMBOL: ([7, 7, 7], 1, 30, 0)}
OBJECT_INDICES = (*memory.OBJECT_INDICES, 95)


def source(resource_phase=False):
    public = f"exports({device.SYMBOL})".encode()
    template = device.source()
    require(template.count(public) == 1, "unexpected device export")
    header, body = template.replace(public, f"exports({SYMBOL})".encode()).split(b"fn ", 1)
    owner = SOURCE.read_bytes()
    if resource_phase:
        allocate = b"block allocate(work:mutbuf,journal:mutbuf,pending:mutbuf)\n"
        require(owner.count(allocate) == 1, "lost pre-allocation block")
        owner = owner.replace(allocate, allocate + PHASE.read_bytes())
    return header + owner + b"fn " + body


def compile_resources(output, compiler, core, objects, base, *, resource_phase=False,
                      compact_memory_compiler=None, compact12_compiler=None, compact_pmm=False,
                      block12_compiler=None, block_pmm=False, short_vm=False, direct_edges=False, admitter=None):
    compiler, core = compiler.resolve(strict=True), core.resolve(strict=True)
    memory.check_compiler(compiler, ("compatibility/hia-bootcall/toolchain-lock.json", device.COMPILER))
    memory.check_compiler(core, memory.CORE)
    data = source(resource_phase)
    (output / "boot-resources.hepta").write_bytes(data)
    raw = run(compiler, cwd=output, input=data, env={"PATH": ""})
    require(raw and raw == run(compiler, cwd=output, input=data, env={"PATH": ""}),
            "resource compiler outputs differ")
    obj = output / "boot-resources.o"
    obj.write_bytes(raw)
    observed = device.contract.inspect_object(raw, imports=IMPORTS, exports=EXPORTS)
    pins = [base["sealed_inputs"]["object_sha256"][i] for i in OBJECT_INDICES]
    if short_vm:
        import disk_init_short_vm as vm
        index = OBJECT_INDICES.index(50)
        pins[index] = vm.paging_pin(output, objects[50], pins[index], direct_edges=direct_edges)
    extra = {}
    if compact_memory_compiler is not None:
        import disk_init_compact_memory as compact
        require(OBJECT_INDICES[:4] == (79, 86, 53, 56) and pins[0] == compact.ARCHIVED and
                pins[2:4] == [compact.PMM_SHA, compact.CLAIM_SHA], "unexpected memory provider slots")
        objects[79] = compact.compile_memory(output, compact_memory_compiler, objects[79])
        pins[0] = compact.OBJECT
        extra["compact_memory"] = compact.evidence()
    if compact12_compiler is not None:
        import disk_init_compact12 as wide
        require(compact_memory_compiler is not None and pins[5] == wide.PAGES_SHA,
                "compact12 claim requires compact memory and sealed PMM pages")
        objects[56] = wide.compile_provider(output, compact12_compiler, "claim", objects[56])
        pins[3] = wide.OBJECTS["claim"]
        extra["compact12_claim"] = wide.evidence("claim")
    if block12_compiler is not None:
        import disk_init_block12 as blocks
        require(compact12_compiler is not None, "block slot claim requires a compact12 reference")
        objects[56] = blocks.compile_provider(output, block12_compiler, "claim", objects[56])
        pins[3] = blocks.OBJECTS["claim"]
        extra["block12_claim"] = blocks.evidence("claim")
    require(type(compact_pmm) is bool and (not compact_pmm or compact12_compiler is not None),
            "compact PMM requires the compact12 claim")
    require(type(block_pmm) is bool and (not block_pmm or (compact_pmm and block12_compiler is not None)),
            "PMM block slots require compact PMM and block claim")
    if compact_pmm:
        import disk_init_compact_pmm as pmm
        require(tuple(OBJECT_INDICES[i] for i in pmm.GRAPH) == pmm.SLOTS and
                tuple(pins[i] for i in pmm.GRAPH) == pmm.PREVIOUS, "PMM graph inputs differ")
        replacements = pmm.compile_providers(output, compact12_compiler, [objects[i] for i in pmm.SLOTS])
        if block_pmm:
            replacements = blocks.compile_pmm(output, block12_compiler, replacements)
            extra["block12_pmm"] = blocks.pmm_evidence()
        expected_pins = pmm.pins(block_pmm)
        for slot, position, provider, expected in zip(pmm.SLOTS, pmm.GRAPH, replacements, expected_pins, strict=True):
            objects[slot], pins[position] = provider, expected
        extra["compact_pmm"] = pmm.evidence()
    providers = [objects[i] for i in OBJECT_INDICES]
    directory = output / "boot-resources-admission"
    directory.mkdir()
    graph = (admitter or memory.admission.admit_and_link)(core, directory, providers, exported=ALLOCATE,
                                            expected_object_sha256=pins)
    gate = graph["prelink"]
    require((gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 8, 14, 6)
            and gate["admitted_object_sha256"] == pins, "resource provider closure differs")
    records = [row for path in providers for row in abi_records(path)]
    ordinary = device.contract.bind_ordinary_providers(observed, records)
    require({row["name"] for row in ordinary} == {ALLOCATE, PUBLISH, device.PREPARE} and
            [digest(path) for path in providers] == pins, "ordinary startup providers differ")
    require(source(resource_phase) == data and digest(compiler) == device.COMPILER and digest(core) == memory.CORE[1],
            "resource inputs changed")
    (directory / "graph.json").write_text(json.dumps(graph, sort_keys=True, indent=2) + "\n")
    return obj, dict(compiler_sha256=device.COMPILER, core_sha256=digest(core),
                     object_sha256=observed["object_sha256"], source_sha256=sha256(data).hexdigest(),
                     provider_sha256=digest(objects[95]), ordinary_bindings=ordinary,
                     admitted_objects=gate["objects"], admitted_records=gate["records"],
                     admitted_relocations=gate["relocations"], **extra)


def compose(assembly):
    first = "    /* HIA owns PMM publication, first claim, and both observation records."
    after = "snapshot_arguments_site:"
    require(assembly.count(first) == assembly.count(after) == 1, "lost startup span")
    left, right = assembly.index(first), assembly.index(after)
    require([row.strip()[5:] for row in assembly[left:right].splitlines()
             if row.startswith("    call ")] == [ALLOCATE, PUBLISH, device.INNER, device.PREPARE],
            "original startup calls differ")
    return assembly[:left] + """    /* Only zero reaches the snapshot. HIA releases the PMM loans
     * before paging, then reloads CR3 and masks the PIC before
     * preparing the admitted device context. IF remains clear. */
boot_resources_arguments_site:
    leaq boot_request(%rip),%rdi
    movl $184240,%esi
    leaq paging_receipt(%rip),%rdx
    movl $464,%ecx
    movl $CTX,%r8d
    movl $256,%r9d
boot_resources_call_site:
    call native_disk_init_boot_resources
boot_resources_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:]


def bind_roots(s):
    startup, late = s["boot_request"], s["paging_receipt"]
    require(startup + 32 == s["runtime_state"] == 0x400070 and
            startup + 8112 == s["pmm_metadata"] and startup + 69616 == s["user_memory_work_end"] and
            startup + 57264 == s["paging_request"] and startup + 57328 == s["user_memory_work"] and
            startup + 126896 == s["pml4"] == 0x41F000 and startup + 167856 == s["boot_work"] and
            startup + 184240 == s["boot_stack"] and s["irq_top"] <= late == 0x4C1460 and
            late + 32 == s["paging_reload_state"] and late + 48 == s["pic_mask_state"] and
            late + 432 == s["pmm_init_state"] and late + 448 == s["user_memory_claim_state"] and
            late + 464 == s["memory_start_counters_end"] <= s["__kernel_end"] <= 0x5EF000 and
            s["CTX"] == 0x5F0000, "startup roots or subviews moved")
    require(not any(name + "_call_site" in s for name in
                    ("memory_start", "paging", "paging_activate", "device_prepare")),
            "duplicate assembly startup call")


def bind(image, s, *, resource_phase=False):
    require(("boot_resources_owns_phase" in s) == resource_phase, "phase ownership differs")
    if resource_phase:
        start = s["memory_call_return"]
        guard = b"\x48\x85\xc0\x0f\x85" + struct.pack("<i", s["fatal_status"] - start - 9)
        require(start + len(guard) == s["boot_resources_owns_phase"] == s["boot_resources_arguments_site"] and
                not any(name.startswith("boot_observe_admitted_") for name in s) and
                binding.section_bytes(image, start, len(guard)) == guard,
                "assembly admission guard is not immediately followed by resource setup")
    bind_roots(s)
    start = s["boot_resources_arguments_site"]
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x3d", "boot_request")
    code.extend(b"\xbe" + struct.pack("<I", 184240))
    rel(b"\x48\x8d\x15", "paging_receipt")
    code.extend(b"\xb9" + struct.pack("<I", 464))
    code.extend(b"\x41\xb8" + struct.pack("<I", s["CTX"]))
    code.extend(b"\x41\xb9" + struct.pack("<I", 256))
    require(start + len(code) == s["boot_resources_call_site"], "startup arguments differ")
    rel(b"\xe8", SYMBOL)
    require(start + len(code) == s["boot_resources_call_return"], "startup call differs")
    code.extend(b"\x48\x85\xc0")
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["snapshot_arguments_site"] and
            binding.section_bytes(image, start, len(code)) == code, "startup transport differs")
