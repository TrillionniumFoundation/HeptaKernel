# SPDX-License-Identifier: GPL-2.0-only
"""Branch with a live IST1 frame into the existing tagged HIA stop transport."""
from hashlib import sha256
from pathlib import Path

from disk_init_boot_observe import ROOT, digest, require
import disk_init_faultcall as owner
from disk_init_faultcall import binding, capture, contract, stop

LABELS = ("faultcall_arguments_site", "fault_capture_arguments_site", "fault_publish_arguments_site",
          "fault_publish_call_site", "fault_publish_call_return", "fault_publish_restore_return")
CAPTURE_DEBT = 624
REPORT_DEBT = 1024


def source_paths():
    import disk_init_entry_vectors as vectors
    import disk_init_stop_transfer as transfer
    import disk_init_trap_direct as direct
    return direct.source_paths() | vectors.source_paths() | {Path(transfer.__file__).resolve(), owner.HALT_SOURCE, owner.HALT_LOCK, owner.VECTOR_LOCK,
            owner.GATE_SOURCE, owner.GATE_LOCK, ROOT / "tools/disk_init_fault_gate.py", Path(__file__).resolve(), Path(owner.__file__).resolve(), Path(contract.__file__).resolve(),
            Path(stop.__file__).resolve(), owner.SOURCE, stop.SOURCE, stop.PRIOR,
            ROOT / "compatibility/hia-faultcall/toolchain-lock.json"}


def compose(assembly):
    prior = """fault_capture_arguments_site:
fault_publish_arguments_site:
    subq $32,%rsp
    movq %rsp,%rdi
    leaq fault_stack(%rip),%rsi
    leaq fault_top(%rip),%rdx
fault_capture_call_site:
fault_publish_call_site:
    call native_disk_init_fault_capture
fault_capture_call_return:
fault_publish_call_return:
    addq $32,%rsp
"""
    require(assembly.count(prior) == 1, "lost previous capture transport")
    assembly = assembly.replace(prior, """faultcall_arguments_site:
fault_capture_arguments_site:
fault_publish_arguments_site:
    cli
    subq $32,%rsp
    movq %rsp,%r9
    xorl %eax,%eax
    jmp stop_report_arguments_site
""")
    # The original physical inventory names the outer call and its return.
    # The nested HIA capture call is bound separately from its relocation.
    for suffix in ("call_site:", "call_return:"):
        label = "stop_report_" + suffix
        require(assembly.count(label) == 1, "lost stop call boundary")
        assembly = assembly.replace(label, "fault_publish_" + suffix + "\n" + label)
    return assembly


def compose_vector(assembly):
    prior = """stop_report_arguments_site:
    pushq %r12
    movq %rsp,%r12
    andq $-16,%rsp
    /* Native HIA publishes the original status and observes its reporter. */
    movq %rax,%r8
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
    leaq stop_report_state(%rip),%rdx
    movl $16,%ecx
fault_publish_call_site:
stop_report_call_site:
    call native_disk_init_stop_start
fault_publish_call_return:
stop_report_call_return:
    movq %r12,%rsp
    popq %r12
stop_report_restore_return:
halt_forever:
"""
    words = 'callback_words: .incbin "entry-vectors.bin",0,40\n'
    require(assembly.count(prior) == assembly.count(words) == 1, "wrong stop or callback convention")
    assembly = assembly.replace(words, words + 'stop_words: .incbin "stop-vector.bin",0,32\n')
    # Every incoming path has a separately checked, 16-byte aligned
    # boundary. The public HIA export loads all four fixed view words.
    return assembly.replace(prior, """stop_report_arguments_site:
stopvector_site:
    movq %rax,%rsi
    movq %r9,%rdx
    leaq stop_words(%rip),%rdi
fault_publish_call_site:
stop_report_call_site:
    call native_disk_init_stop_start
fault_publish_call_return:
stop_report_call_return:
stop_report_restore_return:
halt_forever:
""")


def compose_pair(assembly):
    # The two-word boot result already carries a classified tag in RDX.
    # A synchronous trap supplies its live frame address in the same lane.
    # A callback refusal is the only remaining ordinary fatal entry.
    changes = (
        ("timer_handoff_call_return:\n    testq %rax,%rax\n    jne fatal_status\ndescriptor_activate_return:",
         "timer_handoff_call_return:\nbootpair_site:\ndescriptor_activate_return:"),
        ("stop_outcome_returned:\n    cli\n    movl $1,%r9d\n", "stop_outcome_returned:\n    cli\n"),
        ("    movq %rsp,%r9\n    xorl %eax,%eax\n", "    movq %rsp,%rdx\n    xorl %eax,%eax\n"),
        ("stop_outcome_fatal:\n    xorl %r9d,%r9d\n", "stop_outcome_fatal:\n    xorl %edx,%edx\n"),
        ("stopvector_site:\n    movq %rax,%rsi\n    movq %r9,%rdx\n", "stopvector_site:\n    movq %rax,%rsi\n"))
    for old, new in changes:
        require(assembly.count(old) == 1, "boot and stop result transports differ")
        assembly = assembly.replace(old, new)
    return assembly


def prefix(s):
    require(s["fault_stack"] == 0x43D000 and s["fault_top"] == 0x441000 and
            s["fault_record"] == 0x4C10D0 and s["runtime_state"] == s["exec_fetch_context"] == 0x400070,
            "fault and stop roots differ")
    require(not any(name.startswith(("fault_controls_", "fault_capture_call_")) for name in s),
            "obsolete direct fault transport")
    if contract.gated(s):
        import disk_init_fault_gate as gate
        return gate.prefix(s)
    require(set(LABELS[:3]).issubset(s), "inconsistent fault entry labels")
    start = s["fatal_trap"]
    pushes = bytes.fromhex("50 53 51 52 56 57 55 41 50 41 51 41 52 41 53 41 54 41 55 41 56 41 57 fc")
    require(start + len(pushes) == s[LABELS[0]] == s[LABELS[1]] == s[LABELS[2]], "fault entry differs")
    pair = "bootpair_site" in s or "boot_transfer_site" in s
    code = pushes + bytes.fromhex("fa 48 83 ec 20 48 89 e2 31 c0 eb 03" if pair else
                                   "fa 48 83 ec 20 49 89 e1 31 c0 eb 04")
    require(start + len(code) == s["fatal_status"] == s[LABELS[5]] == s["stop_report_arguments_site"] - (3 if pair else 4),
            "exception continuation differs")
    if contract.terminal_transfer(s):
        require(pair and contract.VECTOR in s and not set(LABELS[3:5]).intersection(s), "stop transfer profile differs")
    else:
        require(s[LABELS[3]] == s["stop_report_call_site"] and s[LABELS[4]] == s["stop_report_call_return"],
                "exception call markers differ")
    return dict(site=start, end=start + len(code), bytes=len(code), hex=code.hex(),
                sha256=sha256(code).hexdigest(), stack_bytes=152, temporary_control_bytes=32, capture_bytes=208,
                machine_argument_words=3, capture_offsets=dict(cr2=0, cr3=8, cr0=16, cr4=24, frame=32),
                record_bytes_written=208, snapshot_bytes=176, full_u64_diagnostic_preserved=True,
                assembly_fault_control_reads=False, assembly_fault_state_publications=False,
                capture_nested_in_stop=True, retained_frame_bytes=208, shared_stop_site=s["stop_report_arguments_site"])


def bind(image, s):
    receipt = prefix(s)
    require(binding.section_bytes(image, receipt["site"], receipt["bytes"]) == bytes.fromhex(receipt["hex"]),
            "shared stop prefix differs")
    stop.bind(image, s)
    labels = LABELS[:3] + LABELS[5:] if contract.TRANSFER in s else LABELS
    if contract.gated(s):
        labels = ((contract.DIRECT_END,) if contract.direct(s) else
                  ("fatal_trap", contract.TRANSFER, contract.TRANSFER_END))
    for name in (capture.SYMBOL, stop.SYMBOL, stop.REPORTER, *labels):
        actual = image["symbols"][name]
        require(actual["value"] == s[name] and actual["section"] == image["sections"][".text"]["index"],
                "fault or stop symbol differs")
    return receipt


def bind_stack(analyzer, s, capture_return, reporter_return):
    """Verify both complete call chains including each live return word."""
    def edge(address, target, debt, after=None, *, incoming=8):
        parent = analyzer.functions[(address, "native")]
        sites = [call for call in parent["calls"] if call["target"] == target]
        require(len(sites) == 1 and sites[0]["caller_debt"] == debt and
                (after is None or sites[0]["address"] + 5 == after), "nested stop call stack differs")
        # Include the word pushed by the incoming call to this parent.
        return debt + incoming

    if contract.terminal_transfer(s):
        private = contract.private(s)
        wrapper = analyzer.functions[(s[stop.SYMBOL], "native")]
        tail = wrapper.get("transfers", [])
        require(not wrapper["calls"] and len(tail) == 1 and tail[0]["target"] == private and
                tail[0]["caller_debt"] == 152 and tail[0]["return_address_bytes"] == 0,
                "non-returning stop wrapper changed")
        capture_debt = 152 + edge(private, s[capture.SYMBOL], 456, capture_return, incoming=0)
        publish = private + 0x7e9
        report_debt = 152 + edge(private, publish, 456, incoming=0) + edge(publish, s[stop.REPORTER], 392, reporter_return)
        require(capture_debt == 608 and report_debt == 1008, "terminal stop stack changed")
        return capture_debt
    private = s[stop.SYMBOL] - 0x121e
    wrapper = edge(s[stop.SYMBOL], private, 136)
    capture_debt = wrapper + edge(private, s[capture.SYMBOL], 472, capture_return)
    publish = private + 0x81f
    report_debt = wrapper + edge(private, publish, 472) + edge(publish, s[stop.REPORTER], 392, reporter_return)
    require(capture_debt == CAPTURE_DEBT and report_debt == REPORT_DEBT, "nested stop debt differs")
    return capture_debt


def metadata(output, obj, capture_obj, reporter, *, vector=False, halt=False, gate=False):
    expected = contract.GATE_OBJECT if gate else contract.HALT_OBJECT if halt else contract.VECTOR_OBJECT if vector else contract.OBJECT
    compiler = contract.GATE_COMPILER if gate else contract.HALT_COMPILER if halt else contract.VECTOR_COMPILER if vector else contract.COMPILER
    data = owner.source(vector, halt=halt, gate=gate)
    if vector:
        name = "faultgate.hepta" if gate else "haltstop.hepta" if halt else "stopvector.hepta"
        require((output / name).read_bytes() == data, "wrong stop vector unit")
    require(digest(output / "native/091-stop-start.o") == owner.PREVIOUS and digest(obj) == expected
            and digest(reporter) == stop.PROVIDER and digest(capture_obj) == capture.OBJECT,
            "fault or stop provider changed")
    return dict(source_sha256=sha256(data).hexdigest(), object_sha256=expected,
                previous_sha256=owner.PREVIOUS, compiler_sha256=compiler, capture_sha256=capture.OBJECT,
                reporter_sha256=stop.PROVIDER, metadata_sha256=sha256(contract.metadata(vector, halt=halt, gate=gate)).hexdigest(),
                capture_frame_bytes=208, capture_debt_bytes=608 if halt else CAPTURE_DEBT,
                reporter_debt_bytes=1008 if halt else REPORT_DEBT)
