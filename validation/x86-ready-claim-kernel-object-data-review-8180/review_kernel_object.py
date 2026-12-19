#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read fixed completed artifacts only; no compiler, loader, subject, or old imports."""
from pathlib import Path
import hashlib
import json
import os
import re
import stat
import struct

BASE = Path("/tmp/heptakernel-8180-kernel-compile-01")
PAIR = BASE / "kernel-object-01"
OLD = Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-old-compiler-custody-k-01/publication/validation/x86-ready-claim-kernel-compiler-custody-8180/inputs/hepta")
PINS = {
    "observer": (16788, "90d4c184f56373aab19145e6c71bf640bd9f06a9ada34e3eab002aef5cbc3550", "627578352368a4fd7f0323ce3b5db314c467f3b7"),
    "source": (7333, "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e", "e84c5d490e0d556a386af425a5f10414087d9bba"),
    "object": (6888, "2f41d884c90b644b3eb519d2d1690595e4df32a786e407a4c7f650d0ac9580c7", "d8eb355b2765c7e75adc8c05d31382f3b6e037a7"),
    "compiler": (844026, "970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4", "a7b833c667f7c2ccfc7a7a5f603df5d2144bdf62"),
    "generator": (86483, "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0", "5a509c2592420c6fcb869be2dc41da2e1630a419"),
    "exports_writer": (6932, "d429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382", "59d0e454e7c562d962b821b5417b03de64dfaa0b")
}
READS = {}
def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def equal_identity(a, b):
    return all(a[k] == b[k] for k in ("bytes", "sha256", "git_blob"))

def pinned(raw, key):
    expected = dict(zip(("bytes", "sha256", "git_blob"), PINS[key]))
    require(identity(raw) == expected, "whole pinned " + key)

def read(path):
    path = Path(path).absolute()
    cursor = Path(path.anchor)
    for part in path.parts[1:]:
        cursor /= part
        info = cursor.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink")
        require(cursor == path or stat.S_ISDIR(info.st_mode), "ancestor directory")
    a = path.stat()
    require(stat.S_ISREG(a.st_mode) and a.st_size <= 1048576, "regular bounded file")
    raw = path.read_bytes()
    b = path.stat()
    require(len(raw) == a.st_size and all(getattr(a, k) == getattr(b, k) for k in
            ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")),
            "stable whole read")
    old = READS.setdefault(str(path), (raw, stat.S_IMODE(a.st_mode)))
    require(old == (raw, stat.S_IMODE(a.st_mode)), "reread same bytes and mode")
    return raw

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def parse_json(raw):
    def reject(value):
        raise ValueError("nonfinite JSON " + value)
    return json.loads(raw.decode("ascii"), object_pairs_hook=unique, parse_constant=reject)

def u64(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]

def zero(raw, begin, end):
    require(0 <= begin <= end <= len(raw) and raw[begin:end] == bytes(end-begin),
            "complete zero padding")

def align8(value):
    return (value + 7) & ~7

def instruction_boundaries(text):
    """Limited sequential length decoder for this fixed emitter's scalar output.
    It does not emulate instructions, recover all x86 encodings or prove semantics.
    Unknown encodings reject; no byte-search is used to identify calls.
    """
    result = []
    pc = 0
    modrm_simple = {
        0x00,0x01,0x02,0x03,0x08,0x09,0x0a,0x0b,0x10,0x11,0x12,0x13,
        0x18,0x19,0x1a,0x1b,0x20,0x21,0x22,0x23,0x28,0x29,0x2a,0x2b,
        0x30,0x31,0x32,0x33,0x38,0x39,0x3a,0x3b,0x63,0x84,0x85,0x86,
        0x87,0x88,0x89,0x8a,0x8b,0x8d
    }
    while pc < len(text):
        start = pc
        lock = False
        rex = 0
        if text[pc] == 0xf0:
            lock = True
            pc += 1
        require(pc < len(text), "prefix extent")
        if 0x40 <= text[pc] <= 0x4f:
            rex = text[pc]
            pc += 1
        require(pc < len(text), "opcode extent")
        opcode = text[pc]
        pc += 1
        kind = "ordinary"
        imm = 0
        has_modrm = False
        group = None
        rel = None
        label = ("%02x" % opcode)
        second = None
        if opcode == 0x0f:
            require(pc < len(text), "two-byte opcode extent")
            second = text[pc]
            pc += 1
            label += "%02x" % second
            if second == 0x0b:
                kind = "trap"
            elif 0x80 <= second <= 0x8f:
                kind, rel, imm = "conditional_branch", 4, 4
            elif 0x90 <= second <= 0x9f or second in (0xaf,0xb1,0xb6,0xb7,0xbe,0xbf,0xae):
                has_modrm = True
            else:
                raise ValueError("unsupported 0f opcode at " + str(start))
        elif opcode in (0xe8,0xe9):
            kind, rel, imm = ("call" if opcode == 0xe8 else "jump"), 4, 4
        elif opcode == 0xeb or 0x70 <= opcode <= 0x7f:
            kind, rel, imm = ("jump" if opcode == 0xeb else "conditional_branch"), 1, 1
        elif 0xb8 <= opcode <= 0xbf:
            imm = 8 if rex & 8 else 4
        elif 0xb0 <= opcode <= 0xb7:
            imm = 1
        elif 0x50 <= opcode <= 0x5f or opcode in (0x90,0xc9):
            pass
        elif opcode == 0xc3:
            kind = "return"
        elif opcode in modrm_simple:
            has_modrm = True
        elif opcode in (0x80,0x81,0x83,0xc0,0xc1,0xc6,0xc7,0xd0,0xd1,0xd2,0xd3,0xf6,0xf7,0xfe,0xff):
            has_modrm = True
            imm = {0x80:1,0x81:4,0x83:1,0xc0:1,0xc1:1,0xc6:1,0xc7:4}.get(opcode,0)
        elif opcode in (0x05,0x0d,0x15,0x1d,0x25,0x2d,0x35,0x3d,0x68):
            imm = 4
        elif opcode == 0x6a:
            imm = 1
        else:
            raise ValueError("unsupported opcode " + label + " at " + str(start))
        if has_modrm:
            require(pc < len(text), "ModR/M extent")
            modrm = text[pc]
            pc += 1
            mod, group, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
            displacement = 4 if mod == 2 else 1 if mod == 1 else 0
            if mod != 3 and rm == 4:
                require(pc < len(text), "SIB extent")
                sib = text[pc]
                pc += 1
                if mod == 0 and sib & 7 == 5:
                    displacement = 4
            elif mod == 0 and rm == 5:
                displacement = 4
            pc += displacement
            if opcode in (0xf6,0xf7) and group in (0,1):
                imm = 1 if opcode == 0xf6 else 4
            if opcode == 0xff and group in (2,3,4,5):
                raise ValueError("indirect control flow is outside this fixed object")
            if opcode == 0x0f and second == 0xae:
                require(modrm == 0xf0 and not rex and not lock, "fixed mfence encoding")
                kind = "mfence"
            if opcode == 0x0f and second == 0xb1:
                require(lock and rex == 0x48, "fixed locked cmpxchg64 encoding")
                kind = "locked_cmpxchg64"
        require(not lock or kind == "locked_cmpxchg64", "lock prefix belongs to fixed CAS")
        end = pc + imm
        require(start < end <= len(text) and end-start <= 15, "complete instruction extent")
        row = dict(offset=start, bytes=end-start, opcode=label, kind=kind)
        if rel:
            delta = int.from_bytes(text[pc:end], "little", signed=True)
            row["target"] = end + delta
        result.append(row)
        pc = end
    require(pc == len(text), "whole text decoded once")
    boundaries = {r["offset"] for r in result}
    for row in result:
        if "target" in row:
            require(row["target"] in boundaries, "direct control target is a text instruction boundary")
    return result

def wrapper(count, start, target):
    frame = (count + 4) * 16
    def mem(op, reg, disp):
        return bytes((0x48,op,0x80+reg*8+5)) + struct.pack("<I", disp & 0xffffffff)
    value = bytearray(b"\x55\x48\x89\xe5\x48\x81\xec" + struct.pack("<I",frame))
    moves = (b"\x48\x89\xf8", b"\x48\x89\xf0", b"\x48\x89\xd0", b"\x48\x89\xc8")
    for i in range(count):
        value += moves[i] + mem(0x89, 0, -frame+i*16)
    value += mem(0x8d, 7, -frame) + mem(0x8d, 6, -64)
    call_at = start + len(value)
    value += b"\xe8" + struct.pack("<i", target-call_at-5)
    value += mem(0x8b, 0, -64) + b"\xc9\xc3"
    return bytes(value), call_at

def main():
    own = read(__file__)
    require(sorted(p.name for p in PAIR.iterdir()) == sorted(
        ("observer.py","spec.json","compiler","input.hepta","report.json","output-1","output-2","stderr-1","stderr-2")),
        "exact nine original pair files; no failure marker")
    blobs = {name:read(PAIR/name) for name in
        ("observer.py","spec.json","compiler","input.hepta","report.json","output-1","output-2","stderr-1","stderr-2")}
    spec, report = parse_json(blobs["spec.json"]), parse_json(blobs["report.json"])
    pinned(blobs["observer.py"], "observer")
    pinned(blobs["input.hepta"], "source")
    pinned(blobs["compiler"], "compiler")
    pinned(blobs["output-1"], "object")
    require(blobs["output-1"] == blobs["output-2"], "both complete original objects equal")
    require(blobs["stderr-1"] == blobs["stderr-2"] == b"", "both full original compiler stderr empty")
    require(read(BASE/"observe-new-compiler-pair.py") == blobs["observer.py"], "original observer unchanged")
    require(read(BASE/"kernel-object-spec.json") == blobs["spec.json"], "original spec unchanged")
    require(spec == report["spec"] and equal_identity(identity(blobs["spec.json"]),report["spec_identity"]), "complete spec binding")
    require(spec["schema"] == "heptakernel.new-fixed-compiler-pair.v1" and spec["kind"] == "kernel_object"
            and spec["expected_exports"] == ["f0","f1"], "fixed build specification")
    for key, leaf in (("compiler","compiler"),("source","input.hepta")):
        require(equal_identity(identity(blobs[leaf]), spec[key]), "spec whole " + key)
        require(read(spec[key]["path"]) == blobs[leaf], "original and copied " + key)
    for ordinal in (1,2):
        row = report["commands"][ordinal-1]
        require(row["ordinal"] == ordinal and row["attempted"] is True and type(row["returncode"]) is int
                and row["returncode"] == 0 and row["argv"] == [str(PAIR/"compiler")]
                and row["cwd"] == str(PAIR) and row["environment"] == {"PATH":""}, "original child terminal")
        require(equal_identity(row["stdin"],identity(blobs["input.hepta"]))
                and equal_identity(row["stdout"],identity(blobs["output-"+str(ordinal)]))
                and equal_identity(row["stderr"],identity(blobs["stderr-"+str(ordinal)])), "whole child streams")
    require(len(report["commands"]) == 2 and report["actual_compiler_calls"] == report["planned_compiler_calls"] == 2
            and report["status"] == "PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"
            and report["schema"] == "heptakernel.new-fixed-compiler-pair-result.v1"
            and report["kind"] == "kernel_object" and report["first_failure"] is None
            and report["identical_outputs"] is True and report["complete_inputs_outputs_postchecked"] is True
            and report["successful_original_outer_terminal_required"] is True, "complete successful original report")
    require(all(report[k] == 0 for k in ("kernel_object_executions","native_units","guest_boots","old_workflows_invoked")), "original non-execution scope")
    require(equal_identity(report["observer"],identity(blobs["observer.py"]))
            and equal_identity(report["output"],identity(blobs["output-1"])), "observer/output report identities")
    terminal = parse_json(read(BASE/"kernel-object-original-execution.json"))
    stdout, stderr = read(BASE/"kernel-object-01.stdout"), read(BASE/"kernel-object-01.stderr")
    require(terminal["schema"] == "heptakernel.fixed-compiler-pair-original-execution.v1"
            and terminal["kind"] == "kernel_object" and terminal["terminal"]["chunk_id"] == "9afe77"
            and terminal["terminal"]["exit_code"] == 0 and terminal["completed_without_replay"] is True
            and terminal["actual_compiler_calls"] == 2 and stderr == b"", "original successful outer terminal")
    require(equal_identity(terminal["original_stdout_identity"],identity(stdout))
            and equal_identity(terminal["original_stderr_identity"],identity(stderr)), "outer whole streams")
    require(terminal["launch"]["output"] == str(PAIR) and equal_identity(terminal["launch"]["observer"],identity(blobs["observer.py"])),
            "original outer launch binding")
    require(terminal["launch"]["argv"][1:] == ["-I","-S","-B",str(BASE/"observe-new-compiler-pair.py"),"--spec",str(BASE/"kernel-object-spec.json"),"--output",str(PAIR)], "complete original observer arguments")
    summary = parse_json(stdout)
    require(summary["status"] == report["status"] and summary["kind"] == "kernel_object"
            and summary["compiler_calls"] == 2 and summary["kernel_object_executions"] == 0
            and equal_identity(summary["output"],identity(blobs["output-1"])), "outer stdout consistent")
    compiler_pair = [read(BASE/"compiler-build-01"/("output-"+str(i))) for i in (1,2)]
    require(compiler_pair[0] == compiler_pair[1] == blobs["compiler"], "new compiler pair and kernel compiler input whole equality")
    generator = read(OLD/"tools/generate_hia_selfhost.py")
    exports_writer = read(OLD/"tools/hia_selfhost_exports.py")
    pinned(generator, "generator")
    pinned(exports_writer, "exports_writer")
    source = blobs["input.hepta"].decode("ascii")
    lines = source.splitlines()
    require(lines[0] == "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf" and lines[1] == "exports(f0,f1)", "fixed source profile/export declaration")
    declarations = [line for line in lines if line.startswith("fn ")]
    require(len(declarations) == 4 and [re.match(r"fn (\w+)",x).group(1) for x in declarations] == ["f1","f0","f2","f3"], "fixed four declaration order")
    call_edges = []
    current = None
    for line in lines:
        if line.startswith("fn "):
            current = re.match(r"fn (\w+)",line).group(1)
        match = re.search(r'= call\(.*\) \{"function":"(\w+)"\}',line)
        if match:
            call_edges.append((current,match.group(1)))
    require(call_edges == [("f0","f2"),("f2","f3")], "source private-call graph")
    raw = blobs["output-1"]
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    require(header[:7] == (b"\x7fELF\x02\x01\x01"+bytes(9),1,62,1,0,0,6440)
            and header[7:] == (0,64,0,0,64,7,4), "complete canonical ELF header")
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw,6440+i*64) for i in range(7)]
    require(6440+7*64 == len(raw), "complete terminal section table")
    text_size = rows[1][5]
    sym = align8(64+text_size)
    strings = sym+96
    names = strings+7
    shoff = align8(names+60)
    expected_rows = [
        (0,)*10,
        (1,1,6,0,64,text_size,0,0,16,0),
        (7,2,0,0,sym,96,3,2,8,24),
        (15,3,0,0,strings,7,0,0,1,0),
        (23,3,0,0,names,60,0,0,1,0),
        (33,1,0,0,names+60,0,0,0,1,0),
        (49,4,0,0,shoff,0,2,1,8,24)
    ]
    require(rows == expected_rows and shoff == 6440 and text_size == 6203, "all seven exact canonical sections")
    zero(raw,64+text_size,sym)
    zero(raw,names+60,shoff)
    require(raw[strings:names] == b"\0f0\0f1\0", "entire exact symbol strings")
    section_names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
    require(raw[names:names+60] == section_names, "entire exact section strings")
    symbols = [struct.unpack_from("<IBBHQQ",raw,sym+24*i) for i in range(4)]
    require(symbols[:2] == [(0,0,0,0,0,0),(0,3,0,1,0,0)], "only null and local section symbols")
    require(symbols[2] == (1,18,0,1,6055,79) and symbols[3] == (4,18,0,1,6134,69), "exact two global function symbols")
    text = raw[64:64+text_size]
    instructions = instruction_boundaries(text)
    by_offset = {row["offset"]:row for row in instructions}
    calls = [row for row in instructions if row["kind"] == "call"]
    require(len(calls) == 4, "two internal source calls and two export wrapper calls")
    wrappers = []
    for name, count, start, size in (("f0",4,6055,79),("f1",3,6134,69)):
        call_at = start+25+10*count
        row = by_offset[call_at]
        require(row["kind"] == "call" and row["bytes"] == 5, "wrapper exact direct call")
        expected, computed_at = wrapper(count,start,row["target"])
        require(computed_at == call_at and len(expected) == size and text[start:start+size] == expected, "whole exact scalar wrapper")
        require(row["target"] < 6055, "wrapper target in private function body")
        wrappers.append(dict(name=name,offset=start,bytes=size,call_offset=call_at,target=row["target"],whole_bytes_equal=True))
    require(wrappers[1]["target"] == 0, "first source function f1 at text start")
    internal_f0 = wrappers[0]["target"]
    f0_calls = [r for r in calls if internal_f0 <= r["offset"] < 6055]
    require(len(f0_calls) == 2, "two private calls occur after f0 body begins")
    first_call, second_call = f0_calls
    internal_f2, internal_f3 = first_call["target"], second_call["target"]
    require(0 < internal_f0 < internal_f2 < internal_f3 < 6055
            and internal_f0 <= first_call["offset"] < internal_f2
            and internal_f2 <= second_call["offset"] < internal_f3, "source-ordered internal f0 to f2 to f3")
    heads = [0,internal_f0,internal_f2,internal_f3,6055,6134]
    require(all(head in by_offset and text[head:head+7] == b"\x55\x48\x89\xe5\x48\x81\xec" for head in heads),
            "four bodies and two wrappers start at fixed emitter prologues")
    observed_heads = [r["offset"] for r in instructions if text[r["offset"]:r["offset"]+7] == b"\x55\x48\x89\xe5\x48\x81\xec"]
    require(observed_heads == heads, "no additional function prologue at a decoded boundary")
    require({r["target"] for r in calls} == set(heads[:4]), "all direct calls target one of four complete internal function starts")
    ranges = [(a,b) for a,b in zip(heads, heads[1:]+[text_size])]
    branches = [r for r in instructions if r["kind"] in ("jump","conditional_branch")]
    require(all(any(a <= r["offset"] < b and a <= r["target"] < b for a,b in ranges) for r in branches),
            "every decoded branch remains in its containing function")
    require(sum(r["kind"]=="locked_cmpxchg64" for r in instructions) == 2
            and sum(r["kind"]=="mfence" for r in instructions) == 1, "two CAS and one fence encoding")
    require(all(internal_f0 <= r["offset"] < internal_f2 for r in instructions if r["kind"] in ("locked_cmpxchg64","mfence")),
            "atomic/fence encodings confined to internal f0")
    require(report["ELF"]["relocation_records"] == 0 and report["ELF"]["undefined_symbols"] == []
            and report["ELF"]["object_loaded_or_entered"] is False
            and report["ELF"]["source_to_machine_semantic_proof"] is False, "observer scope retained")
    require(equal_identity(report["ELF"]["text"],identity(text)), "complete text report identity")
    require(report["ELF"]["exports"] == [dict(name=x["name"],offset=x["offset"],bytes=x["bytes"]) for x in wrappers],
            "observer export spans independently equal")
    require(len(report["ELF"]["sections"]) == 7, "exact original section receipt count")
    for i, row in enumerate(rows):
        expected = report["ELF"]["sections"][i]
        name_end = section_names.find(b"\0",row[0])
        require(expected["index"] == i and expected["name"] == section_names[row[0]:name_end].decode()
                and (expected["type"],expected["flags"],expected["offset"],expected["bytes"],expected["alignment"],expected["entry_bytes"])
                == (row[1],row[2],row[4],row[5],row[8],row[9])
                and equal_identity(expected["identity"],identity(raw[row[4]:row[4]+row[5]])), "all original section receipts match bytes")
    for path in list(READS):
        read(path)
    trace_raw = (json.dumps(instructions,sort_keys=True,separators=(",",":"))+"\n").encode()
    result = dict(
        schema="heptakernel.ready-claim-kernel-object-independent-data-review.v1",
        status="PASS_FIXED_COMPLETE_OBJECT_DATA_ONLY",
        method=identity(own),
        inputs=[dict(path=p,mode=format(mode,"04o"),**identity(raw)) for p,(raw,mode) in sorted(READS.items())],
        original_outer_terminal=dict(chunk_id="9afe77",exit_code=0,subject_compiler_calls=2,replayed_by_reviewer=False),
        object=identity(blobs["output-1"]),text=identity(text),
        source=identity(blobs["input.hepta"]),observer=identity(blobs["observer.py"]),
        compiler_whole_bytes_equal_to_new_pair=True,complete_postread=True,
        exact_sections=7,exact_symbols=4,whole_header_and_section_table_checked=True,
        all_nontext_bytes_accounted_for=True,zero_padding_bytes=(sym-64-text_size)+(shoff-names-60),
        non_executable_stack_marker=True,stack_runtime_permissions_observed=False,
        exact_global_exports=["f0","f1"],private_f2_f3_not_exported=True,
        source_declarations=declarations,source_calls=call_edges,
        wrapper_checks=wrappers,
        internal_body_starts=dict(zip(("f1","f0","f2","f3"),heads[:4])),
        instruction_decoding=dict(method="bounded sequential fixed-emitter length decoder; no evaluation",
            instructions=len(instructions),complete_text_bytes=len(text),trace_identity=identity(trace_raw),
            opcode_counts={key:sum(r["opcode"]==key for r in instructions) for key in sorted({r["opcode"] for r in instructions})},
            direct_calls=calls,direct_branch_count=len(branches),all_targets_at_decoded_boundaries=True,
            branches_remain_in_function=True,indirect_control_transfers=0,
            locked_cmpxchg64=2,mfence=1),
        source_to_machine_semantic_proof=False,
        constructor_runs=0,compiler_calls=0,kernel_object_executions=0,native_units=0,guest_boots=0,
        general_x86_decoder_claim=False,arbitrary_object_admission=False,blocking_findings=[]
    )
    print(json.dumps(result,sort_keys=True,indent=2))

if __name__ == "__main__":
    main()

