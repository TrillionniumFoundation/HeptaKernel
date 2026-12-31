"""Pure readback for the one fixed CAS32 qualification probe.

This is deliberately a fixed-probe check, not a general register analysis.
The 197-byte layout is the observed double-identical r1 probe from the already
pinned author input. It binds the saved-RSI result-buffer path, both function
bodies, and all instructions that can define a target alias or overwrite the
saved result pointer. No executable is loaded or invoked here.
"""
import re

OPCODE = bytes.fromhex("f00fb10a")
NORMALIZE = bytes.fromhex("89c0")
PROBE_TEXT = bytes.fromhex(
    "554889e54881ec90020000488b04244889b5f8ffffff488b8700000000"
    "488985e0ffffff488b8710000000488985d0ffffff488b8720000000"
    "488985c0ffffff488b95e0fffffff6c20374020f0b488b85d0ffffff"
    "488b8dc0fffffff00fb10a89c0488985b0ffffff488b85b0ffffff"
    "488b95f8ffffff48898200000000c9c3554889e54881ec70000000"
    "4889f848898590ffffff4889f0488985a0ffffff4889d0488985"
    "b0ffffff488dbd90ffffff488db5c0ffffffe844ffffff488b85"
    "c0ffffffc9c3"
)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def disassembly_check(raw, machine):
    text = raw.decode("ascii", "strict")
    rows = []
    for line in text.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*$", line)
        if match:
            rows.append((int(match[1], 16), bytes.fromhex(match[2]), match[3]))
    cursor = 0
    for pos, binary, instruction in rows:
        require(pos == cursor and binary and instruction and
                machine[pos:pos + len(binary)] == binary,
                "complete disassembly/text instruction binding")
        cursor += len(binary)
    require(cursor == len(machine), "complete disassembly coverage")

    # This one probe's typed result pointer is saved from RSI at 0x0f and
    # reloaded into RDX at 0x70. Exact intervening and wrapper bytes exclude
    # stack-slot overwrites, alias creation, changed control flow, and a
    # target-pointer reload masquerading as the result pointer.
    require(machine == PROBE_TEXT, "fixed probe target/result pointer layout")
    by_offset = {pos: (binary, instruction) for pos, binary, instruction in rows}
    for pos, binary, pattern in (
        (0x0f, bytes.fromhex("4889b5f8ffffff"), r"mov\s+QWORD PTR \[rbp-0x8\],rsi"),
        (0x40, bytes.fromhex("488b95e0ffffff"), r"mov\s+rdx,QWORD PTR \[rbp-0x20\]"),
        (0x70, bytes.fromhex("488b95f8ffffff"), r"mov\s+rdx,QWORD PTR \[rbp-0x8\]"),
    ):
        require(pos in by_offset and by_offset[pos][0] == binary and
                re.fullmatch(pattern, by_offset[pos][1]),
                "fixed probe target/result pointer producer")
    target = [i for i, row in enumerate(rows)
              if row[1] == OPCODE and re.fullmatch(r"lock\s+cmpxchg\s+DWORD PTR \[rdx\],ecx", row[2])]
    require(len(target) == 1, "disassembler does not report one DWORD cmpxchg through RDX")
    index = target[0]
    require(index + 1 < len(rows) and rows[index + 1][1] == NORMALIZE and
            re.fullmatch(r"mov\s+eax,eax", rows[index + 1][2]), "normalization instruction boundary")
    address = rows[index][0]
    require(address == 0x5c, "fixed probe target instruction")
    result_stores = 0
    for pos, binary, instruction in rows:
        if "[rdx" not in instruction:
            continue
        if pos == address and binary == OPCODE:
            continue
        require(pos == 0x77 and binary == bytes.fromhex("48898200000000") and
                re.fullmatch(r"mov\s+QWORD PTR \[rdx(?:\+0x0)?\],rax", instruction),
                "additional target-register memory operation")
        result_stores += 1
    require(result_stores == 1, "fixed probe result-buffer writeback")
    return {"dword_target_instructions": 1, "explicit_zero_extension": True,
            "target_instruction_offset": address}
