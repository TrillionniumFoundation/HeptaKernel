#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build identity helpers and independent Ethernet/IPv6 byte oracle."""
from __future__ import annotations

import ctypes as C
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

CORE_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
BAD = 0xFFFFFFFF
MAC = bytes.fromhex("525400123456")
IP = bytes.fromhex("fd000000000000000000000000000002")
ADMIT = ROOT / "src/net_ethernet_ipv6_admit.hepta"
FINISH = ROOT / "src/net_ethernet_ipv6_reply.hepta"
REPLY = ROOT / "src/ipv6_echo_reply.hepta"
QUEUE = ROOT / "src/net_e1000_split_queue.hepta"
ADAPTER = ROOT / "arch/x86_64/net_ipv6_views.S"
BOOT = ROOT / "tests/fixtures/net_ipv6_e1000.S"
LINKER = ROOT / "tests/fixtures/net_e1000.ld"
QUEUE_NAMES = {"f0": "net_init", "f1": "net_poll", "f2": "net_submit",
               "f3": "net_recycle_coupled", "f4": "net_tx_done", "f5": "net_rx_release"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(argv, **kwargs):
    return subprocess.run([str(x) for x in argv], check=True, capture_output=True,
                          timeout=40, **kwargs).stdout


def section(path, output):
    original = path.read_bytes()
    run(["objcopy", "-O", "binary", "--only-section=.text", path, output])
    assert path.read_bytes() == original, "inspection changed the subject"
    return output.read_bytes()


def symbol(path, name):
    matches = [int(row[0], 16) for line in run(["nm", "-n", path]).decode().splitlines()
               if len(row := line.split()) >= 3 and row[-1] == name]
    assert len(matches) == 1, (path, name, matches)
    return matches[0]


def compile_subject(compiler, source, directory, names):
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "source.hepta").write_bytes(source)
    raw = run([compiler], input=source, env={"PATH": ""})
    assert raw == run([compiler], input=source, env={"PATH": ""})
    obj, linked = directory / "native.o", directory / "linked.o"
    obj.write_bytes(raw)
    assert not run(["nm", "-u", obj]).strip()
    exports = {row.split()[-1] for row in run(["nm", "-g", obj]).decode().splitlines()}
    assert exports == set(names), exports
    machine = section(obj, directory / "native.text")
    rename = directory / "rename.txt"
    rename.write_text("".join(f"{old} {new}\n" for old, new in names.items()))
    run(["objcopy", "--redefine-syms=" + str(rename), obj, linked])
    assert section(linked, directory / "linked.text") == machine
    assert obj.read_bytes() == raw
    first = next(iter(names))
    return {"path": linked, "text": machine, "anchor": names[first],
            "offset": symbol(obj, first), "source_sha256": sha(source),
            "object_sha256": sha(raw), "text_sha256": sha(machine),
            "empty_PATH_reproducible": True}


def public_identity(subject):
    return {k: v for k, v in subject.items() if k not in ("path", "text", "offset")}


def inherited_sources():
    parent = (ROOT / "src/net_e1000_queue.hepta").read_bytes()
    expanded = parent.replace(b"exports(f0,f1,f2,f3)", b"exports(f0,f1,f2,f3,f4,f5)", 1)
    assert QUEUE.read_bytes().startswith(expanded), "original queue body changed"
    assert FINISH.read_bytes().endswith(ADMIT.read_bytes().split(b"\n", 1)[1])
    ingress = (ROOT / "src/ipv6_echo_input.hepta").read_bytes()
    assert REPLY.read_bytes().endswith(ingress.split(b"\n", 1)[1])
    return {"original_queue_body_retained": True, "ethernet_admission_body_retained": True,
            "ipv6_ingress_body_retained": True}


def compile_protocol(core, directory, replacements=None):
    replacements = replacements or {}
    subjects = []
    for name, path, symbol_name in (("admit", ADMIT, "eth_admit"),
                                    ("ipv6", REPLY, "ipv6_reply"),
                                    ("finish", FINISH, "eth_finish")):
        subjects.append(compile_subject(core, replacements.get(name, path.read_bytes()),
                                        directory / name, {"f0": symbol_name}))
    adapter = directory / "views.o"
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", ADAPTER, "-o", adapter])
    return subjects, adapter


def bind_text(path, subjects, directory):
    machine = section(path, directory / (path.name + ".text"))
    rows = [r for line in run(["objdump", "-h", path]).decode().splitlines()
            if len(r := line.split()) >= 6 and r[1] == ".text"]
    assert len(rows) == 1
    address = int(rows[0][3], 16)
    bindings = []
    for subject in subjects:
        offset = symbol(path, subject["anchor"]) - address - subject["offset"]
        assert offset >= 0
        assert machine[offset:offset + len(subject["text"])] == subject["text"]
        bindings.append({**public_identity(subject), "text_offset": offset,
                         "text_bytes": len(subject["text"])})
    return bindings


def load_protocol(core, directory, replacements=None):
    directory.mkdir(parents=True, exist_ok=False)
    subjects, adapter = compile_protocol(core, directory, replacements)
    shared = directory / "protocol.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared,
         adapter, *(s["path"] for s in subjects)])
    binding = bind_text(shared, subjects, directory)
    library = C.CDLL(str(shared))
    fn = library.net_ipv6_echo
    fn.restype = C.c_uint32
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    return fn, {"native_text": binding, "adapter_object_sha256": sha(adapter.read_bytes()),
                "shared_sha256": sha(shared.read_bytes())}


def checksum(data):
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def recalc(frame):
    length = struct.unpack_from("!H", frame, 18)[0]
    frame[56:58] = b"\0\0"
    pseudo = bytes(frame[22:54]) + struct.pack("!I3xB", length, 58)
    value = checksum(pseudo + bytes(frame[54:54 + length]))
    struct.pack_into("!H", frame, 56, value)


def packet(rng, index, data_length, padding=0):
    assert 0 <= data_length <= 1456 and data_length + padding <= 1456
    peer_mac = bytes([2]) + rng.randbytes(5)
    peer_ip = bytes([0xFD]) + rng.randbytes(15)
    data = bytearray(rng.randbytes(data_length))
    # Long packets carry a fresh nonce plus the sequence in their echoed data.
    if data_length >= 12:
        data[:4] = struct.pack("!I", index)
    icmp = struct.pack("!BBHHH", 128, 0, 0, rng.randrange(65536), index & 65535) + data
    version = (6 << 28) | rng.randrange(1 << 28)
    ipv6 = struct.pack("!IHBB", version, len(icmp), 58, rng.randrange(1, 256)) + peer_ip + IP
    frame = bytearray(MAC + peer_mac + b"\x86\xdd" + ipv6 + icmp + rng.randbytes(padding))
    recalc(frame)
    return bytes(frame)


def oracle(frame, capacity, unused=b""):
    if not 62 <= len(frame) <= 1518 or capacity < 62 or unused:
        return BAD, None
    if frame[12:14] != b"\x86\xdd" or frame[:6] != MAC or frame[6] & 1 or not any(frame[6:12]):
        return BAD, None
    if frame[38:54] != IP:
        return BAD, None
    n = struct.unpack_from("!H", frame, 18)[0]
    end = 54 + n
    if n < 8 or end > len(frame) or end > capacity or frame[14] >> 4 != 6 or frame[20] != 58:
        return BAD, None
    if (frame[54:56] != b"\x80\0" or frame[22] == 255 or not any(frame[22:38])
            or frame[22:38] == bytes(15) + b"\x01"):
        return BAD, None
    pseudo = frame[22:54] + struct.pack("!I3xB", n, 58)
    if checksum(pseudo + frame[54:end]) != 0:
        return BAD, None
    reply = bytearray(frame[:end])
    reply[:12] = frame[6:12] + MAC
    reply[14:18] = b"\x60\0\0\0"
    reply[21] = 64
    reply[22:38], reply[38:54] = frame[38:54], frame[22:38]
    reply[54] = 129
    recalc(reply)
    return end, bytes(reply)


def corrupt(frame, kind):
    value = bytearray(frame)
    recalculate = True
    if kind == "checksum":
        value[56] ^= 1
        recalculate = False
    elif kind == "type":
        value[54] = 129
    elif kind == "destination":
        value[53] ^= 1
    elif kind == "ether-type":
        value[12] ^= 1
    elif kind == "code":
        value[55] = 1
    elif kind == "source-multicast":
        value[22] = 255
    elif kind == "source-zero":
        value[22:38] = bytes(16)
    elif kind == "mac-multicast":
        value[6] |= 1
    elif kind == "mac-zero":
        value[6:12] = bytes(6)
    elif kind == "mac-destination":
        value[4] ^= 1
    elif kind == "next-header":
        value[20] = 17
    elif kind == "version":
        value[14] ^= 0x10
    elif kind == "declared-short":
        value[18:20] = b"\0\7"
    elif kind == "truncated":
        value[18:20] = struct.pack("!H", len(value) - 53)
        recalculate = False
    else:
        raise AssertionError(kind)
    if recalculate:
        recalc(value)
    return bytes(value)


BAD_KINDS = ("checksum", "type", "destination", "ether-type", "code",
             "source-multicast", "source-zero", "mac-multicast", "mac-zero",
             "next-header", "version", "declared-short", "truncated")


def replace_once(source, old, new):
    assert source.count(old) == 1, old
    result = source.replace(old, new)
    assert result != source
    return result


def protocol_mutations():
    admit, reply, finish = ADMIT.read_bytes(), REPLY.read_bytes(), FINISH.read_bytes()
    return {
        "ignore-owned-ip": {"admit": replace_once(admit, b"compare.eq(d_byte,d_want)", b"compare.eq(d_byte,d_byte)"),
                            "finish": replace_once(finish, b"compare.eq(d_byte,d_want)", b"compare.eq(d_byte,d_byte)")},
        "ignore-checksum": {"ipv6": replace_once(reply, b"compare.eq(uv_value,uv_mask)", b"compare.eq(uv_value,uv_value)")},
        "ignore-request-type": {"ipv6": replace_once(reply, b"compare.eq(r_type,r_req)", b"compare.eq(r_type,r_type)")},
        "wrong-reply-checksum": {"ipv6": replace_once(reply, b'k_delta:u64 = const() {"value":256}', b'k_delta:u64 = const() {"value":0}')},
        "wrong-ethernet-reply": {"finish": replace_once(finish, b"buffer.store(b_output,b_index,b_source)", b"buffer.store(b_output,b_index,b_destination)")},
        "corrupt-payload": {"ipv6": replace_once(reply, b"  _ = buffer.store(cb_reply,cb_i,cb_value)\n",
            b'  mutation_one:u8 = const() {"value":1}\n'
            b'  mutation_wrong:u8 = bit.xor(cb_value,mutation_one)\n'
            b'  _ = buffer.store(cb_reply,cb_i,mutation_wrong)\n')},
    }
