#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read nine frozen objects and enumerate an exact helper-byte fragment."""
from pathlib import Path
import hashlib
import json
import os
import stat
import struct

ROOT = Path("/tmp/heptakernel-8180-next-nine-compile-01")
REPORT = {"bytes": 25994, "sha256": "d0d2b330a95fa5092d335fc11f67840aef2fe8b3138131a4249e6c148e1efd99",
          "git_blob": "f449e73160bef2534e1fdb025e6e75f2cace8a4c"}
NAMES = ("dispatch_compose", "dispatch_failstop", "frame_content",
         "idle_compensation", "reserved_compensation", "restore_select",
         "rollback_compose", "stack_bounded_dispatch", "terminal_dispatch")
NEEDLE = {"bytes": 1998, "sha256": "a1249f61b79a4ce9dff8d6b18aa165ec79a014d0f0354d2187e52361679f6bd1",
          "git_blob": "9dd92c21f4cf0c11ec2b83274b4789dd39b533d6"}
READ_CAP = 1048576

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest())

def read_fixed(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode), "not regular: " + str(path))
        need(0 <= before.st_size <= READ_CAP, "size cap: " + str(path))
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(READ_CAP + 1)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(all(getattr(before, k) == getattr(after, k) for k in fields), "changed while read")
        need(identity(data) == expected, "whole identity: " + str(path))
        return data
    finally:
        os.close(fd)

def reject_duplicate(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def text_section(data):
    # Bounds-check just enough ELF data to locate the unique whole .text.
    # This is not another ELF admission/semantic checker.
    need(len(data) >= 64 and data[:16] == b"\x7fELF\x02\x01\x01" + b"\0" * 9, "ELF64 LE header")
    h = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
    etype, machine, version, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, shstr = h
    need((etype, machine, version, ehsize, shsize) == (1, 62, 1, 64, 64), "fixed ELF shape")
    need(entry == phoff == flags == phsize == phnum == 0, "unexpected program data")
    need(1 <= shnum <= 128 and 0 < shstr < shnum, "bounded section count")
    need(64 <= shoff <= len(data) and shoff + shnum * 64 <= len(data), "section table bounds")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(shnum)]
    strings = sections[shstr]
    need(strings[1] == 3 and strings[4] + strings[5] <= len(data), "string table bounds")
    names = data[strings[4]:strings[4] + strings[5]]
    need(names[:1] == b"\0", "string table null")
    selected = []
    for i, s in enumerate(sections):
        at = s[0]
        need(at < len(names), "section name bounds")
        end = names.find(b"\0", at)
        need(end >= at, "unterminated section name")
        if names[at:end] == b".text":
            selected.append((i, s))
    need(len(selected) == 1, "unique text")
    index, s = selected[0]
    need((s[1], s[2], s[3], s[4]) == (1, 6, 0, 64), "fixed text type/flags/address/offset")
    need(0 < s[5] <= len(data) - s[4], "text bounds")
    raw = data[s[4]:s[4] + s[5]]
    return raw, dict(index=index, type=s[1], flags=s[2], virtual_address=s[3],
                     file_offset=s[4], size=s[5], alignment=s[8], identity=identity(raw))

def main():
    report_raw = read_fixed(ROOT / "campaign-report.json", REPORT)
    report = json.loads(report_raw, object_pairs_hook=reject_duplicate)
    need(report["schema"] == "heptakernel.next-nine-first-compiler-pairs.v1", "report schema")
    pairs = report["pairs"]
    need(type(pairs) is list and tuple(row["name"] for row in pairs) == NAMES, "nine ordered names")
    need(report["one_set_object_bytes"] == 476296, "reported complete byte total")
    observed = []
    raw_by_name = {}
    for row in pairs:
        expected = row["output"]
        need(set(expected) == {"bytes", "sha256", "git_blob"}, "identity fields")
        path = ROOT / "pairs" / row["name"] / "output-1"
        raw = read_fixed(path, expected)
        text_raw, section = text_section(raw)
        raw_by_name[row["name"]] = (raw, text_raw)
        observed.append(dict(name=row["name"], path=str(path), object_identity=identity(raw),
                             text_section=section))
    need(sum(len(pair[0]) for pair in raw_by_name.values()) == 476296, "observed complete byte total")
    stack_text = raw_by_name["stack_bounded_dispatch"][1]
    need(len(stack_text) >= 72371, "fixed reference interval")
    needle = stack_text[70373:72371]
    need(identity(needle) == NEEDLE, "whole reference fragment")
    for row in observed:
        whole_text = raw_by_name[row["name"]][1]
        matches = []
        start = 0
        while True:
            at = whole_text.find(needle, start)
            if at < 0:
                break
            matches.append(at)
            start = at + 1  # Include overlapping occurrences, if any.
        row["occurrence_count"] = len(matches)
        row["classification"] = "UNIQUE" if len(matches) == 1 else "MULTIPLE" if matches else "NOT_FOUND"
        row["text_offsets"] = matches
        row["object_file_offsets"] = [row["text_section"]["file_offset"] + at for at in matches]
        row["matched_fragment_identity"] = NEEDLE if matches else None
    for row in observed:
        need(read_fixed(Path(row["path"]), row["object_identity"]) == raw_by_name[row["name"]][0],
             "whole object postread")
    need(read_fixed(ROOT / "campaign-report.json", REPORT) == report_raw, "report postread")
    result = dict(schema="heptakernel.ready-selector-nine-fragment-occurrences.v1",
                  status="COMPLETE_READ_ONLY_OCCURRENCE_OBSERVATION",
                  method=identity(Path(__file__).read_bytes()), original_campaign_report=REPORT,
                  reference=dict(name="stack_bounded_dispatch", text_start=70373,
                                 text_end_exclusive=72371, fragment=NEEDLE),
                  whole_object_count=9, whole_object_bytes=476296,
                  whole_text_bytes=sum(len(pair[1]) for pair in raw_by_name.values()),
                  files=observed, all_input_postreads_equal=True,
                  conclusions=dict(all_nine_unique=all(row["occurrence_count"] == 1 for row in observed),
                                   caller_entry_binding=False, source_function_binding=False,
                                   full_layout_binding=False, instruction_semantics_proved=False,
                                   runtime_qualification=False),
                  old_method_calls=0, compiler_calls=0, target_calls=0,
                  object_loads=0, disassembler_calls=0, guest_calls=0)
    payload = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    need(len(payload) <= 65536, "result size")
    out = Path(__file__).with_name("result.json")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    need(out.read_bytes() == payload, "result readback")
    print(json.dumps(dict(status=result["status"], result=identity(payload),
                          matches=[dict(name=x["name"], classification=x["classification"],
                                        text_offsets=x["text_offsets"]) for x in observed]),
                     sort_keys=True))

if __name__ == "__main__":
    main()
