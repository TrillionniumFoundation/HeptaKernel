#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Account for exact QEMU pre-execution interruptions without execution credit."""
import hashlib
import re
import disk_init_fault_controls_guest_evidence as evidence
require=evidence.require
STOPPED_TB=re.compile(r"^Stopped execution of TB chain before (0x[0-9a-f]+) \[([0-9a-f]+)\](?: ([A-Za-z_][A-Za-z0-9_]*))? ?$",re.M|re.I)
LAZY_FLAGS=re.compile(r"^CCS=[0-9a-f]{16} CCD=[0-9a-f]{16} CCO=[A-Z0-9]+$",re.M|re.I)

def trace_records(raw, points, annotations):
    """Bind explicit stopped-before-execution notices without execution credit.

    The qualified QEMU emits a trace before entering a translation block. Its
    explicit stopped notice can precede an identical retry. Require the exact
    same CPU/TB header and the entire architectural dump; only QEMU's internal
    CCS/CCD/CCO representation may change while the actual RFLAGS stays equal.
    An adjacent duplicate without that exact notification is never discarded.
    """
    require(set(points)==set(annotations) and len(set(points.values()))==len(points) and
            all(type(p) is int and p>0 for p in points.values()), "Trace point universe differs")
    text = raw.decode()
    matches = list(evidence.TRACE.finditer(text))
    require(len(matches) == len(re.findall(r"^[ \t]*Trace\b", text, re.M | re.I)), "Malformed TB trace")
    by_address = {points[kind]: kind for kind in points}
    records, observed, unexecuted = [], [], []
    for index, match in enumerate(matches):
        address = int(match[3], 16)
        require(int(match[1]) == 0 and address in by_address,
                "Unexpected CPU, legacy provider, or native boundary")
        kind = by_address[address]
        require((match[6] or "") == annotations[kind],
                "Trace ELF symbol annotation differs")
        following = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        tail = text[match.end():following]
        end = re.search(r"^EFER=[0-9a-f]+\s*$", tail, re.M | re.I)
        require(end is not None, "Trace CPU block is incomplete")
        block = tail[:end.end()]
        require(re.match(r"\s*RAX=", block), "CPU state does not immediately follow TB entry")
        lazy = list(LAZY_FLAGS.finditer(block))
        require(len(lazy) == 1, "QEMU lazy-flags field is missing or repeated")
        architectural = (block[:lazy[0].start()] + block[lazy[0].end():]).strip()
        cpu = {}
        for register in evidence.REGISTERS:
            values = re.findall(r"\b" + register + r"\s*=([0-9a-f]+)", block, re.I)
            require(len(values) == 1, "Trace CPU register missing or repeated: " + register)
            cpu[register] = int(values[0], 16)
        require(re.findall(r"\bCPL=([0-3])\b", block) == ["0"] and cpu["rip"] == points[kind],
                "Trace boundary is not the selected kernel owner")
        cpu["efer"]=int(re.findall(r"^EFER=([0-9a-f]+)\s*$",block,re.M|re.I)[0],16)
        records.append(dict(match=match, boundary=kind, cpu=cpu, architectural=architectural,
                            lazy=lazy[0][0], remainder=tail[end.end():]))
    for index, row in enumerate(records):
        match, tail = row["match"], row["remainder"]
        stopped = list(STOPPED_TB.finditer(tail))
        if stopped:
            notice = stopped[0]
            require(len(stopped) == 1 and not tail[:notice.start()].strip() and
                    not tail[notice.end():].strip() and notice[1] == match[0].split()[2] and
                    int(notice[2], 16) == int(match[3], 16) and
                    (notice[3] or "") == (match[6] or "") and index + 1 < len(records),
                    "Unbound stopped-before-execution notification")
            following = records[index + 1]
            require(match[0].rstrip() == following["match"][0].rstrip() and
                    row["architectural"] == following["architectural"] and row["cpu"] == following["cpu"],
                    "Stopped TB retry changed its complete header or architectural state")
            unexecuted.append(dict(boundary=row["boundary"], log_offset=match.start(),
                retry_offset=following["match"].start(), header=match[0], marker=notice[0],
                cpu=row["cpu"], architectural_dump_sha256=hashlib.sha256(row["architectural"].encode()).hexdigest(),
                lazy_flags_before=row["lazy"], lazy_flags_after=following["lazy"], execution_credit=0))
        else:
            observed.append(dict(boundary=row["boundary"], cpu=row["cpu"], log_offset=match.start()))
    require(len(unexecuted) == len(re.findall(r"^Stopped execution of TB chain", text, re.M)),
            "Malformed or unattributed stopped-before-execution notification")
    return observed, unexecuted, len(matches)
