#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserved ordinary-frame case orchestration and a future comparison adapter.

SOURCE DRAFT: MODELS_NOT_BOUND. This module imports no repository module and
does not load a library or executable. A later reviewed host controller must
bind the exact pure model closure, image, loaded text, ownership and limits.
The expected stream is model output only. Its successful creation is not
native qualification. No adapter or model is invoked by importing this file.
"""
from __future__ import annotations

import hashlib
import random
import struct

BINDING_STATUS = "MODELS_NOT_BOUND"
MASK = (1 << 64) - 1
CONTEXT_BYTES = 13712
ROOT_BYTES = (160, 4096, CONTEXT_BYTES)
IDENTITIES = {39: 1, 186: 1, 110: 0, 102: 0, 104: 0, 107: 0, 108: 0}
MAX_CASES = 8192
MAX_EXPECTED_ROOT_BYTES = 384 << 20
MAX_WIRE_BYTES = 400 << 20
RAW_ORDER = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
SAVED_ORDER = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9',
               'r10', 'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
MODEL_ROLES = (
    "host", "raw", "model_api", "sequence", "qualify_process", "qualify_frame_fstat",
    "qualify_frame_path_stat", "qualify_frame_newfstatat",
)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def words(*values):
    return struct.pack('<'+'Q'*len(values),*(value&MASK for value in values))


def validate_case(case):
    need(type(case) is dict and set(case) == {"index", "label", "lengths", "before", "expected_status", "expected"},
         "exact case fields")
    need(type(case["index"]) is int and 0 <= case["index"] < MAX_CASES, "bounded case index")
    need(type(case["label"]) is str and 0 < len(case["label"].encode("utf-8")) <= 256 and
         "\0" not in case["label"], "bounded case label")
    need(type(case["expected_status"]) is int and 0 <= case["expected_status"] < 1 << 32, "bridge status u32")
    need(type(case["lengths"]) is tuple and len(case["lengths"]) == 3 and
         all(type(x) is int and 0 <= x <= ROOT_BYTES[i] + 1 for i, x in enumerate(case["lengths"])), "logical view lengths")
    for key in ("before", "expected"):
        need(type(case[key]) is tuple and len(case[key]) == 3 and
             all(type(raw) is bytes and len(raw) == ROOT_BYTES[i] for i, raw in enumerate(case[key])),
             "complete physical frame/user/context byte roots")
    return case


def encode_case(case):
    """One bounded binary record; whole roots avoid JSON hex expansion."""
    validate_case(case)
    label = case["label"].encode("utf-8")
    roots = case["before"] + case["expected"]
    header = b"HIAFCASE" + struct.pack("<8Q", 1, case["index"], len(label),
        case["expected_status"], *case["lengths"], 6)
    return header + struct.pack("<6Q", *(len(raw) for raw in roots)) + label + b"".join(roots)


def emit_expected_cases(models, stream):
    """Stream preserved expected roots using separately bound pure models.

    models supplies the eight roles above. This function does not import or
    extract them. The caller must establish their full pure source closure.
    No native bytes are accepted as oracle input: execute below returns only
    the immutable expected roots, after their whole record has been written.
    stream must be a data sink with write(bytes)->byte_count; exceptions abort.
    Callback side effects and model bindings are outside this source draft.
    """
    need(type(models) is dict and set(models) == set(MODEL_ROLES), "exact model role map")
    host, raw, model_api, sequence, qualify_process, qualify_frame_fstat, qualify_frame_path_stat, qualify_frame_newfstatat = (
        models[name] for name in MODEL_ROLES)
    need(tuple(raw.RAW_ORDER) == RAW_ORDER and tuple(raw.SAVED_ORDER) == SAVED_ORDER, "preserved capture orders")
    rng = random.Random(0x4652414d45)
    report = {key: 0 for key in (
        "ordinary_calls", "shape_refusals", "frame_refusals", "identity_calls",
        "exit_calls", "cleanup_refusals", "stopped_refusals",
    )}
    generated = 0
    root_bytes = 0
    wire_bytes = 0
    digest = hashlib.sha256()
    labels = set()

    def captured(registers):
        rip,rsp=0x40000180,0x40002f80
        registers=dict(registers,rcx=rip,r11=0x202,rsp=rsp)
        return (words(*(registers[name] for name in raw.RAW_ORDER),rip,0x43,0x202,rsp,0x3b),
                words(*(registers[name] for name in raw.SAVED_ORDER)))

    def execute(label,frame_bytes,user_bytes,context_bytes,expected_status,expected,
                lengths=(160,4096,CONTEXT_BYTES)):
        nonlocal generated, root_bytes, wire_bytes
        need(label not in labels, "duplicate case label")
        labels.add(label)
        case = {"index": generated, "label": label, "lengths": tuple(lengths),
                "before": (frame_bytes, user_bytes, context_bytes),
                "expected_status": expected_status, "expected": tuple(expected)}
        payload = encode_case(case)
        new_root_bytes = root_bytes + sum(map(len, case["before"] + case["expected"]))
        need(generated < MAX_CASES and new_root_bytes <= MAX_EXPECTED_ROOT_BYTES and
             wire_bytes + len(payload) <= MAX_WIRE_BYTES, "explicit whole model-stream budgets")
        need(stream.write(payload) == len(payload), "complete bounded model record write")
        digest.update(payload)
        generated += 1
        root_bytes = new_root_bytes
        wire_bytes += len(payload)
        return case["expected"]

    # BEGIN exact original main-case body with one indentation level removed.
    for variant in ('populated','empty-first'):
        alpha=rng.randbytes(2399) if variant=='populated' else b''
        beta=rng.randbytes(3073)
        model=host.imported_model(alpha,beta)
        state=host.canonical(model)
        context=host.namespace()+b'\xa3'*224+b'\xc6'*4192+state+b'\x5b'*128+b'\x8d'*16+bytes(32)
        for label,nr,rdi,rsi,rdx,r10 in sequence():
            if label=='unsupported':nr=9999
            registers={name:rng.getrandbits(64) for name in raw.SAVED_ORDER}
            registers.update(rax=nr,rdi=rdi,rsi=rsi,rdx=rdx,r10=r10)
            frame,saved=captured(registers)
            user=bytearray(rng.randbytes(4096));user[32:40]=b'alpha\0\0\0';user[64:72]=b'beta\0\0\0\0'
            user=bytes(user)
            request=saved+host.namespace()
            value,packet,arena,state=model_api.model_result(model,request,user+context[4416:4512],state)
            expected_context=host.namespace()+packet+arena+state+saved+words(1,value)+bytes(32)
            expected_frame=frame[:112]+words(value)+frame[120:]
            actual=execute(variant+':'+label,frame,user,context,0,
                (expected_frame,arena[:4096],expected_context))
            context=actual[2];report['ordinary_calls']+=1
            # Interleave process queries with real VFS cursor mutations.
            identity_nr=tuple(IDENTITIES)[report['ordinary_calls']%len(IDENTITIES)]
            identity_value=IDENTITIES[identity_nr]
            registers.update(rax=(rng.getrandbits(32)<<32)|identity_nr)
            identity_frame,identity_saved=captured(registers)
            identity_expected=(identity_frame[:112]+words(identity_value)+identity_frame[120:],
                actual[1],context[:13536]+identity_saved+words(1,identity_value)+bytes(32))
            actual=execute(variant+':identity-after-'+label,identity_frame,actual[1],context,0,identity_expected)
            context=actual[2];report['identity_calls']+=1
    frame,_=captured(dict(raw.SEEDS,rax=39,rdi=0,rsi=0,rdx=0,r10=0))
    user=rng.randbytes(4096)
    context=host.namespace()+rng.randbytes(224+4192)+host.canonical(host.imported_model(b'alpha',b'beta'))+rng.randbytes(144)+bytes(32)
    for root in range(3):
        for delta in (-1,1):
            lengths=[160,4096,CONTEXT_BYTES];lengths[root]+=delta
            execute(f'shape-{root}-{delta:+}',frame,user,context,1,(frame,user,context),tuple(lengths))
            report['shape_refusals']+=1
    # Invalid captures return before touching user or VFS bytes. Only the
    # private adapter-request scratch is reset, matching the old sequence.
    variations=(('cs',128,0x18,3),('ss',152,0x10,3),
        ('rip-low',120,0,4),('rsp-low',144,0,4),('rip-high',120,1<<47,4),
        ('rsp-high',144,1<<47,4),('flags-required',136,2,5),
        ('flags-reserved',136,0x80000202,5),('rcx-binding',96,0,6),('r11-binding',32,0,6))
    for nr in (5,39,60,231):
        for label,offset,value,status in variations:
            bad=bytearray(frame);struct.pack_into('<Q',bad,112,nr);struct.pack_into('<Q',bad,offset,value)
            expected_context=context[:13664]+bytes(48)
            execute(f'frame-{nr}-'+label,bytes(bad),user,context,status,(bytes(bad),user,expected_context))
            report['frame_refusals']+=1
    qualify_process(execute,rng,report,captured)
    qualify_frame_fstat(execute,rng,report,captured)
    qualify_frame_path_stat(execute,rng,report,captured)
    qualify_frame_newfstatat(execute,rng,report,captured)
    # END exact original main-case body.
    # Old helper field names are retained only inside model_counters. Several
    # historically say "compared"/"calls"; here they count expected model data.
    return {
        "schema": "heptakernel.ordinary32-preserved-model-stream.v1",
        "status": "MODEL_ONLY_EXPECTATIONS",
        "model_binding_status": BINDING_STATUS,
        "model_counters": report,
        "cases": generated,
        "expected_before_after_root_bytes": root_bytes,
        "wire_bytes": wire_bytes,
        "wire_sha256": digest.hexdigest(),
        "max_cases": MAX_CASES,
        "max_expected_root_bytes": MAX_EXPECTED_ROOT_BYTES,
        "max_wire_bytes": MAX_WIRE_BYTES,
        "default_ci_budget_inherited": False,
        "native_results_used_as_expectations": False,
        "emitter_loads_native_image": False,
        "callback_side_effects_verified": False,
        "native_execution_observed": False,
        "real_VFS_32_objects_qualified": False,
        "runtime_qualified": False,
        "full_linux_acceptance": "HOLD",
    }


def compare_one_case(case, transport):
    """Draft once-only real-call adapter; does not load or qualify an image.

    A separately bound transport receives ONLY (before, logical_lengths), never
    the expected result. It must make one native call and return full64 RAX and
    three complete original/observed physical allocations. Those allocations
    include prefix and suffix canaries. The owning controller must independently
    establish source/image/loaded-text identities and process closure.

    This helper has no retry. The first transport or comparison error propagates.
    """
    validate_case(case)
    observed = transport(case["before"], case["lengths"])
    need(type(observed) is dict and set(observed) == {"full_rax", "allocations"}, "exact transport result")
    need(type(observed["full_rax"]) is int and 0 <= observed["full_rax"] <= MASK, "whole returned RAX")
    need(observed["full_rax"] == case["expected_status"], "full64 status matches zero-extended declared u32")
    allocations = observed["allocations"]
    need(type(allocations) is tuple and len(allocations) == 3, "complete three physical allocations")
    mapped_bytes = 0
    roots = []
    for index, allocation in enumerate(allocations):
        need(type(allocation) is dict and set(allocation) == {"initial", "observed", "payload_offset"}, "allocation fields")
        initial, actual, offset = allocation["initial"], allocation["observed"], allocation["payload_offset"]
        need(type(initial) is bytes and type(actual) is bytes and len(actual) == len(initial) and
             ROOT_BYTES[index] + 64 <= len(initial) <= ROOT_BYTES[index] + 2 * 65536,
             "bounded complete physical allocation")
        need(type(offset) is int and 32 <= offset and offset + ROOT_BYTES[index] + 32 <= len(initial),
             "canaries on both sides of logical payload")
        end = offset + ROOT_BYTES[index]
        need(initial[offset:end] == case["before"][index], "complete original root in physical allocation")
        expected = initial[:offset] + case["expected"][index] + initial[end:]
        need(actual == expected, "whole physical mapping including all canaries and expected root")
        roots.append(actual[offset:end])
        mapped_bytes += len(actual)
    need(struct.unpack_from("<Q", roots[0], 112)[0] == struct.unpack_from("<Q", case["expected"][0], 112)[0],
         "complete saved syscall RAX publication")
    return {
        "label": case["label"], "full_rax": observed["full_rax"],
        "root_sha256": [hashlib.sha256(value).hexdigest() for value in roots],
        "complete_root_bytes_compared": sum(ROOT_BYTES),
        "complete_mapping_bytes_compared": mapped_bytes,
        "comparison": "FINITE_CASE_MATCH",
        "native_dispatches_requested": 1,
        "image_binding_checked_here": False,
        "process_closure_checked_here": False,
        "real_VFS_32_objects_qualified": False,
        "runtime_qualified": False,
        "full_linux_acceptance": "HOLD",
    }
