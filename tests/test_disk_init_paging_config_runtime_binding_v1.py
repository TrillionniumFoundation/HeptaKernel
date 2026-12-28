#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject exact, reconstructible cold paging and retained-anon ELF mutations."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Paging configuration binding controls require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_paging_config_binding_v1 as binding
import test_disk_init_anon_config_runtime_binding_v1 as retained_controls

SCHEMA = "heptakernel.production-paging-config-runtime-binding-controls.v1"
RETAINED_CONTROLS_SHA256 = "824c7587142d45f5381c04fc6a7b34708c7d23b86a24fe3270ba9f858aa7b654"
PAIRED_LABELS = (
    "paging-nonzero-first-word","paging-nonzero-last-word",
    "paging-request-wrong-header-pointer","paging-request-wrong-table-pointer",
    "paging-request-wrong-copy-pointer","paging-request-wrong-image-end",
    "paging-request-wrong-version","paging-status-truncated-to-u32",
    "memory-phase-published-as-three","paging-readonly-load-made-writable",
    "retained-changed-existing-namespace","retained-wrong-state-argument-length",
    "memory-start-wrong-native-call-target","paging-original-start-wrong-native-call-target",
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_identity(path, raw):
    return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=digest(raw))


def mutations(raw, symbols):
    """Retain all 22 old controls and add 28 cold-paging machine mutations."""
    assert digest(Path(retained_controls.__file__).read_bytes()) == RETAINED_CONTROLS_SHA256
    parsed = binding.original.elf(raw)
    results = [dict(row,label="retained-"+row["label"]) for row in retained_controls.mutations(raw,symbols)]
    def offset_patch(label, at, replacement, **extra):
        before = raw[at:at+len(replacement)]
        assert at >= 0 and len(before) == len(replacement) and before != replacement
        results.append(dict(label=label,file_offset=at,original_hex=before.hex(),
            replacement_hex=replacement.hex(),**extra))
    def patch(label, address, replacement):
        offset_patch(label,retained_controls.file_offset(parsed,address,len(replacement)),replacement,address=address)
    def word(label, address, value):
        patch(label,address,struct.pack("<Q",value))
    def dword(label, address, value):
        patch(label,address,struct.pack("<I",value))
    def displacement(label, address, delta):
        offset = retained_controls.file_offset(parsed,address,4)
        current = struct.unpack_from("<i",raw,offset)[0]
        patch(label,address,struct.pack("<i",current+delta))
    header = symbols["paging_request"]
    request = symbols["paging_config_request"]
    site = symbols["paging_config_arguments_site"]
    word("paging-nonzero-first-word",header,3)
    word("paging-nonzero-last-word",header+56,symbols["user_first"])
    patch("paging-nonzero-middle-byte",header+32,b"\x01")
    patch("paging-claim-work-first-byte-changed",header+64,b"\x01")
    word("paging-request-wrong-header-pointer",request,header+64)
    word("paging-request-wrong-table-pointer",request+8,symbols["pml4"]+4096)
    word("paging-request-wrong-copy-pointer",request+16,symbols["user_first"]+4096)
    word("paging-request-wrong-image-end",request+24,symbols["__kernel_end"]-4096)
    word("paging-request-wrong-version",request+32,2)
    displacement("paging-wrong-header-argument-pointer",site+3,64)
    dword("paging-wrong-header-argument-length",site+8,63)
    displacement("paging-wrong-phase-subview-pointer",site+15,8)
    dword("paging-wrong-phase-argument-length",site+20,4)
    displacement("paging-wrong-request-argument-pointer",site+27,8)
    dword("paging-wrong-request-argument-length",site+33,32)
    displacement("paging-wrong-configuration-call-target",symbols["paging_config_call_site"]+1,1)
    patch("paging-configuration-direct-call-removed",symbols["paging_config_call_site"],b"\x90")
    patch("paging-status-truncated-to-u32",symbols["paging_config_call_return"],b"\x90")
    patch("paging-refusal-condition-reversed",symbols["paging_config_call_return"]+4,b"\x84")
    displacement("paging-refusal-branch-wrong-target",symbols["paging_config_call_return"]+5,1)
    displacement("memory-start-wrong-native-call-target",symbols["memory_start_call_site"]+1,1)
    displacement("paging-original-start-wrong-native-call-target",symbols["paging_call_site"]+1,1)
    patch("memory-start-status-truncated-to-u32",symbols["memory_start_call_return"],b"\x90")
    dword("memory-phase-published-as-three",symbols["memory_start_arguments_site"]-4,3)
    displacement("paging-original-start-wrong-startup-pointer",symbols["paging_arguments_site"]+3,64)
    patch("paging-original-start-status-truncated-to-u32",symbols["paging_call_return"],b"\x90")
    bits = parsed["bits"]
    phoff = struct.unpack_from("<Q" if bits == 64 else "<I",raw,32 if bits == 64 else 28)[0]
    stride,count = struct.unpack_from("<HH",raw,54 if bits == 64 else 42)
    for flags,replacement,label in (
        (5,7,"paging-readonly-load-made-writable"),
        (6,4,"paging-mutable-load-made-readonly"),
    ):
        candidates = []
        for index in range(count):
            first = phoff+index*stride
            kind = struct.unpack_from("<I",raw,first)[0]
            field = first+(4 if bits == 64 else 24)
            value = struct.unpack_from("<I",raw,field)[0]
            if kind == 1 and value == flags:
                candidates.append(field)
        assert len(candidates) == 1, ("unique original load permissions",flags)
        offset_patch(label,candidates[0],struct.pack("<I",replacement),
            elf_program_header_flags=True,original_flags=flags,mutated_flags=replacement)
    assert len({row["label"] for row in results}) == len(results) == 50
    assert set(PAIRED_LABELS) <= {row["label"] for row in results}
    return results


def run(linked, image, output):
    linked,image,output = (Path(path).resolve() for path in (linked,image,output))
    assert not output.exists(), "fresh controls report required"
    forbidden = {
        "subprocess.Popen","ctypes.dlopen","ctypes.dlsym","ctypes.call_function",
        "os.system","os.posix_spawn","os.fork","os.forkpty","os.spawn",
        "os.exec","os.startfile","os.startfile/2","pty.spawn",
    }
    def deny(event, args):
        if event in forbidden or event.startswith(("os.spawn","os.exec")):
            raise AssertionError("ELF controls forbid subject or process execution: "+event)
    sys.addaudithook(deny)
    sources = [Path(__file__).resolve(),Path(binding.__file__).resolve(),Path(retained_controls.__file__).resolve()]
    source_raw = [(path,path.read_bytes()) for path in sources]
    raw = [linked.read_bytes(),image.read_bytes()]
    baseline = binding.binding(linked,image)
    symbols = baseline["physical_binding"]["symbols"]
    inventory = [mutations(body,symbols) for body in raw]
    assert [row["label"] for row in inventory[0]] == [row["label"] for row in inventory[1]]
    reports = []
    def apply(body, row):
        candidate = bytearray(body)
        offset = row["file_offset"]
        before,replacement = bytes.fromhex(row["original_hex"]),bytes.fromhex(row["replacement_hex"])
        assert len(before) == len(replacement) and candidate[offset:offset+len(before)] == before
        candidate[offset:offset+len(replacement)] = replacement
        assert len(candidate) == len(body) and candidate != body
        return bytes(candidate)
    def reject(pair):
        try:
            binding.binding(*pair)
        except AssertionError as error:
            return str(error)
        raise AssertionError("incorrect final ELF mutation was accepted")
    with tempfile.TemporaryDirectory(prefix="paging-config-elf-controls-") as directory:
        scratch = Path(directory)
        for index,(path,body) in enumerate(zip((linked,image),raw,strict=True)):
            for mutation in inventory[index]:
                changed = apply(body,mutation)
                candidate = scratch/("linked.elf" if index == 0 else "image32.elf")
                candidate.write_bytes(changed)
                pair = [linked,image]
                pair[index] = candidate
                reason = reject(pair)
                reports.append(dict(mode="one-image",image_bits=64 if index == 0 else 32,
                    mutation=mutation,mutated_image_bytes=len(changed),mutated_image_sha256=digest(changed),
                    status="REFUSED",reason=reason))
        # Equal semantic changes in both encodings cannot be refused merely
        # because the ELF64 and ELF32 copies differ from one another.
        for label in PAIRED_LABELS:
            selected = [next(row for row in rows if row["label"] == label) for rows in inventory]
            changed = [apply(body,row) for body,row in zip(raw,selected,strict=True)]
            pair = [scratch/"paired-linked.elf",scratch/"paired-image32.elf"]
            for path,body in zip(pair,changed,strict=True):
                path.write_bytes(body)
            reason = reject(pair)
            reports.append(dict(mode="matching-two-images",label=label,
                mutations=[dict(image_bits=64 if index == 0 else 32,**row) for index,row in enumerate(selected)],
                mutated_images=[dict(image_bits=64 if index == 0 else 32,bytes=len(body),sha256=digest(body))
                    for index,body in enumerate(changed)],status="REFUSED",reason=reason,
                cross_image_mismatch_not_used_as_sole_control=True))
        assert binding.binding(linked,image) == baseline
    assert all(path.read_bytes() == body for path,body in source_raw), "control source changed during run"
    assert linked.read_bytes() == raw[0] and image.read_bytes() == raw[1]
    assert len(reports) == 114 and len(PAIRED_LABELS) == 14
    result = dict(schema=SCHEMA,status="PASS",baseline=baseline,
        source_files=[file_identity(path,body) for path,body in source_raw],
        original_images=[file_identity(linked,raw[0]),file_identity(image,raw[1])],
        mutation_records=reports,controls_rejected=len(reports),single_image_controls=100,
        matching_two_image_controls=14,retained_mutation_classes=22,paging_mutation_classes=28,
        original_images_unchanged=True,temporary_mutations_removed=True,
        all_mutations_reconstructible_from_original_image_and_exact_byte_patch=True,
        source_derivation_full_function_inverse=True,actual_images_never_normalized_for_validation=True,
        compiler_invocations=0,native_subject_calls=0,guest_boots=0,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linked",type=Path,required=True)
    parser.add_argument("--image",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    report = run(args.linked,args.image,args.output)
    print(json.dumps({name:report[name] for name in ("schema","status","controls_rejected",
        "single_image_controls","matching_two_image_controls","compiler_invocations",
        "native_subject_calls","guest_boots")},sort_keys=True))


if __name__ == "__main__":
    main()
