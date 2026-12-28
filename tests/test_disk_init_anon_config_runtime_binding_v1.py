#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject wrong production configuration pointers, state and guards in real ELF files."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime binding controls require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_anon_config_binding_v1 as binding

SCHEMA = "heptakernel.production-anon-config-runtime-binding-controls.v1"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_identity(path, raw):
    return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=digest(raw))


def file_offset(parsed, address, size):
    owners = [s for s in parsed["segments"] if s["type"] == 1
        and s["physical"] <= address < address + size <= s["physical"] + s["file_bytes"]]
    assert len(owners) == 1
    return owners[0]["offset"] + address - owners[0]["physical"]


def mutations(raw, symbols):
    parsed = binding.original.elf(raw)
    results = []
    def patch(label, address, replacement):
        at = file_offset(parsed,address,len(replacement))
        before = raw[at:at+len(replacement)]
        assert len(before) == len(replacement) and before != replacement
        results.append(dict(label=label,file_offset=at,address=address,
            original_hex=before.hex(),replacement_hex=replacement.hex()))
    def wrong_word(label, address, value):
        patch(label,address,struct.pack("<Q",value))
    def wrong_dword(label, address, value):
        patch(label,address,struct.pack("<I",value))
    def shifted_rip(label, address, delta):
        at=file_offset(parsed,address,4)
        old=struct.unpack_from("<i",raw,at)[0]
        patch(label,address,struct.pack("<i",old+delta))
    system=symbols["system_context"]
    request=symbols["anon_config_request"]
    site=symbols["anon_config_arguments_site"]
    patch("nonempty-header-first-byte",system,b"H")
    patch("nonempty-header-last-byte",system+255,b"\x01")
    patch("changed-complete-context-tail",system+122879,b"\x81")
    wrong_word("changed-preserved-paging-header",system+53248,4)
    patch("changed-existing-namespace",system+65616,b"z")
    wrong_word("request-wrong-actual-system-pointer",request,system+4096)
    wrong_word("request-wrong-actual-page-table-pointer",request+8,symbols["pml4"]+4096)
    wrong_word("request-wrong-actual-image-end",request+16,symbols["__kernel_end"]-4096)
    wrong_word("request-wrong-version",request+24,2)
    wrong_word("nonzero-image-phase",symbols["runtime_state"]+16,8)
    shifted_rip("wrong-state-argument-pointer",site+3,4096)
    wrong_dword("wrong-state-argument-length",site+8,65599)
    shifted_rip("wrong-phase-subview-pointer",site+15,8)
    wrong_dword("wrong-phase-argument-length",site+20,4)
    shifted_rip("wrong-request-argument-pointer",site+27,8)
    wrong_dword("wrong-request-argument-length",site+33,24)
    shifted_rip("wrong-configuration-call-target",symbols["anon_config_call_site"]+1,1)
    patch("configuration-status-truncated-to-u32",symbols["anon_config_call_return"],b"\x90")
    patch("configuration-refusal-condition-reversed",symbols["anon_config_call_return"]+4,b"\x84")
    patch("loader-status-truncated-to-u32",symbols["loader_alias_retire_call_return"],b"\x90")
    patch("original-anon-start-status-truncated-to-u32",symbols["anon_init_call_return"],b"\x90")
    bridge=symbols["bridge_call_site"]
    wrong_dword("wrong-original-frame-context-length",bridge-4,122879)
    assert len({r["label"] for r in results})==len(results)==22
    return results


def run(linked, image, output):
    linked,image,output=Path(linked).resolve(),Path(image).resolve(),Path(output).resolve()
    assert not output.exists()
    # All compilation and execution belongs to the prior build, never this checker.
    def deny(event,args):
        if event in ("subprocess.Popen","ctypes.dlopen","os.system","os.posix_spawn"):
            raise AssertionError("ELF binding controls forbid subject execution: "+event)
    sys.addaudithook(deny)
    raw=[linked.read_bytes(),image.read_bytes()]
    baseline=binding.binding(linked,image)
    symbols=binding.original.physical_binding(linked)["symbols"]
    reports=[]
    with tempfile.TemporaryDirectory(prefix="anon-config-elf-controls-") as scratch:
        scratch=Path(scratch)
        for index,(path,body) in enumerate(zip((linked,image),raw,strict=True)):
            for mutation in mutations(body,symbols):
                mutated=bytearray(body)
                at=mutation["file_offset"];replacement=bytes.fromhex(mutation["replacement_hex"])
                mutated[at:at+len(replacement)]=replacement
                candidate=scratch/("linked.elf" if index==0 else "image32.elf")
                candidate.write_bytes(mutated)
                pair=[linked,image];pair[index]=candidate
                refused=False
                try:
                    binding.binding(*pair)
                except AssertionError as error:
                    refused=True;reason=str(error)
                assert refused,("incorrect ELF accepted",index,mutation["label"])
                reports.append(dict(image_bits=64 if index==0 else 32,**mutation,
                    mutated_image_bytes=len(mutated),mutated_image_sha256=digest(mutated),
                    status="REFUSED",reason=reason))
        assert binding.binding(linked,image)==baseline
    assert linked.read_bytes()==raw[0] and image.read_bytes()==raw[1]
    result=dict(schema=SCHEMA,status="PASS",baseline=baseline,
        source_files=[file_identity(Path(__file__),Path(__file__).read_bytes()),
            file_identity(Path(binding.__file__),Path(binding.__file__).read_bytes())],
        original_images=[file_identity(linked,raw[0]),file_identity(image,raw[1])],
        mutation_records=reports,mutated_images_rejected=len(reports),
        original_images_unchanged=True,temporary_mutations_removed=True,
        all_mutations_reconstructible_from_original_image_and_exact_byte_patch=True,
        compiler_invocations=0,native_subject_calls=0,guest_boots=0,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    assert len(reports)==44
    output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linked",type=Path,required=True)
    parser.add_argument("--image",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    result=run(args.linked,args.image,args.output)
    print(json.dumps({k:result[k] for k in ("schema","status","mutated_images_rejected",
        "compiler_invocations","native_subject_calls","guest_boots")},sort_keys=True))


if __name__=="__main__":
    main()
