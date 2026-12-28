#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject real cold memory-commit ELF mutations and retain applicable 103 controls."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory commit ELF controls require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_memory_commit_binding_v1 as binding
import test_disk_init_paging_config_runtime_binding_v1 as previous_controls
import test_disk_init_anon_config_runtime_binding_v1 as retained_controls
SCHEMA="heptakernel.production-memory-commit-runtime-binding-controls.v1"
PREVIOUS_CONTROLS_SHA256="8cad10c91b1448dca2c5406555fae36ecdfe22899bc50012e0b62a58cbb94519"
RETAINED_CONTROLS_SHA256="824c7587142d45f5381c04fc6a7b34708c7d23b86a24fe3270ba9f858aa7b654"
RETAINED_PAIRED_LABELS=tuple(x for x in previous_controls.PAIRED_LABELS if x!="memory-phase-published-as-three")
MEMORY_PAIRED_LABELS=(
 "memory-call-back-to-admit","memory-status-truncated-to-u32","memory-low-length-short",
 "memory-extra-base-shifted","memory-startup-pointer-shifted","memory-startup-length-short",
 "memory-captured-rsp-destination-shifted","memory-refusal-branch-enters-next-stage",
 "memory-phase-initial-two","memory-count-initial-one","memory-status-initial-one",
 "memory-startup-gap-nonzero","memory-startup-zero-fill-replaced-with-file-data")
PAIRED_LABELS=RETAINED_PAIRED_LABELS+MEMORY_PAIRED_LABELS

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def file_identity(path,raw):
    return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=digest(raw))

def source_derivation():
    previous=Path(previous_controls.__file__).read_bytes()
    original=Path(retained_controls.__file__).read_bytes()
    current=Path(__file__).read_bytes()
    assert digest(previous)==PREVIOUS_CONTROLS_SHA256
    assert digest(original)==RETAINED_CONTROLS_SHA256
    def function(raw,name):
        source=raw.decode()
        nodes=[x for x in ast.parse(source).body if isinstance(x,ast.FunctionDef) and x.name==name]
        assert len(nodes)==1
        return ast.get_source_segment(source,nodes[0])
    before=function(previous,"mutations")
    after=function(current,"retained_mutations")
    forward=before
    for a,b,n in RETAINED_DERIVATION:
        assert a and b and a!=b and forward.count(a)==n
        forward=forward.replace(a,b)
    assert forward==after
    inverse=after
    for a,b,n in reversed(RETAINED_DERIVATION):
        assert inverse.count(b)==n
        inverse=inverse.replace(b,a)
    assert inverse==before
    assert len(RETAINED_PAIRED_LABELS)==13 and len(MEMORY_PAIRED_LABELS)==13
    assert len(PAIRED_LABELS)==len(set(PAIRED_LABELS))==26
    assert previous_controls.binding is binding.paging
    assert retained_mutations.__globals__["retained_controls"] is retained_controls
    assert retained_mutations.__globals__["binding"] is binding
    return dict(status="SOURCE_DERIVATION_PASS",schema=SCHEMA,
        previous_controls_sha256=PREVIOUS_CONTROLS_SHA256,
        retained_anon_controls_sha256=RETAINED_CONTROLS_SHA256,
        complete_retained_mutation_function_inverse=True,
        explicit_replacements=len(RETAINED_DERIVATION),
        removed_control="memory-phase-published-as-three",
        removed_reason="the assembly phase-2 instruction no longer exists in this profile",
        retained_anon_classes=22,retained_paging_classes=27,new_memory_classes=26,
        paired_controls=26,expected_total_controls=176,
        binding_source_derivation=binding.source_derivation())

RETAINED_DERIVATION = [
  [
    "def mutations(",
    "def retained_mutations(",
    1
  ],
  [
    "\"\"\"Retain all 22 old controls and add 28 cold-paging machine mutations.\"\"\"",
    "\"\"\"Retain all 22 anon and 27 still-applicable cold-paging mutations.\"\"\"",
    1
  ],
  [
    "    dword(\"memory-phase-published-as-three\",symbols[\"memory_start_arguments_site\"]-4,3)\n    displacement(\"paging-original-start-wrong-startup-pointer\",symbols[\"paging_arguments_site\"]+3,64)\n",
    "    displacement(\"paging-original-start-wrong-startup-pointer\",symbols[\"paging_arguments_site\"]+3,64)\n",
    1
  ],
  [
    "len(results) == 50",
    "len(results) == 49",
    1
  ],
  [
    "set(PAIRED_LABELS)",
    "set(RETAINED_PAIRED_LABELS)",
    1
  ]
]

def retained_mutations(raw, symbols):
    """Retain all 22 anon and 27 still-applicable cold-paging mutations."""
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
    assert len({row["label"] for row in results}) == len(results) == 49
    assert set(RETAINED_PAIRED_LABELS) <= {row["label"] for row in results}
    return results


def mutations(raw,symbols):
    results=retained_mutations(raw,symbols)
    parsed=binding.elf(raw)
    def offset_patch(label,at,replacement,**extra):
        before=raw[at:at+len(replacement)]
        assert at>=0 and len(before)==len(replacement) and before!=replacement
        results.append(dict(label=label,file_offset=at,original_hex=before.hex(),
            replacement_hex=replacement.hex(),**extra))
    def patch(label,address,replacement):
        offset_patch(label,retained_controls.file_offset(parsed,address,len(replacement)),replacement,address=address)
    def word(label,address,value):
        patch(label,address,struct.pack("<Q",value))
    def dword(label,address,value):
        patch(label,address,struct.pack("<I",value))
    def displacement(label,address,delta):
        at=retained_controls.file_offset(parsed,address,4)
        value=struct.unpack_from("<i",raw,at)[0]
        patch(label,address,struct.pack("<i",value+delta))
    site=symbols["memory_arguments_site"]
    capture=symbols["memory_rsp_capture_site"]
    call=symbols["memory_call_site"]
    returned=symbols["memory_call_return"]
    startup=symbols["boot_request"]
    patch("memory-low-root-not-cleared",site,b"\x90\x90")
    dword("memory-low-length-short",site+3,1048575)
    displacement("memory-extra-base-shifted",site+10,4096)
    dword("memory-extra-limit-shifted",site+15,0x5de000)
    patch("memory-extra-length-subtraction-removed",site+19,b"\x90")
    displacement("memory-startup-pointer-shifted",site+25,8)
    dword("memory-startup-length-short",site+31,184232)
    displacement("memory-captured-rsp-destination-shifted",capture+3,8)
    patch("memory-captured-register-changed",capture+2,b"\x2d")
    patch("memory-call-back-to-admit",call+1,
        struct.pack("<i",symbols[binding.native.EXPORTS["memory_admit"]]-returned))
    displacement("memory-call-target-middle-of-entry",call+1,1)
    patch("memory-direct-call-removed",call,b"\x90")
    patch("memory-status-truncated-to-u32",returned,b"\x90")
    patch("memory-refusal-condition-reversed",returned+4,b"\x84")
    displacement("memory-refusal-branch-wrong-target",returned+5,1)
    patch("memory-refusal-branch-enters-next-stage",returned+5,
        struct.pack("<i",symbols["memory_start_arguments_site"]-(returned+9)))
    word("memory-phase-initial-two",startup+48,2)
    word("memory-count-initial-one",startup+160,1)
    word("memory-status-initial-one",startup+168,1)
    word("memory-captured-rsp-initial-nonzero",startup+264,symbols["boot_top"])
    patch("memory-runtime-magic-changed",startup+32,b"X")
    word("memory-request-image-end-shifted",startup+24,symbols["__kernel_end"]-4096)
    word("memory-request-image-start-shifted",startup+16,symbols["__kernel_start"]+4096)
    patch("memory-startup-gap-nonzero",startup+56,b"\x01")
    patch("memory-startup-alignment-gap-nonzero",startup+600,b"\x01")
    # Extending the actual writable PT_LOAD into existing nonzero file bytes
    # must not be mistaken for the original loader-required zero-fill.
    bits=parsed["bits"]
    phoff=struct.unpack_from("<Q" if bits==64 else "<I",raw,32 if bits==64 else 28)[0]
    stride,count=struct.unpack_from("<HH",raw,54 if bits==64 else 42)
    fields=[]
    for i in range(count):
        at=phoff+i*stride
        kind=struct.unpack_from("<I",raw,at)[0]
        flags=struct.unpack_from("<I",raw,at+(4 if bits==64 else 24))[0]
        if kind==1 and flags==6:
            fields.append(at+(32 if bits==64 else 16))
    assert len(fields)==1
    rw=[s for s in parsed["segments"] if s["type"]==1 and s["flags"]==6]
    assert len(rw)==1
    segment=rw[0]
    file_end=segment["offset"]+segment["file_bytes"]
    zero_start=segment["physical"]+segment["file_bytes"]
    available=min(len(raw)-file_end,startup+184240-zero_start,65536)
    assert available>0
    nonzero=next((i for i in range(available) if raw[file_end+i]),None)
    assert nonzero is not None
    expanded=segment["file_bytes"]+nonzero+1
    assert expanded<=segment["memory_bytes"]
    offset_patch("memory-startup-zero-fill-replaced-with-file-data",fields[0],
        struct.pack("<Q" if bits==64 else "<I",expanded),
        original_file_bytes=segment["file_bytes"],mutated_file_bytes=expanded,
        first_nonzero_address=zero_start+nonzero,elf_program_header_file_size=True)
    assert len(results)==len({r["label"] for r in results})==75
    assert set(PAIRED_LABELS)<={r["label"] for r in results}
    return results



def run(linked,image,output):
    linked,image,output=(Path(path).resolve() for path in (linked,image,output))
    assert not output.exists(),"fresh controls report required"
    forbidden={"subprocess.Popen","ctypes.dlopen","ctypes.dlsym","ctypes.call_function",
        "os.system","os.posix_spawn","os.fork","os.forkpty","os.spawn","os.exec",
        "os.startfile","os.startfile/2","pty.spawn","socket.__new__","socket.connect",
        "socket.bind","socket.getaddrinfo"}
    def deny(event,args):
        if event in forbidden or event.startswith(("os.spawn","os.exec")):
            raise AssertionError("ELF controls forbid subject/process/network execution: "+event)
    sys.addaudithook(deny)
    paths=[Path(__file__).resolve(),Path(binding.__file__).resolve(),
        Path(previous_controls.__file__).resolve(),Path(retained_controls.__file__).resolve(),
        Path(binding.paging.__file__).resolve(),Path(binding.author.__file__).resolve()]
    sources=[(p,p.read_bytes()) for p in paths]
    derivation=source_derivation()
    raw=[linked.read_bytes(),image.read_bytes()]
    baseline=binding.binding(linked,image)
    symbols=baseline["physical_binding"]["symbols"]
    inventory=[mutations(data,symbols) for data in raw]
    assert [r["label"] for r in inventory[0]]==[r["label"] for r in inventory[1]]
    reports=[]
    def apply(body,row):
        candidate=bytearray(body)
        at=row["file_offset"]
        before,replacement=bytes.fromhex(row["original_hex"]),bytes.fromhex(row["replacement_hex"])
        assert len(before)==len(replacement) and candidate[at:at+len(before)]==before
        candidate[at:at+len(before)]=replacement
        assert len(candidate)==len(body) and candidate!=body
        return bytes(candidate)
    def reject(pair):
        try: binding.binding(*pair)
        except AssertionError as error: return str(error)
        raise AssertionError("incorrect final ELF mutation was accepted")
    with tempfile.TemporaryDirectory(prefix="memory-commit-elf-controls-") as dirname:
        scratch=Path(dirname)
        for index,(path,body) in enumerate(zip((linked,image),raw,strict=True)):
            for row in inventory[index]:
                changed=apply(body,row)
                candidate=scratch/("linked.elf" if index==0 else "image32.elf")
                candidate.write_bytes(changed)
                pair=[linked,image];pair[index]=candidate
                reason=reject(pair)
                reports.append(dict(mode="one-image",image_bits=64 if index==0 else 32,
                    mutation=row,mutated_image_bytes=len(changed),mutated_image_sha256=digest(changed),
                    status="REFUSED",reason=reason))
        for label in PAIRED_LABELS:
            selected=[next(r for r in rows if r["label"]==label) for rows in inventory]
            changed=[apply(body,row) for body,row in zip(raw,selected,strict=True)]
            pair=[scratch/"paired-linked.elf",scratch/"paired-image32.elf"]
            for path,body in zip(pair,changed,strict=True): path.write_bytes(body)
            reason=reject(pair)
            reports.append(dict(mode="matching-two-images",label=label,
                mutations=[dict(image_bits=64 if i==0 else 32,**row) for i,row in enumerate(selected)],
                mutated_images=[dict(image_bits=64 if i==0 else 32,bytes=len(body),sha256=digest(body))
                    for i,body in enumerate(changed)],status="REFUSED",reason=reason,
                cross_image_mismatch_not_used_as_sole_control=True))
        assert binding.binding(linked,image)==baseline
    assert all(p.read_bytes()==body for p,body in sources)
    assert linked.read_bytes()==raw[0] and image.read_bytes()==raw[1]
    assert source_derivation()==derivation
    assert len(reports)==176 and len(PAIRED_LABELS)==26
    result=dict(schema=SCHEMA,status="PASS",baseline=baseline,source_derivation=derivation,
        source_files=[file_identity(p,body) for p,body in sources],
        original_images=[file_identity(linked,raw[0]),file_identity(image,raw[1])],
        mutation_records=reports,controls_rejected=176,single_image_controls=150,
        matching_two_image_controls=26,retained_anon_classes=22,retained_paging_classes=27,
        memory_commit_mutation_classes=26,removed_obsolete_assembly_phase_control=1,
        original_images_unchanged=True,temporary_mutations_removed=True,
        all_mutations_reconstructible_from_original_image_and_exact_byte_patch=True,
        source_derivation_full_function_inverse=True,actual_images_never_normalized_for_validation=True,
        compiler_invocations=0,native_subject_calls=0,guest_boots=0,
        process_execution_refused=True,network_execution_refused=True,
        default_runtime_installed=False,full_linux_acceptance="HOLD")
    with output.open("x") as stream:stream.write(json.dumps(result,sort_keys=True,indent=2)+"\n")
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only",action="store_true")
    parser.add_argument("--linked",type=Path)
    parser.add_argument("--image",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if args.source_only:
        assert args.linked is None and args.image is None
        report=source_derivation()
        with args.output.open("x") as stream:stream.write(json.dumps(report,sort_keys=True,indent=2)+"\n")
    else:
        assert args.linked is not None and args.image is not None
        report=run(args.linked,args.image,args.output)
    print(json.dumps({k:report[k] for k in ("schema","status","controls_rejected","single_image_controls",
        "matching_two_image_controls","compiler_invocations","native_subject_calls","guest_boots") if k in report},sort_keys=True))

if __name__=="__main__":
    main()
