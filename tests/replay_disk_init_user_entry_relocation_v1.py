#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck retained runtime104/105 ELF bindings without compiling or booting.

The archive root is the unpacked CI artifact root containing entry/. Original
report paths remain untouched; only new in-memory input inventories map those
paths to restored files. All mutations are actual ELF byte-array changes passed
to the original image reader and bootcall binder.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=digest(raw))


def main():
    if not __debug__ or sys.flags.optimize:
        raise SystemExit("This review requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--archive-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source_root.resolve(strict=True)
    restored = args.archive_root.resolve(strict=True)
    output = args.output.resolve()
    assert source.is_dir() and restored.is_dir() and not output.exists()
    assert output.parent.is_dir()
    sys.path[:0] = [str(source / "tools"), str(source / "tests")]
    import build_disk_init_user_entry_runtime_v1 as builder

    binding = builder.native.bootcall
    source_identity = identity(builder.__file__)
    base_path = restored / "entry/baseline104/composition/runtime104/report.json"
    failed_path = restored / "entry/runtime105/report.json"
    original_identities = [identity(base_path), identity(failed_path)]
    base = json.loads(base_path.read_bytes())
    failed = json.loads(failed_path.read_bytes())
    assert base["status"] == "BUILT" and failed["status"] == "FAIL"
    original_root = Path(base["output"]).parents[3]
    assert Path(base["output"]) == original_root / "entry/baseline104/composition/runtime104"
    assert Path(failed["output"]) == original_root / "entry/runtime105"
    assert original_root.is_absolute()

    def mapped(path):
        original = Path(path)
        assert original.is_absolute()
        relative = original.relative_to(original_root)
        assert ".." not in relative.parts
        result = restored / relative
        assert result.resolve(strict=True) == result and result.is_file()
        return str(result)

    def mapped_inputs(original):
        result = copy.deepcopy(original)
        result["object_paths"] = [mapped(path) for path in result["object_paths"]]
        for row in result["callers"]:
            row["path"] = mapped(row["path"])
        binding.validate_inputs(result)
        return result

    before_inputs = mapped_inputs(base["inventory_extension"]["bootcall_inputs"])
    after_inputs = mapped_inputs(failed["inventory_extension"]["bootcall_inputs"])
    binding.require_extension(before_inputs, after_inputs)
    assert len(before_inputs["object_paths"]) == 104
    assert len(after_inputs["object_paths"]) == 105
    proofs, mutations, images = [], [], []
    for bits, filename in ((64, "guest.elf"), (32, "guest32.elf")):
        before_path = restored / "entry/baseline104/composition/runtime104" / filename
        after_path = restored / "entry/runtime105" / filename
        raw_before, raw_after = before_path.read_bytes(), after_path.read_bytes()
        elf_before = builder.native.image_elf(raw_before)
        elf_after = builder.native.image_elf(raw_after)
        assert elf_before["bits"] == elf_after["bits"] == bits
        before = binding.bind_image(before_inputs, elf_before)
        after = binding.bind_image(after_inputs, elf_after)
        proof = builder.retained_bootcall_aggregate(before, after)
        assert proof["status"] == "BOUND"
        assert proof["retained_callers"] == 3 and proof["retained_external_call_sites"] == 5
        metadata = []
        for name, section in elf_before["sections"].items():
            if name.startswith(".hia."):
                observed = elf_after["sections"][name]
                assert all(section[key] == observed[key]
                           for key in ("size", "type", "flags", "alignment", "data"))
                metadata.append(dict(name=name, bytes=section["size"], sha256=digest(section["data"])))
        proofs.append(dict(bits=bits, before=identity(before_path), after=identity(after_path),
            before_inventory=before["object_inventory_count"], after_inventory=after["object_inventory_count"],
            both_complete_original_bind_image_calls_passed=True, proof=proof,
            all_retained_hia_metadata_unchanged=True, retained_metadata=metadata,
            changed_caller_fields=[dict(export=next(iter(old["exports"])),
                fields=sorted(key for key in old if old[key] != new[key]))
                for old, new in zip(before["callers"], after["callers"], strict=True)]))
        images.extend([identity(before_path), identity(after_path)])
        caller = after["callers"][0]
        call = caller["relocations"][0]
        text = elf_after["sections"][".text"]
        offsets = {
            "declared-call-displacement-byte": text["offset"] + caller["text_base"] - text["address"] + call["offset"],
            "bootcall-metadata-byte": elf_after["sections"][".hia.babi"]["offset"] + 8,
        }
        for label, offset in offsets.items():
            mutated = bytearray(raw_after)
            mutated[offset] ^= 1
            rejection = None
            parsed = builder.native.image_elf(bytes(mutated))
            try:
                binding.bind_image(after_inputs, parsed)
            except AssertionError as error:
                rejection = repr(error)
            assert rejection is not None, ("real ELF corruption accepted", bits, label)
            mutations.append(dict(bits=bits, control=label, original_elf=identity(after_path),
                file_offset=offset, before_byte=raw_after[offset], after_byte=mutated[offset],
                mutated_elf_sha256=digest(mutated), actual_elf_bytes_mutated=True,
                original_bind_image_rejected=True, error=rejection))
    assert identity(builder.__file__) == source_identity
    assert [identity(base_path), identity(failed_path)] == original_identities
    for row in images:
        assert identity(row["path"]) == row
    report = dict(schema="heptakernel.runtime105-retained-bootcall-real-elf-review.v1", status="PASS",
        source_module=source_identity, script=identity(__file__), original_reports=original_identities,
        path_mapping_scope="Fresh in-memory dictionaries map the original artifact root to restored bytes; original reports unchanged.",
        original_root=str(original_root), restored_root=str(restored), proofs=proofs,
        real_elf_mutation_controls=mutations, exact_new_helper_tested=True,
        actual_full_runtime_composition_pass=False, guest_executions=0, hia_compiler_invocations=0,
        original_full_native_binding_reexecuted=False,
        expected_next_gates=["original full 101-object native binding", "complete 105-object composition",
                             "all four stack gates", "guest qualification"],
        originals_read_back_unchanged=True)
    with output.open("x") as stream:
        json.dump(report, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps(dict(status="PASS", output=str(output), bytes=output.stat().st_size,
        complete_bootcall_image_bindings=4, retention_proofs=2, actual_elf_mutations_refused=len(mutations))))


if __name__ == "__main__":
    main()
