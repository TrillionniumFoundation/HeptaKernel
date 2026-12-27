#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate explicit-scratch PMM caller candidates with an exact parent inverse."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = "native_disk_init_pmm_pages_linux_bitmap_v2"
PARENTS = (
    ("disk_init_arena_pmm", "f57744d6e5dc664fe5813dcb82618da8ed000d820531468aa3872ee8ff375526",
     "pmm_count_call", "pmm_copy", "work", 4384, 8512, 12288),
    ("disk_init_user_memory_claim", "5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7",
     "um_call", "um_copy", "work", 288, 8768, 12288),
    ("disk_init_anon_coordinator", "d093be67087e2a7c25a88b3669de11d2ca306ea4f597cfeb4952adbfa20c8504",
     "ac_pmm", "ac_copy", "context", 512, 768, 40960),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def copy_helper(name, copy, first, second):
    return f'''fn {name}(work:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(work:mutbuf)
  source_offset:usize = const() {{"value":{first}}}
  target_offset:usize = const() {{"value":{second}}}
  extent:usize = const() {{"value":24}}
  source:readbuf = borrow.read_range(work,source_offset,extent)
  target:mutbuf = borrow.mut_range(work,target_offset,extent)
  result:u64 = call(source,target) {{"function":"{copy}"}}
  _ = loan.end(target)
  _ = loan.end(source)
  ret(result)
end
'''


def generate(spec):
    name, digest, caller, copier, parameter, old_reply, scratch, capacity = spec
    parent = ROOT / "src" / (name + ".hepta")
    raw = parent.read_bytes()
    assert sha(raw) == digest, "Parent source differs: " + name
    source = raw.decode()
    assert 0 <= old_reply < old_reply + 24 <= scratch < scratch + 64 <= capacity
    before = source
    changes = []
    def replace(old, new):
        nonlocal source
        assert source.count(old) == 1, (name, old)
        source = source.replace(old, new)
        changes.append((old, new))
    old_import = "import native_disk_init_pmm_pages(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)"
    replace(old_import, old_import.replace("native_disk_init_pmm_pages", PROVIDER))
    replace('{"function":"native_disk_init_pmm_pages"}', '{"function":"' + PROVIDER + '"}')
    replace(f"fn {caller}({parameter}:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start({parameter}:mutbuf)\n",
            f"fn {caller}({parameter}:mutbuf) -> (u32) effects(read,write,trap) entry(start)\nblock start({parameter}:mutbuf)\n"
            f'  adapter_seed_result:u64 = call({parameter}) {{"function":"{caller}_adapter_seed"}}\n')
    replace(f'  {caller}__v4:usize = const() {{"value":{old_reply}}}\n',
            f'  {caller}__v4:usize = const() {{"value":{scratch}}}\n')
    replace(f'  {caller}__v5:usize = const() {{"value":24}}\n',
            f'  {caller}__v5:usize = const() {{"value":64}}\n')
    replace(f"  ret({caller}__v10)\n",
            f'  adapter_publish_result:u64 = call({parameter}) {{"function":"{caller}_adapter_publish"}}\n'
            f"  ret({caller}__v10)\n")
    additions = (copy_helper(caller + "_adapter_seed", copier, old_reply, scratch)
                 + copy_helper(caller + "_adapter_publish", copier, scratch, old_reply))
    source += additions
    inverse = source[:-len(additions)]
    for old, new in reversed(changes):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old)
    assert inverse == before
    output = ROOT / "src" / (name + "_linux_bitmap_v2.hepta")
    contract = dict(parent=str(parent.relative_to(ROOT)), parent_sha256=digest,
                    source=str(output.relative_to(ROOT)), source_sha256=sha(source.encode()),
                    provider=PROVIDER, parent_call=caller, root_capacity=capacity,
                    old_reply=[old_reply, 24], adapter_io=[scratch, 64],
                    preserved_io_gap=[scratch+24, 8], translated_request=[scratch+32, 32],
                    private_scratch_seeded_from_old_reply=True,
                    early_invoke_refusal_preserves_old_reply=True,
                    exact_parent_inverse=True, replacements=len(changes), appended_copy_helpers=2)
    return output, source.encode(), contract


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    contracts = []
    for spec in PARENTS:
        path, raw, contract = generate(spec)
        if args.check:
            assert path.read_bytes() == raw
        else:
            path.write_bytes(raw)
        contracts.append(contract)
    target = ROOT / "compatibility/disk-init-bitmap-pmm-callers-v2.json"
    body = dict(schema="heptakernel.disk-init-bitmap-pmm-callers.v2", callers=contracts,
                default_runtime_installed=False, full_linux_acceptance="HOLD")
    encoded = (json.dumps(body, sort_keys=True, indent=2) + "\n").encode()
    if args.check:
        assert target.read_bytes() == encoded
    else:
        target.write_bytes(encoded)
    print(json.dumps(dict(status="PASS", exact_parent_inverses=3, source_candidates=3,
                         subject_calls=0, default_runtime_installed=False)))


if __name__ == "__main__":
    main()
