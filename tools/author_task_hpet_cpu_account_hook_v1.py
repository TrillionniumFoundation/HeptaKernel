#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the owned HPET-sample to CPU/accounting phase hook."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import author_task_cpu_clock_account_v1 as provider

SOURCE = "src/task_hpet_cpu_account_hook_v1.hepta"
ABI = "compatibility/task-hpet-cpu-account-hook-v1-abi.json"
EXPORT = "native_task_hpet_cpu_account_hook_v1"
PROVIDER = provider.EXPORTS[0]
STATE_BYTES = 2064
PACKET = 1944


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Code(provider.cpu.Code):
    def read(self, root, word):
        at = self.const(word * 8, "usize")
        return self.value("u64", f'call({root},{at}) {{"function":"hca_read"}}')

    def store(self, root, word, value):
        at = self.const(word * 8, "usize")
        self.value("u32", f'call({root},{at},{value}) {{"function":"hca_write"}}')


def generated():
    provider.check(ROOT)
    c = Code(EXPORT, "sample:readbuf,control:readbuf,state:mutbuf", "u64", "read,write,trap")
    provider.cpu.shape(c, (("sample", 64), ("control", 16), ("state", STATE_BYTES)),
                       "control_check(sample,control,state)")
    c.block("control_check", "check_sample:readbuf,check_control:readbuf,check_state:mutbuf")
    version = c.read("check_control", 0)
    valid = c.eq(version, c.const(1))
    c.line(f"branch {valid} packet(check_sample,check_control,check_state) bad_control()")
    c.block("packet", "packet_sample:readbuf,packet_control:readbuf,packet_state:mutbuf")
    destination = provider.borrow(c, "packet_state", PACKET, 64, True)
    c.value("u32", f'call(packet_sample,{destination}) {{"function":"hca_copy"}}')
    provider.end(c, destination)
    public = provider.borrow(c, "packet_state", 64, 456)
    values = [c.const(1)] + [c.read(public, word) for word in (2, 3, 4)]
    phase = c.read("packet_control", 1)
    values += [phase, c.const(0), c.read(public, 20)]
    provider.end(c, public)
    for word, value in enumerate(values, (PACKET + 64) // 8):
        c.store("packet_state", word, value)
    domain = provider.borrow(c, "packet_state", 0, 64)
    packet = provider.borrow(c, "packet_state", PACKET, 120)
    workspace = provider.borrow(c, "packet_state", 64, 1880, True)
    status = c.value("u64", f'call({domain},{packet},{workspace}) {{"function":"{PROVIDER}"}}')
    provider.end(c, workspace)
    provider.end(c, packet)
    provider.end(c, domain)
    c.line(f"ret({status})")
    c.retcode("bad_shape", 1)
    c.retcode("bad_control", 2)
    copied = provider.accounting.HELPERS[provider.accounting.HELPERS.index("fn ao_copy("):].replace("ao_copy", "hca_copy")
    scalars = provider.cpu.HELPERS[provider.cpu.HELPERS.index("fn cpu_read("):].replace("cpu_read", "hca_read").replace("cpu_write", "hca_write")
    source = ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n"
              f"exports({EXPORT})\n"
              f"import {PROVIDER}(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
              + c.finish() + copied + scalars).encode("ascii")
    contract = dict(
        schema="heptakernel.task-hpet-cpu-account-hook-abi.v1", source=SOURCE,
        source_sha256=sha(source), export=EXPORT, provider=PROVIDER,
        parameters=["readbuf", "readbuf", "mutbuf"], root_bytes=[64, 16, STATE_BYTES],
        result="u64", effects=["read", "write", "trap"], register_words=6,
        state=dict(immutable_domain=[0, 64], original_transaction_workspace=[64, 1944],
                   public_cpu=[64, 192], public_accounting=[192, 520], private_packet=[1944, 2064]),
        control=["version1", "requested_phase"],
        packet_identity_and_revisions="read from the exclusively held public CPU/accounting owners",
        status=dict(invalid_shape=1, invalid_control_version=2, provider_status_forwarded_full_u64=True),
        failure=dict(local_admission_preserves_entire_state=True,
                     provider_refusal_preserves_public_domain_cpu_accounting=True,
                     private_scratch_and_packet_may_change=True),
        ownership=dict(exclusive_single_caller=True, resident_roots=True, disjoint_roots=True,
                       raw_pointer_authentication=False, concurrent_atomic_publication=False),
        qualifications=dict(ordinary_hook=True, privileged_sampling_in_caller=True,
                            phase_authority_in_caller=True, default_runtime_adopted=False,
                            full_linux_acceptance="HOLD"),
        provider_source_sha256=sha((ROOT / provider.SOURCE).read_bytes()),
    )
    return source, (json.dumps(contract, indent=2, sort_keys=True) + "\n").encode()


def check():
    source, abi = generated()
    assert (ROOT / SOURCE).read_bytes() == source
    assert (ROOT / ABI).read_bytes() == abi
    return dict(source=SOURCE, source_sha256=sha(source), abi_sha256=sha(abi))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.check:
        for name, raw in zip((SOURCE, ABI), generated(), strict=True):
            with (ROOT / name).open("xb") as stream:
                stream.write(raw)
    print(json.dumps(dict(status="SOURCE_CHECK_PASS", native_calls=0, **check()), sort_keys=True))


if __name__ == "__main__":
    main()
