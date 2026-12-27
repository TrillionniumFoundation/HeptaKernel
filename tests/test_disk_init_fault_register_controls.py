#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject GPR corruption on both sides of the IST1 capture boundary."""
import argparse
import itertools
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_guest_disk_init_boot_observe as guest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qemu", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    kernel, _, s = guest.checked_symbols(args.build.resolve())
    case = guest.REGISTER_FAULT
    values = guest.fault_gprs(case)
    guest.require(guest.fault_gate(s) and len(set(values.values())) == 15 and
                  all(word >> 63 == 1 for word in values.values()) and
                  set(values) == set(guest.FAULT_SLOTS), "expected 15 distinct high-bit GPRs")

    class Controls(unittest.TestCase):
        def test_registers(self):
            for board in ("pc", "q35"):
                folder = output / f"{board}-{case}"
                row = guest.strict_json((folder / "result.json").read_bytes())
                guest.replay(row, args.qemu.resolve(strict=True), kernel, s, output, board, case)
                # Replay already tied the bootflow offset to the physical
                # page using the terminal monitor samples.
                (page,) = [r["RAX"] + 0xc01000 for r in row["boundaries"]
                           if r["RIP"] == s["bootflow_offset_return"]]
                trace = (folder / "trace.log").read_text()
                self.assertEqual(guest.check_trace(trace, s, case, stack_page=page, board=board),
                                 row["boundaries"])
                blocks = list(guest.TRACE.finditer(trace))
                points = [r["RIP"] for _, r in guest.trap_trace(s, case) + guest.stop_trace(s, case)[:2]]
                self.assertEqual(len(set(points)), 3 if guest.DIRECT_TRAPS in s else 4)
                for point in points:
                    (index,) = [i for i, m in enumerate(blocks) if int(m[3], 16) == point]
                    left, right = blocks[index].end(), blocks[index + 1].start()
                    for reg, word in values.items():
                        with self.subTest(board=board, pc=hex(point), register=reg):
                            (match,) = re.finditer(r"\b" + reg + r"\s*=([0-9a-f]+)", trace[left:right], re.I)
                            self.assertEqual(int(match[1], 16), word)
                            altered = trace[:left + match.start(1)] + f"{word ^ (1 << 63):016x}"
                            altered += trace[left + match.end(1):]
                            with self.assertRaisesRegex(ValueError, f"boundary {index} {reg} differs"):
                                guest.check_trace(altered, s, case, stack_page=page, board=board)
                # The journal has already passed the full replay above. Swap
                # slots in both copies so equality alone cannot catch it.
                tx = guest.bound_journal((folder / "qmp.jsonl").read_bytes(),
                                         (folder / "qmp-wire.jsonl").read_bytes(),
                                         row["started_ns"], row["finished_ns"])["transactions"]

                def words(command):
                    (item,) = [item for item in tx
                               if item["request"].get("arguments", {}).get("command-line") == command]
                    return guest.physical_words(command, item["response"])

                frame = words(f"xp /22gx 0x{s['fault_top'] - 176:x}")
                record = words(f"xp /32gx 0x{s['fault_record']:x}")
                guest.check_fault_record(s, frame, record, case)
                for i, j in itertools.combinations(range(15), 2):
                    with self.subTest(board=board, swapped=(i, j)):
                        altered = frame.copy()
                        altered[i], altered[j] = frame[j], frame[i]
                        with self.assertRaisesRegex(ValueError, "corrupted GPRs"):
                            guest.check_fault_record(s, altered, altered + record[22:], case)

    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    if not result.wasSuccessful():
        raise SystemExit(1)
    changes = 90 if guest.DIRECT_TRAPS in s else 120
    print(f"{changes} altered register observations and 210 paired frame swaps refused")


if __name__ == "__main__":
    main()
