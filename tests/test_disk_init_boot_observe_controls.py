#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative controls on an already executed boot-observation campaign."""
import argparse
import json
import re
import tarfile
import struct
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_guest_disk_init_boot_observe as guest
from build_disk_init_boot_observe import bind_transport, ARCHIVE, ARCHIVE_SHA
from disk_init_boot_observe import digest


def controls(args):
    class Controls(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            cls.image = guest.elf((args.build / "guest32.elf").read_bytes())
            _, _, cls.symbols = guest.checked_symbols(args.build)
            cls.coordinated = guest.MEMORY in cls.symbols
            cls.activated = guest.ACTIVATE in cls.symbols
            cls.combined = guest.RESOURCES in cls.symbols
            cls.phase = guest.PHASE in cls.symbols
            cls.timer = guest.HANDOFF in cls.symbols
            cls.fixed = "timer_fixed_roots" in cls.symbols
            cls.descriptor = guest.DESCRIPTOR in cls.symbols
            cls.snapcall = guest.SNAPSHOT_VIEWS in cls.symbols
            cls.snapshot = guest.SNAPSHOT in cls.symbols or cls.snapcall
            cls.anon = guest.ANON in cls.symbols
            cls.capture = guest.CAPTURE in cls.symbols
            cls.executed = guest.EXEC in cls.symbols
            cls.imported = guest.IMPORT_COPY in cls.symbols
            cls.initialized = guest.IMPORT_SLOT in cls.symbols
            cls.stopped = guest.has_stop(cls.symbols)
            cls.context = guest.CONTEXT_COPY in cls.symbols
            cls.pages = guest.PAGES_LOADER in cls.symbols
            cls.imagecall = guest.IMAGE_PREPARE in cls.symbols
            cls.pipeline = guest.PIPELINE in cls.symbols
            import disk_init_bootdata as data_owner
            import disk_init_trapbank as bank
            cls.bootflow = guest.BOOTFLOW in cls.symbols
            cls.nested = cls.pipeline or cls.bootflow
            cls.loader = guest.LOADER in cls.symbols or cls.pages
            cls.stack_page = None
            if cls.anon:
                saved = json.loads((args.output / "pc-exit/result.json").read_text())
                cls.stack_page, = [row["R8"] for row in saved["boundaries"] if row["RIP"] == cls.symbols[guest.ANON]]
            cls.flags = dict(coordinated=cls.coordinated, activation=cls.activated, resources=cls.combined,
                             resource_phase=cls.phase, timer_handoff=cls.timer, descriptor=cls.descriptor,
                             snapshot=cls.snapshot, anon_stack=cls.anon, capture_admit=cls.capture,
                             exec_result=cls.executed, stop_outcome=cls.stopped, anon_context=cls.context,
                             loader_context=cls.loader, timer_roots=cls.fixed, pages_loader=cls.pages,
                             snapcall=cls.snapcall, import_exec=cls.imported, import_request=cls.initialized,
                             launch=guest.LAUNCH in cls.symbols, fault_capture=guest.FAULT_CAPTURE in cls.symbols,
                             callback_exit=guest.CALLBACK_EXIT in cls.symbols, framecall=guest.FRAMECALL in cls.symbols,
                             frame_observe="callback_recovery_slot" in cls.symbols, prepared=guest.READY in cls.symbols,
                             descriptor_admit=guest.EARLY in cls.symbols, entrycall=guest.ENTRYCALL in cls.symbols,
                             imagecall=cls.imagecall, earlycall=guest.EARLY_START in cls.symbols, pipeline=cls.pipeline,
                             bootflow=cls.bootflow, faultcall=guest.shared_fault(cls.symbols),
                             ingress=guest.INGRESS in cls.symbols, bootstrap=guest.BOOT_TABLES in cls.symbols,
                             boot_records=guest.BOOT_RECORDS in cls.symbols,
                             early_records=guest.EARLY_RECORDS in cls.symbols,
                             boot_arguments=guest.BOOT_ARGUMENTS in cls.symbols,
                             trap_stubs=guest.TRAP_STUBS in cls.symbols,
                             direct_traps=guest.DIRECT_TRAPS in cls.symbols,
                             bootvector=guest.boot.vectored(cls.symbols),
                             bootroot=guest.boot.rooted(cls.symbols),
                             bootview=guest.BOOTVIEW in cls.symbols,
                             start32=guest.START32 in cls.symbols,
                             trapbank=bank.ABI in cls.image["sections"],
                             bootdata=data_owner.ABI in cls.image["sections"],
                             boottail=guest.BOOTTAIL in cls.symbols,
                             bootpair=guest.BOOTPAIR in cls.symbols or guest.BOOTTAIL in cls.symbols,
                             framevector=guest.FRAMEVECTOR in cls.symbols or guest.frame_transfer(cls.symbols),
                             captureview=guest.capture_views(cls.symbols),
                             native_callback=guest.native_callback.direct(cls.symbols),
                             frametail=guest.frame_transfer(cls.symbols),
                             framepair=guest.FRAMEPAIR in cls.symbols or guest.frame_transfer(cls.symbols),
                             direct_frame=guest.DIRECT_FRAME in cls.symbols or guest.frame_transfer(cls.symbols),
                             haltframe=guest.HALTFRAME in cls.symbols or guest.frame_transfer(cls.symbols),
                             haltstop=guest.terminal_stop(cls.symbols),
                             stopvector=guest.stop_vector(cls.symbols), faultgate=guest.fault_gate(cls.symbols))
            cls.callback_start = guest.FRAMECALL if cls.flags["framecall"] else guest.CALLBACK_EXIT
            cls.trace = (args.output / "pc-dynamic/trace.log").read_text()
            guest.check_trace(cls.trace, cls.symbols, "dynamic")
            if digest(ARCHIVE) != ARCHIVE_SHA:
                raise ValueError("unexpected baseline")
            with tarfile.open(ARCHIVE) as archive:
                cls.base = json.loads(archive.extractfile("candidate-build/report.json").read())
            bind_transport(cls.image, cls.symbols, cls.base, True, **cls.flags)

        def test_machine_transport(self):
            sites = [f"boot_observe_{event}_{suffix}" for event in guest.EVENTS
                     if (event != "returned" or not self.stopped) and
                     (event != "refusal" or not self.executed) and (event != "capture" or not self.capture) and
                     (event != "admitted" or not self.phase) and (event != "handoff" or not self.timer)
                     for suffix in ("arguments", "call", "return")]
            if self.bootflow:
                sites += ["bootflow_arguments_site", "bootflow_call_site", "bootflow_call_return"]
            elif self.pipeline:
                sites += ["pipeline_arguments_site", "pipeline_call_site", "pipeline_call_return"]
            elif self.imagecall:
                sites += ["image_prepare_arguments_site", "image_prepare_call_site", "image_prepare_call_return"]
            elif self.pages:
                sites += ["pages_loader_arguments_site", "pages_loader_call_site", "pages_loader_call_return"]
            elif self.loader:
                sites += ["loader_context_arguments_site", "loader_context_call_site", "loader_context_call_return"]
            elif self.context:
                sites += ["context_request_copy_site"]
            if self.stopped:
                sites += ["stop_outcome_returned", "stop_outcome_fatal", "stop_report_arguments_site"]
                sites += [guest.HALTSTOP] if self.flags["haltstop"] else ["stop_report_call_site", "stop_report_call_return"]
            if self.executed and not self.imagecall:
                sites += ["exec_result_arguments_site", "exec_result_call_site", "exec_result_call_return"]
            if self.flags["earlycall"] and not self.nested:
                sites += ["early_start_arguments_site", "early_start_call_site", "early_start_call_return"]
            elif self.capture and not self.nested:
                sites += ["capture_admit_arguments_site", "capture_admit_call_site"]
            if (self.phase or self.capture) and not self.flags["earlycall"]:
                sites += ["memory_call_return"]
            if self.coordinated:
                sites += ["memory_paging_arguments_site", "memory_paging_call_site",
                          "memory_paging_call_return"]
            if self.activated:
                sites += ["device_activate_arguments_site", "device_activate_call_site",
                          "device_activate_call_return"]
            if self.combined and not self.flags["earlycall"]:
                sites += ["boot_resources_arguments_site", "boot_resources_call_site",
                          "boot_resources_call_return"]
            if self.timer:
                sites += ["timer_handoff_arguments_site", "timer_handoff_call_site", "timer_handoff_call_return"]
            if self.descriptor and not self.flags["earlycall"]:
                sites += ["descriptor_activate_arguments_site", "descriptor_activate_call_site",
                          "descriptor_activate_call_return"]
            if self.snapcall:
                sites += ["snapshot_arguments_site", "snapshot_resources_guard_return", "import_arguments_site"]
            elif self.snapshot:
                sites += ["snapshot_arguments_site", "snapshot_import_call_site",
                          "snapshot_import_call_return", "import_arguments_site"]
            if self.anon:
                sites += ["anon_stack_arguments_site", "anon_stack_call_site", "anon_stack_call_return"]
            if self.flags["boottail"]:
                import disk_init_boot_transfer as tails
                sites = [name for name in sites if name not in tails.REMOVED] + [guest.BOOTTAIL]
                if self.flags["bootroot"]:
                    sites.remove("bootflow_arguments_site")
            if self.flags["faultgate"]:
                import disk_init_fault_gate as handler
                sites = [name for name in sites if name not in handler.REMOVED]
                if self.flags["direct_traps"]:
                    sites.remove(guest.HALTSTOP)
                    sites += ["trap_6", guest.STOP]
                else:
                    sites.append("fatal_trap")
            for site in sites:
                with self.subTest(boundary=site):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    raw = bytearray(text["data"])
                    at = self.symbols[site] - text["address"]
                    raw[at] ^= 1
                    text["data"] = bytes(raw)
                    with self.assertRaises(ValueError):
                        bind_transport(image, self.symbols, self.base, True, **self.flags)
            if self.combined:
                for field in ("memory_start_counters_end", "pmm_metadata", "boot_work", "paging_receipt",
                              "pic_mask_state", "CTX"):
                    with self.subTest(root=field):
                        changed = dict(self.symbols)
                        changed[field] += 8
                        with self.assertRaises(ValueError):
                            bind_transport(self.image, changed, self.base, True, **self.flags)

        def test_kernel_link(self):
            import disk_init_kernel_link as native_link
            report = guest.strict_json((args.build / "report.json").read_bytes())
            native_link.verify(args.build, report)
            if "kernel_link" not in report:
                return
            for key in ("kernel_link", "constructor_link", "boot_finalize"):
                changed = deepcopy(report)
                del changed[key]
                with self.subTest(field=key), self.assertRaises(ValueError):
                    native_link.verify(args.build, changed)
            for key in report["kernel_link"]:
                changed = deepcopy(report)
                changed["kernel_link"][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    native_link.verify(args.build, changed)
            for name in ("/runtime.o", "../runtime.o", "runtime.o", "trapbank.o"):
                changed = deepcopy(report)
                changed["kernel_link"]["names"][3] = name
                with self.subTest(name=name), self.assertRaises(ValueError):
                    native_link.verify(args.build, changed)
            changed = deepcopy(report)
            changed["kernel_link"]["names"][3:5] = reversed(changed["kernel_link"]["names"][3:5])
            with self.assertRaises(ValueError):
                native_link.verify(args.build, changed)

        def test_boot_finalize(self):
            import disk_init_boot_finalize as finalize
            report = guest.strict_json((args.build / "report.json").read_bytes())
            finalize.verify(args.build, report)
            if "boot_finalize" not in report:
                return
            for key in ("boot_finalize", "constructor_link", "native_constructors"):
                changed = deepcopy(report)
                del changed[key]
                with self.subTest(field=key), self.assertRaises(ValueError):
                    finalize.verify(args.build, changed)
            for key in report["boot_finalize"]:
                changed = deepcopy(report)
                changed["boot_finalize"][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    finalize.verify(args.build, changed)
            for key in report["boot_finalize"]["writer"]:
                changed = deepcopy(report)
                changed["boot_finalize"]["writer"][key] = None
                with self.subTest(writer=key), self.assertRaises(ValueError):
                    finalize.verify(args.build, changed)

        def test_constructor_link(self):
            import disk_init_constructor_link as linker
            report = guest.strict_json((args.build / "report.json").read_bytes())
            linker.verify(args.build, report)
            if "constructor_link" not in report:
                return
            for key in ("native_exports", "native_constructors", "multiboot_elf32", "constructor_link"):
                changed = deepcopy(report)
                del changed[key]
                with self.subTest(field=key), self.assertRaises(ValueError):
                    linker.verify(args.build, changed)
            for key in report["constructor_link"]:
                changed = deepcopy(report)
                changed["constructor_link"][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    linker.verify(args.build, changed)
            for stem in linker.SHARED:
                changed = deepcopy(report)
                changed["constructor_link"]["shared_sha256"][stem] = None
                with self.subTest(stem=stem), self.assertRaises(ValueError):
                    linker.verify(args.build, changed)

        def test_kernel_exports(self):
            import disk_init_elf_export as exports
            report = guest.strict_json((args.build / "report.json").read_bytes())
            exports.verify(args.build, report)
            if "native_exports" not in report:
                return
            for field in ("native_exports", "multiboot_elf32", "native_constructors"):
                mutated = deepcopy(report)
                del mutated[field]
                with self.subTest(field=field), self.assertRaises(ValueError):
                    exports.verify(args.build, mutated)
            for key in report["native_exports"]:
                mutated = deepcopy(report)
                mutated["native_exports"][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    exports.verify(args.build, mutated)
            for section in ("writer", "objects"):
                for key in report["native_exports"][section]:
                    mutated = deepcopy(report)
                    mutated["native_exports"][section][key] = None
                    with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                        exports.verify(args.build, mutated)

        def test_multiboot_elf32(self):
            import disk_init_elf32 as writer
            report = guest.strict_json((args.build / "report.json").read_bytes())
            writer.verify(args.build, report)
            if "multiboot_elf32" not in report:
                return
            for field in ("multiboot_elf32", "native_constructors"):
                mutated = deepcopy(report)
                del mutated[field]
                with self.subTest(field=field), self.assertRaises(ValueError):
                    writer.verify(args.build, mutated)
            for key in report["multiboot_elf32"]:
                mutated = deepcopy(report)
                mutated["multiboot_elf32"][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    writer.verify(args.build, mutated)
            for key in report["multiboot_elf32"]["writer"]:
                mutated = deepcopy(report)
                mutated["multiboot_elf32"]["writer"][key] = None
                with self.subTest(writer=key), self.assertRaises(ValueError):
                    writer.verify(args.build, mutated)

        def test_host_constructors(self):
            directory = args.build / "trap-directory.bin"
            if not directory.exists():
                return
            import disk_init_native_constructors as host
            import disk_init_trap_direct as stubs
            self.assertTrue(self.flags["bootdata"])
            self.assertFalse((args.build / "trap-labels.inc").exists())
            raw = (args.build / "trap-stubs.bin").read_bytes()
            self.assertEqual(directory.read_bytes(), raw[stubs.CODE:])
            for i in range(stubs.CODE, len(raw), 2):
                changed = bytearray(raw)
                changed[i] ^= 1
                with self.subTest(vector_offset=i):
                    self.assertFalse(stubs.directory(args.build, changed))
            for stem in host.providers():
                obj = (args.build / (stem + ".o")).read_bytes()
                lib = (args.build / (stem + ".so")).read_bytes()
                row = host.elf(lib)["sections"][".text"]
                for i in (0, row["size"]//2, row["size"]-1):
                    changed = bytearray(lib)
                    changed[row["offset"]+i] ^= 1
                    with self.subTest(constructor=stem, i=i), self.assertRaises(ValueError):
                        host.verify(stem, obj, changed)

        def test_data_layout(self):
            if not self.flags["bootdata"]:
                return
            import disk_init_bootdata as owner
            s = self.symbols
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "bootdata": False})
            obj = owner.inspect_object((args.build / "runtime.o").read_bytes(), owner.inputs(args.build))
            self.assertFalse((args.build / "runtime.S").exists())
            image = deepcopy(self.image)
            owner.linked(image, s, obj)
            for name in obj["symbols"]:
                row = image["symbols"][name]
                for key in ("section", "value", "info"):
                    row[key] ^= 1
                    with self.subTest(label=name, key=key), self.assertRaises(ValueError):
                        owner.linked(image, s, obj)
                    row[key] ^= 1
            for name in (".multiboot", ".rodata", ".data", ".bss", owner.ABI):
                row = image["sections"][name]
                for key in ("type", "alignment", "flags"):
                    row[key] ^= 1
                    with self.subTest(section=name, key=key), self.assertRaises(ValueError):
                        owner.linked(image, s, obj)
                    row[key] ^= 1
                if name != ".bss":
                    original = row["data"]
                    for pos in (range(len(original)) if name == owner.ABI else (0, len(original)//2, len(original)-1)):
                        data = bytearray(original)
                        data[pos] ^= 1
                        row["data"] = bytes(data)
                        with self.subTest(section=name, offset=pos), self.assertRaises(ValueError):
                            owner.linked(image, s, obj)
                    row["data"] = original

        def test_vector_object(self):
            if not self.flags["trapbank"]:
                return
            import disk_init_trapbank as bank
            s = self.symbols
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "trapbank": False})
            image = deepcopy(self.image)
            for name in bank.direct.VECTORS:
                image["symbols"][name]["size"] += 1
                with self.subTest(vector=name), self.assertRaises(ValueError):
                    bank.bind(image, s)
                image["symbols"][name]["size"] -= 1
            section = image["sections"][bank.ABI]
            for index in range(len(bank.CONTRACT)):
                data = bytearray(bank.CONTRACT)
                data[index] ^= 1
                section["data"] = bytes(data)
                with self.subTest(vector_abi=index), self.assertRaises(ValueError):
                    bank.bind(image, s)
            raw = bank.elf((args.build / "runtime.o").read_bytes())
            self.assertFalse(any(row["flags"] & 4 and row["size"] for row in raw["sections"].values()))
            self.assertFalse(set(bank.LABELS).intersection(raw["symbols"]))

        def test_trap_stubs(self):
            if not self.flags["trap_stubs"]:
                return
            s = self.symbols
            if self.flags["direct_traps"]:
                import disk_init_trap_direct as stubs
                bound = stubs.metadata(args.build, s)["data_sha256"]
                ends = (stubs.END, guest.STOP)
                with self.assertRaises(ValueError):
                    bind_transport(self.image, s, self.base, True, **{**self.flags, "direct_traps": False})
                for name in stubs.OBSOLETE:
                    with self.subTest(old_trap_label=name), self.assertRaises(ValueError):
                        stubs.bind(self.image, {**s, name: s[stubs.END]})
            else:
                import disk_init_trap_stubs as stubs
                bound = stubs.DATA_SHA
                ends = ("fatal_trap",)
            self.assertEqual(stubs.bind(self.image, s), bound)
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "trap_stubs": False})
            for name in (*stubs.VECTORS, stubs.MARKER, *ends):
                with self.subTest(trap_label=name), self.assertRaises(ValueError):
                    stubs.bind(self.image, {**s, name: s[name] + 1})
            image = deepcopy(self.image)
            section = image["sections"][".text"]
            data = bytearray(section["data"])
            start = s[stubs.MARKER] - section["address"]
            for index in range(start, start + stubs.CODE):
                data[index] ^= 1
                section["data"] = bytes(data)
                with self.subTest(trap_byte=index - start), self.assertRaises(ValueError):
                    stubs.bind(image, s)
                data[index] ^= 1

            trace = (args.output / "pc-ud2/trace.log").read_text()
            guest.check_trace(trace, s, "ud2", stack_page=self.stack_page)
            blocks = list(guest.TRACE.finditer(trace))
            for _, expected in guest.trap_trace(s):
                index, = [i for i, m in enumerate(blocks) if int(m[3], 16) == expected["RIP"]]
                first = blocks[index].start()
                last = blocks[index + 1].start() if index + 1 < len(blocks) else len(trace)
                with self.assertRaises(ValueError):
                    guest.check_trace(trace[:first] + trace[last:], s, "ud2", stack_page=self.stack_page)
                for field, value in expected.items():
                    width = 8 if field in ("CR0", "CR4") else 16
                    old = f"{field}={value:0{width}x}"
                    new = f"{field}={value ^ 1:0{width}x}"
                    changed = trace[:first] + trace[first:last].replace(old, new, 1) + trace[last:]
                    self.assertNotEqual(changed, trace)
                    with self.subTest(trap_address=expected["RIP"], field=field), self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "ud2", stack_page=self.stack_page)

        def test_boot_arguments(self):
            if not self.flags["boot_arguments"]:
                return
            import disk_init_boot_arguments as arguments
            s = self.symbols
            arguments.bind(self.image, s)
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "boot_arguments": False})
            site = (guest.BOOTFLOW if self.flags["bootroot"] else
                    guest.BOOTVECTOR if self.flags["bootvector"] else "bootflow_copy_site")
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True,
                               **{**self.flags, "bootvector": not self.flags["bootvector"]})
            for name in (*guest.native_callback.names(s, arguments.NAMES), arguments.MARKER, "import_request_end", site):
                with self.subTest(argument_link=name), self.assertRaises(ValueError):
                    arguments.bind(self.image, {**s, name: s[name] + 1})
            for section, name, _, length in arguments.FIELDS:
                image = deepcopy(self.image)
                row = image["sections"][section]
                data = bytearray(row["data"])
                start = s[name] - row["address"]
                for index in range(start, start + length):
                    data[index] ^= 1
                    row["data"] = bytes(data)
                    with self.subTest(argument_slot=name, byte=index), self.assertRaises(ValueError):
                        arguments.bind(image, s)
                    data[index] ^= 1
            sample = {address: list(words) for address, words in guest.boot_record_samples(s, entered=True)}

            def read(address, count):
                self.assertEqual(count, len(sample[address]))
                return sample[address]

            guest.check_boot_record_samples(read, s, entered=True)
            for i in range(16 if self.flags["bootvector"] else 10):
                stacked = (sample[s[guest.BOOT_ARGUMENTS]] if self.flags["bootview"]
                           else sample[s["boot_top"] - (208 if self.flags["bootvector"] else 80)])
                stacked[i] ^= 1 << 32
                with self.subTest(stacked_argument=i), self.assertRaises(ValueError):
                    guest.check_boot_record_samples(read, s, entered=True)
                stacked[i] ^= 1 << 32

        def test_initialized_boot_records(self):
            if not self.flags["boot_records"]:
                return
            import disk_init_boot_records as records
            s = self.symbols
            records.bind(self.image, s)
            for field in guest.native_callback.names(s, records.NAMES) + records.VECTORS:
                with self.subTest(boot_link=field):
                    changed = dict(s)
                    changed[field] += 1
                    with self.assertRaises(ValueError):
                        records.bind(self.image, changed)
            fields = [(".multiboot", "__kernel_start", 12), (".rodata", "gdt_ptr", 10),
                      (".rodata", "idt_ptr", 10), (".rodata", "descriptor_request", 2128),
                      (".rodata", "user_context_request", 80), (".data", "gdt", 72),
                      (".data", "boot_request", 32)]
            if "descriptor_idtr_address" in s:
                fields.append((".rodata", "descriptor_idtr_address", 8))
            for section, name, extent in fields:
                image = deepcopy(self.image)
                row = image["sections"][section]
                raw = bytearray(row["data"])
                for i in range(extent):
                    with self.subTest(record=name, byte=i):
                        offset = s[name] - row["address"] + i
                        raw[offset] ^= 1
                        row["data"] = bytes(raw)
                        with self.assertRaises(ValueError):
                            records.bind(image, s)
                        raw[offset] ^= 1
            observed = dict(guest.boot_record_samples(s))

            def read(address, size):
                self.assertEqual(size, len(observed[address]))
                return observed[address]

            guest.check_boot_record_samples(read, s)
            for address, values in observed.items():
                for index in range(len(values)):
                    with self.subTest(record_physical=address, word=index):
                        values[index] ^= 1 << 31
                        with self.assertRaises(ValueError):
                            guest.check_boot_record_samples(read, s)
                        values[index] ^= 1 << 31

        def test_initialized_tables(self):
            if not self.flags["bootstrap"]:
                return
            import disk_init_boot_tables as initial
            s = self.symbols
            initial.bind(self.image, s)
            for name in (guest.BOOT_TABLES, *initial.ROOTS):
                with self.subTest(table=name):
                    changed = dict(s)
                    changed[name] += 4096
                    with self.assertRaises(ValueError):
                        initial.bind(self.image, changed)
            for field in ("offset", "flags", "file_bytes", "memory_bytes", "address", "physical"):
                with self.subTest(table_segment=field):
                    image = deepcopy(self.image)
                    load, = [r for r in image["segments"] if r["type"] == 1 and r["flags"] == 6]
                    load[field] ^= 1
                    with self.assertRaises(ValueError):
                        initial.bind(image, s)
            for name in (".data", ".bss"):
                for field in ("size", "address", "type", "flags"):
                    with self.subTest(table_section=name, field=field):
                        image = deepcopy(self.image)
                        image["sections"][name][field] ^= 1
                        with self.assertRaises(ValueError):
                            initial.bind(image, s)
            for name, offsets in (
                    (".text", range(s["_start"], s["boot_flow_end" if self.flags["bootroot"] else "long64"])),
                    (".data", [s[root] + byte for root in initial.ROOTS[:3] for byte in (0, 7, 2048, 4095)])):
                for address in offsets:
                    with self.subTest(table_activation=name, at=address):
                        image = deepcopy(self.image)
                        section = image["sections"][name]
                        raw = bytearray(section["data"])
                        raw[address - section["address"]] ^= 1
                        section["data"] = bytes(raw)
                        with self.assertRaises(ValueError):
                            bind_transport(image, s, self.base, True, **self.flags)
            samples = guest.initial_table_samples(s)
            observed = {a: value | dynamic for a, value, dynamic in samples}

            def read(address, count):
                self.assertEqual(count, 1)
                return [observed[address]]

            guest.check_initial_table_samples(read, s)
            for address, word, dynamic in samples:
                for bit in range(64):
                    if (1 << bit) & dynamic:
                        continue
                    with self.subTest(physical_table=address, bit=bit):
                        observed[address] = word ^ (1 << bit)
                        with self.assertRaises(ValueError):
                            guest.check_initial_table_samples(read, s)
                        observed[address] = word
            first = list(guest.TRACE.finditer(self.trace))[len(guest.start32_trace(s))]
            after = next(guest.TRACE.finditer(self.trace, first.end())).start()
            for field in ("CR0", "CR3", "CR4", "EFER"):
                with self.subTest(activation_register=field):
                    start = self.trace.index(field + "=", first.start(), after) + len(field) + 1
                    changed = self.trace[:start] + ("1" if self.trace[start] == "0" else "0") + self.trace[start + 1:]
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "dynamic")

        def test_callback_frame(self):
            if not self.flags["framecall"]:
                return
            import disk_init_callback_frame as delivery
            s = self.symbols
            report = guest.strict_json((args.build / "report.json").read_bytes())
            folder = "short-user-views" if "short_user_views" in report else "native"
            objects = [(args.build / name).read_bytes() for name in
                       ("callback-frame.o", f"{folder}/075-usercopy-frame.o", "callback-exit.o")]
            observed = self.flags["frame_observe"]
            observer = (args.build / "native/089-callback-observe.o").read_bytes() if observed else None
            returns = delivery.verify([self.image], s, *objects, observer=observer)
            expected_returns = [s["frame_bridge_return"], s["frame_completion_return"]]
            additions = ["captured_frame"]
            if observed:
                additions = [*delivery.SLOTS, guest.FRAME_OBSERVER, "callback_observe_arguments_site",
                             "callback_finish_restore_frame_site", "callback_finish_restore_return"]
                expected_returns.insert(0, s["frame_observer_return"])
                with self.assertRaises(ValueError):
                    delivery.verify([self.image], s, *objects, observer=observer[:-1])
                for case in ("dynamic", "exit", guest.RESUME):
                    frame = s["syscall_top"] - 160
                    expected = [frame, guest.callback_rsp(s), frame] if case != "dynamic" else [0, 0, 0]
                    guest.check_frame_inputs(s, case, expected)
                    for i in range(3):
                        changed = expected.copy()
                        changed[i] ^= 1 << 32
                        with self.assertRaises(ValueError):
                            guest.check_frame_inputs(s, case, changed)
            section_name = delivery.contract.SECTION
            if self.flags["framevector"]:
                additions.extend((delivery.VECTOR_SITE, "callback_words", "callback_dispatch_action_site"))
                section_name = delivery.contract.VECTOR_SECTION
                if self.flags["framepair"]:
                    section_name = delivery.contract.PAIR_SECTION
                    if self.flags["haltframe"]:
                        if self.flags["frametail"]:
                            section_name = (delivery.contract.CAPTURE_SECTION if self.flags["captureview"]
                                            else delivery.contract.TAIL_SECTION)
                            with self.assertRaises(ValueError):
                                delivery.contract.inspect_object(objects[0], observe=True, vector=True,
                                                                 pair=True, direct=True, halt=True)
                        else:
                            section_name = delivery.contract.HALT_SECTION
                        marker = (guest.FRAMECALL if self.flags["native_callback"] else
                                  guest.FRAMETAIL if self.flags["frametail"] else guest.HALTFRAME)
                        additions.append(marker)
                        with self.assertRaises(ValueError):
                            delivery.contract.inspect_object(objects[0], observe=True, vector=True, pair=True, direct=True)
                        with self.assertRaises(ValueError):
                            bind_transport(self.image, s, self.base, True, **{**self.flags, "haltframe": False})
                        for name in ("process_halt", "process_exit"):
                            self.assertNotIn(name, s)
                            self.assertNotIn(name, self.image["symbols"])
                            with self.assertRaises(ValueError):
                                delivery.verify([self.image], {**s, name: s[marker]}, *objects, observer=observer)
                    additions.extend((guest.FRAMEPAIR, "callback_dispatch_action_return", "callback_dispatch_guard_return"))
                    with self.assertRaises(ValueError):
                        delivery.contract.inspect_object(objects[0], observe=True, vector=True)
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, s, self.base, True, **{**self.flags, "framepair": False})
                    if not self.flags["frametail"]:
                        self.assertEqual(s["callback_finish_restore_frame_site"], s["callback_finish_restore_return"])
                with self.assertRaises(ValueError):
                    delivery.contract.inspect_object(objects[0], observe=True, ingress=True)
                with self.assertRaises(ValueError):
                    delivery.contract.inspect_object(objects[0], observe=True)
            if self.flags["ingress"]:
                additions.extend((delivery.INGRESS_SITE, delivery.INGRESS_RELEASE, "callback_dispatch_action_site"))
                section_name = delivery.contract.INGRESS_SECTION
                with self.assertRaises(ValueError):
                    delivery.contract.inspect_object(objects[0], observe=True)
                with self.assertRaises(ValueError):
                    delivery.contract.inspect_object((args.build / "callback-frame.original.o").read_bytes(),
                                                     observe=True, ingress=True)
            self.assertEqual(returns, expected_returns)
            additions.extend(("callback_observe_guard_return", "bridge_arguments_site", "bridge_call_site", "bridge_call_return"))
            if self.flags["frametail"]:
                import disk_init_frame_transfer as transfer
                additions = [field for field in additions if field not in transfer.REMOVED]
                if self.flags["captureview"]:
                    additions.remove(guest.FRAMEVECTOR)
                additions.extend((guest.STOP, "stop_words", guest.native_callback.name(s), "trap_0"))
            for field in (guest.FRAMECALL, guest.BRIDGE, guest.CALLBACK_EXIT, "syscall_top", "COPY_BASE",
                          "system_context", "system_context_end", *additions):
                with self.subTest(frame_root=field):
                    changed = dict(s)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        delivery.verify([self.image], changed, *objects, observer=observer)
            for index, label in enumerate((section_name, ".hia.uabi", ".hia.abi")):
                section = guest.elf(objects[index])["sections"][label]
                for position in (0, 8, 16, 24, 32, 56, 64, 72, 344):
                    with self.subTest(frame_abi=label, offset=position):
                        changed = objects.copy()
                        raw = bytearray(changed[index])
                        raw[section["offset"] + position] ^= 1
                        changed[index] = bytes(raw)
                        with self.assertRaises(ValueError):
                            delivery.verify([self.image], s, *changed, observer=observer)
            first = "callback_observe_arguments_site" if observed else "bridge_arguments_site"
            after = "callback_dispatch_action_site" if self.flags["ingress"] else "bridge_call_return"
            size = 0x92 if self.flags["framepair"] else 0x8b
            if self.flags["frametail"]:
                first, after, size = guest.FRAMEVECTOR, "trap_0", 0xbc
                if self.flags["captureview"]:
                    first, size = ("boot_flow_end" if self.flags["native_callback"] else guest.FRAMETAIL), 0xbe
            elif self.flags["framepair"]:
                after = "callback_finish_restore_return"
            wrapper = range(s[guest.FRAMECALL], s[guest.FRAMECALL] + size) if self.flags["framevector"] else ()
            terminal = ()
            if self.flags["haltframe"]:
                origin = delivery.contract.halt_origin(s)
                terminal = range(origin + 0x8da, origin + 0x966)
            for address in [*range(s[first], s[after]), *wrapper, *terminal,
                            *(end - 4 for end in returns), s[guest.FRAMECALL]]:
                with self.subTest(frame_code=address):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.assertRaises(ValueError):
                        delivery.verify([image], s, *objects, observer=observer)
            offsets = (0, 32, 344, 352, 488, 672, 984) + ((992, 1304) if observed else ())
            if self.flags["framepair"]:
                offsets += tuple(range(56, 64))
            if self.flags["frametail"]:
                offsets += tuple(range(1312, 1632, 8))
            for offset in offsets:
                with self.subTest(frame_metadata=offset):
                    image = deepcopy(self.image)
                    section = image["sections"][section_name]
                    data = bytearray(section["data"])
                    data[offset] ^= 1
                    section["data"] = bytes(data)
                    with self.assertRaises(ValueError):
                        delivery.verify([image], s, *objects, observer=observer)

        def test_direct_frame(self):
            if not self.flags["direct_frame"]:
                return
            from types import SimpleNamespace
            import disk_init_direct_frame as leaf
            import disk_init_callback_frame as delivery
            s = self.symbols
            if self.flags["frametail"]:
                import disk_init_frame_transfer as transfer
                checker = transfer.bind
                names = (guest.FRAMETAIL, "syscall_callback", guest.FRAMEVECTOR, guest.STOP, "trap_0")
                if self.flags["native_callback"]:
                    names = ("boot_flow_end", "native_syscall_capture", guest.FRAMECALL, guest.STOP, "trap_0")
                    regions = ((s["native_syscall_capture"] + 0x172, bytes(6)), (s[guest.FRAMECALL] + 0x95, bytes(2)))
                elif self.flags["captureview"]:
                    names = tuple(name for name in names if name != guest.FRAMEVECTOR)
                    regions = ((s[guest.FRAMETAIL], bytes(5)), (s[guest.FRAMECALL] + 0x95, bytes(2)))
                else:
                    regions = ((s[guest.FRAMEVECTOR], bytes(12)), (s[guest.FRAMECALL] + 0xa3, bytes(2)))
            else:
                checker = leaf.bind
                names = (leaf.SITE, "syscall_callback", "callback_observe_arguments_site",
                         "callback_finish_restore_return", "callback_finish_return_end",
                         "trap_0" if self.flags["haltframe"] else "process_exit")
                regions = ((s[leaf.SITE], leaf.ENTRY), (s["callback_finish_restore_return"], leaf.RETURN))
            checker(self.image, s)
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "direct_frame": False})
            with self.assertRaises(ValueError):
                delivery.contract.inspect_object((args.build / "callback-frame.o").read_bytes(),
                                                 observe=True, vector=True, pair=True)
            for name in names:
                with self.subTest(direct_root=name), self.assertRaises(ValueError):
                    checker(self.image, {**s, name: s[name] + 8})
            for base, code in regions:
                for address in range(base, base + len(code)):
                    image = deepcopy(self.image)
                    row = image["sections"][".text"]
                    data = bytearray(row["data"])
                    data[address - row["address"]] ^= 1
                    row["data"] = bytes(data)
                    with self.subTest(direct_code=address), self.assertRaises(ValueError):
                        checker(image, s)
            names = ["rbx", "ebx", "bx", "bl", "bh"]
            names += [f"r{number}{size}" for number in range(12, 16) for size in ("", "d", "w", "b")]
            for name in names:
                with self.subTest(callee_save=name), self.assertRaises(ValueError):
                    leaf.check_instruction(SimpleNamespace(operation="xor", operands=f"{name},{name}"))
            with self.assertRaises(ValueError):
                leaf.check_instruction(SimpleNamespace(operation="pop", operands="rbp"))
            with self.assertRaises(ValueError):
                leaf.check_instruction(SimpleNamespace(operation="push", operands="rax", raw=b"\x50"))

        def test_native_callback(self):
            if not self.flags["native_callback"]:
                return
            import disk_init_frame_transfer as transfer
            s = self.symbols
            self.assertEqual(s["boot_flow_end"], s["trap_0"])
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "native_callback": False})
            for label in ("syscall_callback", guest.FRAMEVECTOR, guest.FRAMETAIL):
                self.assertNotIn(label, s)
                self.assertNotIn(label, self.image["symbols"])
                with self.subTest(label=label), self.assertRaises(ValueError):
                    transfer.bind(self.image, {**s, label: s[guest.FRAMECALL]})
            first = 0xffff800000000000 + s["native_syscall_capture"] + 0x172
            for board in ("pc", "q35"):
                for case in guest.EXIT_CASES:
                    path = args.output / f"{board}-{case}/trace.log"
                    text = path.read_text()
                    result = guest.strict_json(path.with_name("result.json").read_bytes())
                    page, = [r["R8"] for r in result["boundaries"] if r["RIP"] == s[guest.ANON]]
                    marks = list(guest.TRACE.finditer(text))
                    edges = [i for i, m in enumerate(marks) if int(m[3], 16) == first]
                    self.assertEqual(len(edges), 2 if case == guest.RESUME else 1)
                    for i in edges:
                        self.assertEqual(int(marks[i + 1][3], 16), s[guest.FRAMECALL])
                        left, right = marks[i].start(), marks[i + 1].start()
                        slot = f"RAX={s[guest.FRAMECALL]:016x}"
                        wrong = f"RAX={s['native_syscall_capture']:016x}"
                        altered = text[:left] + text[left:right].replace(slot, wrong, 1) + text[right:]
                        with self.subTest(board=board, case=case, boundary=i), self.assertRaisesRegex(
                                ValueError, f"boundary {i} RAX differs"):
                            guest.check_trace(altered, s, case, stack_page=page, board=board)

        def test_capture_views(self):
            if not self.flags["captureview"]:
                return
            import disk_init_frame_transfer as transfer
            import framecall_contract as frame
            s = self.symbols
            self.assertNotIn(guest.FRAMEVECTOR, s)
            with self.assertRaises(ValueError):
                transfer.bind(self.image, {**s, guest.FRAMEVECTOR: s[guest.FRAMECALL]})
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "captureview": False})
            with self.assertRaises(ValueError):
                frame.inspect_object((args.build / "callback-frame.o").read_bytes(), observe=True,
                                     vector=True, pair=True, direct=True, halt=True, tail=True)
            self.assertEqual(len(transfer.bind(self.image, s)), 0 if self.flags["native_callback"] else 5)
            self.assertEqual(tuple(transfer.vectors.values(s)), frame.CAPTURE_WORDS)
            self.assertEqual(tuple(transfer.vectors.stop_values(s)), frame.STOP_WORDS)
            self.assertEqual(s["bootflow_words"] + 168, s["stop_words"])

        def test_inherited_return(self):
            if not self.flags["frametail"]:
                return
            import disk_init_frame_transfer as transfer
            s = self.symbols
            for flag in ("frametail", "boottail", "direct_frame", "framevector", "haltstop"):
                with self.subTest(profile=flag), self.assertRaises(ValueError):
                    bind_transport(self.image, s, self.base, True, **{**self.flags, flag: False})
            for name in transfer.REMOVED:
                self.assertNotIn(name, s)
                self.assertNotIn(name, self.image["symbols"])
                with self.subTest(retired=name), self.assertRaises(ValueError):
                    transfer.bind(self.image, {**s, name: s[guest.FRAMECALL]})
            proof = guest.strict_json((args.build / "syscall.json").read_bytes())
            route = proof["callback"]["dispatch_transport"]
            self.assertEqual(transfer.restore([self.image], s, proof)["inherited_return"],
                             s["native_syscall_capture"] + 0x178)
            for field in ("transfer_debt", "inherited_return", "address", "target", "resume_ret", "return_address_bytes"):
                route[field] ^= 8
                with self.subTest(frame_transfer=field), self.assertRaises(ValueError):
                    transfer.restore([self.image], s, proof)
                route[field] ^= 8

        def test_frame_vector(self):
            if not self.flags["framevector"]:
                return
            import disk_init_entry_vectors as vectors
            s = self.symbols
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "framevector": False})
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "ingress": True})
            self.assertEqual(vectors.bind(self.image, s), vectors.DATA_SHA)
            for name in (vectors.FRAME, "COPY_BASE", "exec_fetch_context", "runtime_state", "system_context_end"):
                with self.subTest(frame_root=name), self.assertRaises(ValueError):
                    vectors.bind(self.image, {**s, name: s[name] + 8})
            image = deepcopy(self.image)
            section = image["sections"][".rodata"]
            data = bytearray(section["data"])
            start = s[vectors.FRAME] - section["address"]
            for index in range(start, start + vectors.EXTENT):
                data[index] ^= 1
                section["data"] = bytes(data)
                with self.subTest(frame_word=index - start), self.assertRaises(ValueError):
                    vectors.bind(image, s)
                data[index] ^= 1
            for case in guest.EXIT_CASES:
                samples = dict(guest.callback_argument_samples(s, case))

                def read(address, words):
                    self.assertEqual(len(samples[address]), words)
                    return samples[address]

                guest.check_callback_arguments(read, s, case)
                for address, words in samples.items():
                    for i in range(len(words)):
                        words[i] ^= 1 << 32
                        with self.subTest(frame_word=address + 8 * i, case=case), self.assertRaises(ValueError):
                            guest.check_callback_arguments(read, s, case)
                        words[i] ^= 1 << 32

        def test_callback_resume(self):
            if guest.CALLBACK_EXIT not in self.symbols:
                return
            s = self.symbols
            trace = (args.output / f"pc-{guest.RESUME}/trace.log").read_text()
            guest.check_trace(trace, s, guest.RESUME, stack_page=self.stack_page)
            first = guest.callback_exit_trace(s)[0][1]["RIP"]
            start = next(m.start() for m in guest.TRACE.finditer(trace) if int(m[3], 16) == first)
            offsets = [m.start() for m in guest.TRACE.finditer(trace, start)] + [len(trace)]
            normal = guest.callback_resume_trace(s)
            terminal = guest.callback_exit_trace(s)
            self.assertEqual(len(offsets), len(normal) + len(terminal) + 1)
            resume_end = offsets[len(normal)]
            changes = [
                trace[:start] + trace[resume_end:],
                trace[:resume_end],
                trace[:start] + trace[resume_end:] + trace[start:resume_end],
                trace.replace(guest.FINISH, guest.PUBLISH_EXIT, 1),
                trace.replace(guest.PUBLISH_EXIT, guest.FINISH, 1),
            ]
            for i, (_, expected) in enumerate(normal):
                a, b = offsets[i:i + 2]
                changes.append(trace[:a] + trace[b:])
                for field, value in expected.items():
                    if field == "RIP":
                        continue
                    old = f"{field:<3}={value:016x}"
                    new = f"{field:<3}={value ^ (1 << 32):016x}"
                    changes.append(trace[:a] + trace[a:b].replace(old, new, 1) + trace[b:])
            for index, changed in enumerate(changes):
                with self.subTest(callback_resume=index):
                    self.assertNotEqual(changed, trace)
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, s, guest.RESUME, stack_page=self.stack_page)

        def test_callback_exit(self):
            if guest.CALLBACK_EXIT not in self.symbols:
                return
            import disk_init_callback_exit as completion
            s = self.symbols
            framed = self.flags["framecall"]
            if self.flags["haltframe"]:
                import framecall_contract as contract
                target = contract.halt_site(s)
                terminal_roots = ()
            else:
                target = s["process_exit"]
                terminal_roots = ("process_halt",)
            sites = ((guest.FRAMECALL, "native_syscall_capture") if self.flags["native_callback"] else
                     (guest.FRAMETAIL, "syscall_callback") if self.flags["captureview"] else
                     (guest.FRAMETAIL, guest.FRAMEVECTOR) if self.flags["frametail"] else
                     ("callback_dispatch_call_site", "callback_dispatch_call_return"))
            for field in (self.callback_start, "process_state", "runtime_state", "exec_fetch_context",
                          *sites, *terminal_roots):
                with self.subTest(callback_root=field):
                    changed = dict(s)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        completion.bind(self.image, changed, frame=framed)
            obj = (args.build / "callback-exit.o").read_bytes()
            returned = completion.bind_object([self.image], s, obj, frame=framed)
            self.assertEqual(returned, [s["exit_dispatch_return"], s["exit_publication_return"]])
            for name in (completion.DISPATCH, completion.PUBLISH):
                with self.subTest(callback_target=name):
                    changed = dict(s)
                    changed[name] += 8
                    with self.assertRaises(ValueError):
                        completion.bind_object([self.image], changed, obj, frame=framed)
            for at in [*range(target, target + 4), s[sites[0]], *(end - 4 for end in returned)]:
                with self.subTest(callback_code=at):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[at - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.assertRaises(ValueError):
                        completion.bind_object([image], s, obj, frame=framed)
            trace = (args.output / "pc-exit/trace.log").read_text()
            guest.check_trace(trace, s, "exit", stack_page=self.stack_page)
            first = guest.callback_exit_trace(s)[0][1]["RIP"]
            start = next(m.start() for m in guest.TRACE.finditer(trace) if int(m[3], 16) == first)
            offsets = [m.start() for m in guest.TRACE.finditer(trace, start)] + [len(trace)]
            for i, (_, expected) in enumerate(guest.callback_exit_trace(s)):
                a, b = offsets[i:i + 2]
                with self.subTest(callback_entry=i):
                    with self.assertRaises(ValueError):
                        guest.check_trace(trace[:a] + trace[b:], s, "exit", stack_page=self.stack_page)
                for field, value in expected.items():
                    if field == "RIP":
                        continue
                    with self.subTest(callback_entry=i, register=field):
                        old = f"{field:<3}={value:016x}"
                        new = f"{field:<3}={value ^ (1 << 32):016x}"
                        changed = trace[:a] + trace[a:b].replace(old, new, 1) + trace[b:]
                        self.assertNotEqual(changed, trace)
                        with self.assertRaises(ValueError):
                            guest.check_trace(changed, s, "exit", stack_page=self.stack_page)

        def test_fault_capture(self):
            if guest.FAULT_CAPTURE not in self.symbols:
                return
            import disk_init_fault_capture as fault
            s = self.symbols
            if guest.shared_fault(s):
                import disk_init_fault_stop as transport
            else:
                transport = fault
            labels = transport.LABELS
            if self.flags["haltstop"]:
                labels = (*labels[:3], *labels[5:], guest.HALTSTOP, "stop_transfer_end")
            if self.flags["faultgate"]:
                labels = ((guest.DIRECT_TRAPS, guest.TRAP_STUBS, guest.STOP) if self.flags["direct_traps"]
                          else ("fatal_trap", guest.HALTSTOP, "stop_transfer_end"))
            else:
                labels = (*labels, "fault_publish_restore_return")
            for field in (*labels, fault.SYMBOL, "fault_top", "fault_stack", "runtime_state", "fault_record"):
                with self.subTest(fault_root=field):
                    changed = dict(s)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        transport.bind(self.image, changed)
            raw = (args.build / "fault-capture.o").read_bytes()
            origin = fault.bind_object([self.image], s, raw)
            if self.flags["direct_traps"]:
                sites = range(s[guest.STOP], s[guest.STOP] + transport.contract.GATE_SIZE)
            elif guest.shared_fault(s):
                sites = range(s["fatal_trap"], s["stop_transfer_end" if self.flags["faultgate"] else "fatal_status"])
            else:
                sites = (s["fault_capture_call_site"], s["fault_capture_call_return"])
            for address in (origin, *sites):
                with self.subTest(fault_text=address):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.assertRaises(ValueError):
                        transport.bind(image, s)
                        fault.bind_object([image], s, raw)
            frame = [0] * 15 + list(range(15, 22)) if self.flags["faultgate"] else list(range(22))
            record = frame + [0, s["pml4"], 0x80010011, 0x20] + [0] * 6
            guest.check_fault_record(s, frame, record)
            for position in range(32):
                with self.subTest(fault_word=position):
                    wrong = list(record)
                    wrong[position] ^= 1 << 32
                    with self.assertRaises(ValueError):
                        guest.check_fault_record(s, frame, wrong)
            trace = (args.output / "pc-ud2/trace.log").read_text()
            guest.check_trace(trace, s, "ud2", stack_page=self.stack_page)
            start = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.FAULT_CAPTURE)
            offsets = [m.start() for m in guest.TRACE.finditer(trace, start)] + [len(trace)]
            for i, (_, expected) in enumerate(guest.fault_trace(s)):
                a, b = offsets[i:i + 2]
                with self.subTest(fault_entry=i):
                    with self.assertRaises(ValueError):
                        guest.check_trace(trace[:a] + trace[b:], s, "ud2", stack_page=self.stack_page)
                for field, value in expected.items():
                    if field == "RIP":
                        continue
                    with self.subTest(fault_entry=i, field=field):
                        width = 8 if field in ("CR0", "CR4") else 16
                        old = f"{field}={value:0{width}x}"
                        new = f"{field}={value ^ 1:0{width}x}"
                        changed = trace[:a] + trace[a:b].replace(old, new, 1) + trace[b:]
                        self.assertNotEqual(changed, trace)
                        with self.assertRaises(ValueError):
                            guest.check_trace(changed, s, "ud2", stack_page=self.stack_page)

        def test_ist_gate(self):
            if not self.flags["faultgate"]:
                return
            import disk_init_fault_gate as handler
            import disk_init_fault_stop as shared
            s = self.symbols
            if self.flags["direct_traps"]:
                import disk_init_trap_direct as stubs
                self.assertEqual(s[guest.TRAP_STUBS] + stubs.CODE, s[stubs.END])
            else:
                self.assertEqual(s["fatal_trap"] + 5, s["stop_transfer_end"])
            for name in handler.REMOVED:
                self.assertNotIn(name, s)
                self.assertNotIn(name, self.image["symbols"])
                with self.subTest(obsolete=name), self.assertRaises(ValueError):
                    shared.bind(self.image, {**s, name: s[guest.STOP]})
            for flag in ("frametail", "boottail", "trap_stubs", "haltstop", "faultgate"):
                with self.subTest(profile=flag), self.assertRaises(ValueError):
                    bind_transport(self.image, s, self.base, True, **{**self.flags, flag: False})
            with self.assertRaises(ValueError):
                shared.contract.inspect_object((args.build / "fault-stop.o").read_bytes(), vector=True, halt=True)
            trace = (args.output / "pc-ud2/trace.log").read_text()
            marks = list(guest.TRACE.finditer(trace))
            for label, expected in guest.stop_trace(s, "ud2")[:2]:
                self.assertEqual(label, guest.STOP)
                index, = [i for i, match in enumerate(marks) if int(match[3], 16) == expected["RIP"]]
                start, end = marks[index].start(), marks[index + 1].start()
                with self.assertRaises(ValueError):
                    guest.check_trace(trace[:start] + trace[end:], s, "ud2", stack_page=self.stack_page)
                for field in handler.SAVED:
                    name = field.upper()
                    old = f"{name:<3}={expected[name]:016x}"
                    new = f"{name:<3}={expected[name] ^ (1 << 63):016x}"
                    changed = trace[:start] + trace[start:end].replace(old, new, 1) + trace[end:]
                    self.assertNotEqual(trace, changed)
                    with self.subTest(ist1=expected["RIP"], register=name), self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "ud2", stack_page=self.stack_page)

        def test_nested_fault_stop(self):
            s = self.symbols
            if not guest.shared_fault(s):
                return
            import disk_init_fault_stop as shared
            raw = (args.build / "fault-stop.o").read_bytes()
            returns = shared.contract.bind_images([self.image], s, raw)
            self.assertEqual(returns, [s["nested_capture_return"], s["stop_reporter_return"]])
            for field in (guest.STOP, guest.FAULT_CAPTURE, guest.REPORT):
                with self.subTest(owner=field):
                    changed = dict(s)
                    changed[field] += 1
                    with self.assertRaises(ValueError):
                        shared.contract.bind_images([self.image], changed, raw)
            # Check both rel32 calls including every byte of their displacement,
            # the following instruction and the corresponding signatures.
            abi = shared.contract.GATE_SECTION if self.flags["faultgate"] else shared.contract.HALT_SECTION if self.flags["haltstop"] else (
                shared.contract.VECTOR_SECTION if self.flags["stopvector"] else shared.contract.SECTION)
            for section, offsets in (
                    (".text", [address + i for address in returns for i in range(-5, 2)]),
                    (abi, [0, 16, 24, *(32 + 320 * r + i for r in range(3)
                                                           for i in (0, 16, 32, 40, 168, 296, 304, 312))])):
                for at in offsets:
                    with self.subTest(section=section, offset=at):
                        image = deepcopy(self.image)
                        row = image["sections"][section]
                        data = bytearray(row["data"])
                        data[at - row["address"]] ^= 1
                        row["data"] = bytes(data)
                        with self.assertRaises(ValueError):
                            shared.contract.bind_images([image], s, raw)
            trace = (args.output / "pc-ud2/trace.log").read_text()
            first = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.STOP)
            capture = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.FAULT_CAPTURE)
            self.assertLess(first, capture)
            for field, value in guest.stop_trace(s, "ud2")[0][1].items():
                if field == "RIP":
                    continue
                with self.subTest(stop_argument=field):
                    old = f"{field:<3}={value:016x}"
                    new = f"{field:<3}={value ^ 1:016x}"
                    changed = trace[:first] + trace[first:capture].replace(old, new, 1) + trace[capture:]
                    self.assertNotEqual(changed, trace)
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "ud2", stack_page=self.stack_page)
            with self.assertRaises(ValueError):
                guest.check_trace(trace[:first] + trace[capture:], s, "ud2", stack_page=self.stack_page)

        def test_launch_binding(self):
            if guest.LAUNCH not in self.symbols:
                return
            import disk_init_launch as launch
            s = self.symbols
            contract = launch.contract
            raw = (args.build / "launch.o").read_bytes()
            returns = contract.bind_images([self.image], s, raw)
            self.assertEqual(returns, [s["launch_syscall_return"], s["timer_terminal_return"]])
            parsed = guest.elf(raw)
            for name, offset in ((contract.SECTION, 0), (contract.SECTION, 32 + 320 + 32),
                                 (".rela.text", 8), (".rela.text", 32), (".text", 0)):
                with self.subTest(section=name, offset=offset):
                    changed = bytearray(raw)
                    changed[parsed["sections"][name]["offset"] + offset] ^= 1
                    with self.assertRaises(ValueError):
                        contract.inspect_object(bytes(changed))
            for target in (guest.SYSCALL_SETUP, guest.TIMER):
                with self.subTest(launch_target=target):
                    changed = dict(s)
                    changed[target] += 1
                    with self.assertRaises(ValueError):
                        contract.bind_images([self.image], changed, raw)
            for after in returns:
                with self.subTest(launch_return=after):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    changed = bytearray(text["data"])
                    changed[after - 4 - text["address"]] ^= 1
                    text["data"] = bytes(changed)
                    with self.assertRaises(ValueError):
                        contract.bind_images([image], s, raw)

        def test_timer_handoff(self):
            if not self.timer:
                return
            if self.fixed:
                for bad in (None, self.symbols["timer_fixed_roots"] + 8):
                    with self.subTest(marker=bad):
                        changed = dict(self.symbols)
                        if bad is None:
                            del changed["timer_fixed_roots"]
                        else:
                            changed["timer_fixed_roots"] = bad
                        with self.assertRaises(ValueError):
                            bind_transport(self.image, changed, self.base, True, **self.flags)
                with self.assertRaises(ValueError):
                    flags = dict(self.flags, timer_roots=False)
                    bind_transport(self.image, self.symbols, self.base, True, **flags)
            for field in ("irq_top", "gs_descriptor", "timer_start_state", "irq_state",
                          "timer_activate_arguments_site", "initial_frame"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            trace = (args.output / "pc-exit/trace.log").read_text()
            guest.check_trace(trace, self.symbols, "exit", stack_page=self.stack_page)
            markers = [m.start() for m in guest.TRACE.finditer(trace)]
            if guest.CALLBACK_EXIT in self.symbols:
                markers = markers[:-len(guest.callback_exit_trace(self.symbols))]
            count = len(guest.handoff_trace(self.symbols))
            entry = markers[-count]
            if self.flags["entrycall"]:
                start, done, end = markers[-count + 3:-count + 6]
            else:
                start, done, end = markers[-4:-1] if self.flags["prepared"] else markers[-3:]
            mutations = [
                trace[:entry],
                trace[:start] + trace[done:],
                trace[:done] + trace[end:],
                trace.replace(guest.HANDOFF, guest.SYMBOL, 1),
                trace.replace(guest.TIMER, guest.HANDOFF, 1),
                trace[:entry] + trace[entry:].replace("RDI=00000000004c1600", "RDI=00000000004c1608", 1),
                trace[:start] + trace[start:].replace("RDX=00000000004c1000", "RDX=00000000004c1008", 1),
                trace[:done] + trace[done:].replace("RAX=0000000000000000", "RAX=ffffffffffffffff", 1),
                trace[:end] + trace[end:].replace("RAX=0000000000000000", "RAX=0000000000000001", 1),
            ]
            if guest.LAUNCH in self.symbols:
                setup, returned = markers[-count + 1:-count + 3]
                for field in (guest.native_callback.name(self.symbols), "syscall_top", "gdt", "native_syscall_capture",
                              guest.LAUNCH, *(("boot_flow_end", guest.BOOTTAIL) if self.flags["boottail"] else
                                              ("timer_handoff_call_site", "timer_handoff_call_return"))):
                    with self.subTest(launch_root=field):
                        changed = dict(self.symbols)
                        changed[field] += 8
                        with self.assertRaises(ValueError):
                            bind_transport(self.image, changed, self.base, True, **self.flags)
                mutations += [trace[:setup] + trace[returned:], trace[:returned] + trace[start:]]
                for i, (_, expected) in enumerate(guest.handoff_trace(self.symbols)):
                    a = markers[-count + i]
                    b = markers[-count + i + 1] if i + 1 < count else len(trace)
                    for field in ("RDI", "RSI", "RDX", "RCX", "R8", "R9", "EFER", "RAX", "CR3", "RSP"):
                        if field not in expected:
                            continue
                        value = expected[field]
                        old = f"{field:<3}={value:016x}"
                        new = f"{field:<3}={value ^ (1 << 32):016x}"
                        mutations.append(trace[:a] + trace[a:b].replace(old, new, 1) + trace[b:])
            if self.fixed:
                for a, b in (("RDI=00000000004c1500", "RDI=00000000004c1508"),
                             ("RSI=00000000004c1000", "RSI=00000000004c1008")):
                    mutations.append(trace[:start] + trace[start:].replace(a, b, 1))
            for index, changed in enumerate(mutations):
                with self.subTest(timer=index):
                    self.assertTrue(changed != trace, "mutation did not change the trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "exit", stack_page=self.stack_page)

        def test_nested_boot(self):
            if not self.nested:
                return
            s = self.symbols
            if self.bootflow:
                import disk_init_bootflow as owner
                prefix = "bootflow"
                pending = [s["bootflow_entry_return"]]
                entry, returned = guest.bootflow_trace, guest.bootflow_return
                extra = owner.CALL + owner.RETURN
                if self.flags["boottail"]:
                    extra = (guest.BOOTTAIL, "boot_flow_end", guest.STOP)
                    self.assertEqual(s["boot_flow_end"] - s[guest.BOOTTAIL], 7 if self.flags["bootroot"] else 5)
                    for flag in ("boottail", "bootpair", "haltstop"):
                        with self.subTest(profile=flag), self.assertRaises(ValueError):
                            bind_transport(self.image, s, self.base, True, **{**self.flags, flag: False})
                elif self.flags["bootpair"]:
                    extra += (guest.BOOTPAIR,)
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, s, self.base, True, **{**self.flags, "bootpair": False})
                    self.assertEqual(s["bootflow_call_return"], s["stop_outcome_returned"])
                    self.assertEqual(s["boot_flow_end"] - s["bootflow_call_return"], 6)
            else:
                import disk_init_pipeline as owner
                prefix = "pipeline"
                pending = []
                entry, returned = guest.pipeline_trace, guest.pipeline_return
                extra = ()
            raw = (args.build / (prefix + ".o")).read_bytes()
            self.assertEqual(owner.verify([self.image], s, raw),
                             [s["early_start_call_return"], *pending, s["image_prepare_call_return"]])
            sites = owner.SITES
            if self.flags["boottail"]:
                sites = sites[3:] if self.flags["bootroot"] else (sites[0], *sites[3:])
            for name in (*sites, *owner.EXTERNAL, *owner.BEGIN, *owner.END, *extra):
                with self.subTest(site=name), self.assertRaises(ValueError):
                    owner.verify([self.image], {**s, name: s[name] + 1}, raw)
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, prefix: False})
            body = s[prefix + "_private"]
            first = guest.BOOTTAIL if self.flags["bootroot"] else owner.SITES[0]
            ranges = [(s[first], s[owner.SITES[3]])]
            if self.bootflow:
                handoff = guest.view.USER_CALL if self.flags["bootview"] else 0x9a9
                ranges.append((body + handoff - 0x3c, body + handoff + 5))
                if self.flags["bootview"]:
                    ranges.append((body + guest.view.READS[0], body + guest.view.READS[-1] + 14))
            if self.flags["bootvector"]:
                first = s[owner.contract.SYMBOL]
                ranges.append((first, body + (guest.view.EXTENT if self.flags["bootview"] else 0x15a5 + guest.boot.prefix(s) if self.flags["boottail"] else 0x158b if self.flags["bootpair"] else 0x14f8)))
                with self.assertRaises(ValueError):
                    changed = ({**s, guest.BOOTVECTOR: s[guest.BOOTFLOW]} if self.flags["bootroot"]
                               else {k: v for k, v in s.items() if k != guest.BOOTVECTOR})
                    owner.verify([self.image], changed, raw)
            else:
                for offset, _ in owner.READS:
                    first = s[owner.contract.SYMBOL] + offset
                    ranges.append((first, first + 14))
            edges = guest.view.EDGES if self.flags["bootview"] else owner.contract.PAIR_EDGES if self.flags["bootpair"] else owner.contract.STACK_EDGES
            for first, call, _ in edges.values():
                ranges.append((body + first, body + call + 9))
            for first, end in ranges:
                for address in range(first, end):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    changed = bytearray(text["data"])
                    changed[address - text["address"]] ^= 1
                    text["data"] = bytes(changed)
                    with self.subTest(address=address), self.assertRaises(ValueError):
                        owner.verify([image], s, raw)
            sections = guest.elf(raw)["sections"]
            abi = owner.contract.VECTOR_SECTION if self.flags["bootvector"] else owner.contract.SECTION
            if self.flags["bootpair"]:
                abi = (guest.view.ABI if self.flags["bootview"] else owner.contract.ROOT_SECTION if self.flags["bootroot"] else
                       owner.contract.TAIL_SECTION if self.flags["boottail"] else owner.contract.PAIR_SECTION)
            for name in (abi, ".rela.text"):
                section = sections[name]
                for offset in range(0, section["size"], 8):
                    changed = bytearray(raw)
                    changed[section["offset"] + offset] ^= 1
                    with self.subTest(section=name, byte=offset), self.assertRaises(ValueError):
                        owner.verify([self.image], s, bytes(changed))
            for case in ("dynamic", guest.SHORT, "low-admit", "low-claim"):
                path = args.output / ("pc-" + case) / "trace.log"
                if case in guest.LOW_MEMORY and not path.exists():
                    continue
                data = path.read_text()
                guest.check_trace(data, s, case)
                status = guest.EXPECTED[case][1] if case == "dynamic" else (
                    guest.EINVAL if case == guest.SHORT else guest.ENOMEM)
                markers = list(guest.TRACE.finditer(data))
                for _, values in entry(s) + returned(s, status):
                    point = values["RIP"]
                    i, = [index for index, mark in enumerate(markers) if int(mark[3], 16) == point]
                    a = markers[i].start()
                    b = markers[i + 1].start() if i + 1 < len(markers) else len(data)
                    with self.assertRaises(ValueError):
                        guest.check_trace(data[:a] + data[b:], s, case)
                    for key, value in values.items():
                        with self.subTest(case=case, point=point, register=key):
                            if key in ("CS", "DS", "ES", "SS"):
                                before = f"{key:3}={value:04x}"
                                after = f"{key:3}={value ^ 8:04x}"
                            else:
                                before = f"{key:3}={value:016x}"
                                after = f"{key:3}={value ^ (1 << 32):016x}"
                            section = data[a:b].replace(before, after, 1)
                            self.assertNotEqual(data[a:b], section)
                            with self.assertRaises(ValueError):
                                guest.check_trace(data[:a] + section + data[b:], s, case)

        def test_claimed_stack_page(self):
            if not self.bootflow:
                return
            s = self.symbols
            trace = (args.output / "pc-exit/trace.log").read_text()
            markers = list(guest.TRACE.finditer(trace))
            rows = guest.check_trace(trace, s, "exit", stack_page=self.stack_page)
            indexed = {row["RIP"]: (i, row) for i, row in enumerate(rows)}
            self.assertEqual(indexed[s["bootflow_offset_return"]][1]["RAX"], self.stack_page - 0xc01000)
            image_return = "image_prepare_call_return" if self.flags["bootview"] else "bootflow_image_return"
            for name in ("bootflow_offset", "bootflow_offset_return", image_return, "bootflow_check_return"):
                i, row = indexed[s[name]]
                a, b = markers[i].start(), markers[i + 1].start()
                with self.assertRaises(ValueError):
                    guest.check_trace(trace[:a] + trace[b:], s, "exit", stack_page=self.stack_page)
                for register, value in row.items():
                    if register == "CPL":
                        continue
                    with self.subTest(name=name, register=register):
                        old = f"{register:3}={value:016x}"
                        new = f"{register:3}={value ^ (1 << 32):016x}"
                        data = trace[a:b].replace(old, new, 1)
                        self.assertNotEqual(data, trace[a:b])
                        with self.assertRaises(ValueError):
                            guest.check_trace(trace[:a] + data + trace[b:], s, "exit", stack_page=self.stack_page)

        def test_early_records(self):
            if not self.flags["early_records"]:
                return
            import disk_init_early_records as live
            import disk_init_early_start as initial
            s = self.symbols
            predecessor = (args.build / "early-start.original.o").read_bytes()
            with self.assertRaises(ValueError):
                initial.verify([self.image], s, predecessor)
            for field in (*live.FIXED, *live.FIELDS, live.MARKER):
                with self.subTest(record_link=field), self.assertRaises(ValueError):
                    live.bind(self.image, {**s, field: s[field] + 1})
            image = deepcopy(self.image)
            section = image["sections"][".data"]
            raw = bytearray(section["data"])
            for offset, extent in live.FIELDS.values():
                for index in range(offset, offset + extent):
                    raw[index] ^= 1
                    section["data"] = bytes(raw)
                    with self.subTest(record_byte=index), self.assertRaises(ValueError):
                        live.bind(image, s)
                    raw[index] ^= 1
            observed = dict(guest.early_record_samples(s))

            def read(address, size):
                self.assertEqual(size, len(observed[address]))
                return observed[address]

            guest.check_early_record_samples(read, s)
            for address, values in observed.items():
                for index in range(len(values)):
                    with self.subTest(early_physical=address, word=index):
                        values[index] ^= 1 << 31
                        with self.assertRaises(ValueError):
                            guest.check_early_record_samples(read, s)
                        values[index] ^= 1 << 31

        def test_early_start(self):
            if not self.flags["earlycall"]:
                return
            import disk_init_early_start as owner
            s = self.symbols
            raw = (args.build / "early-start.o").read_bytes()
            self.assertEqual(owner.verify([self.image], s, raw),
                             [s["memory_call_return"], s["boot_resources_call_return"]])
            sites = owner.SITES if not self.nested else (owner.SITES[0], *owner.SITES[3:])
            for name in (*sites, *owner.EXTERNAL):
                with self.subTest(site=name), self.assertRaises(ValueError):
                    owner.verify([self.image], {**s, name: s[name] + 1}, raw)
            for offset, _ in owner.READS:
                for index in range(14):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    changed = bytearray(text["data"])
                    changed[s[guest.EARLY_START] + offset + index - text["address"]] ^= 1
                    text["data"] = bytes(changed)
                    with self.subTest(load=offset, byte=index), self.assertRaises(ValueError):
                        owner.verify([image], s, raw)
            sections = guest.elf(raw)["sections"]
            for name in (owner.contract.SECTION, ".rela.text"):
                section = sections[name]
                for position in range(0, section["size"], 8):
                    changed = bytearray(raw)
                    changed[section["offset"] + position] ^= 1
                    with self.subTest(section=name, index=position), self.assertRaises(ValueError):
                        owner.verify([self.image], s, bytes(changed))
            for case in ("dynamic", guest.SHORT, "low-admit", "low-claim"):
                path = args.output / ("pc-" + case) / "trace.log"
                if case in guest.LOW_MEMORY and not path.exists():
                    continue
                data = path.read_text()
                guest.check_trace(data, s, case)
                status = 0 if case == "dynamic" else guest.EINVAL if case == guest.SHORT else guest.ENOMEM
                markers = list(guest.TRACE.finditer(data))
                point = s["early_start_call_return"]
                index, = [i for i, marker in enumerate(markers) if int(marker[3], 16) == point]
                a = markers[index].start()
                b = markers[index + 1].start() if index + 1 < len(markers) else len(data)
                with self.assertRaises(ValueError):
                    guest.check_trace(data[:a] + data[b:], s, case)
                for key, value in guest.early_return(s, status)[0][1].items():
                    with self.subTest(case=case, register=key):
                        old, new = f"{key:3}={value:016x}", f"{key:3}={value ^ (1 << 32):016x}"
                        section = data[a:b].replace(old, new, 1)
                        self.assertNotEqual(section, data[a:b])
                        with self.assertRaises(ValueError):
                            guest.check_trace(data[:a] + section + data[b:], s, case)

        def test_descriptor_admission(self):
            if not self.flags["descriptor_admit"]:
                return
            import disk_init_descriptor_admit as early
            s = self.symbols
            objects = [(args.build / name).read_bytes() for name in
                       ("descriptor-admit.o", "descriptor-activate.o", "capture-admit.o")]
            returned = early.verify([self.image], s, *objects, earlycall=self.flags["earlycall"])
            self.assertEqual(returned, [s["early_descriptor_return"], s["early_capture_return"]])
            for name in (guest.EARLY, guest.DESCRIPTOR, guest.CAPTURE, "user_context_request", "__kernel_start",
                         "__writable_start", "native_disk_init_irq_user", "trap_0", "trap_255"):
                with self.subTest(admission_target=name):
                    changed = dict(s)
                    changed[name] += 8
                    with self.assertRaises(ValueError):
                        early.verify([self.image], changed, *objects, earlycall=self.flags["earlycall"])
            for label, addresses in (
                    (".rodata", range(s["descriptor_request"], s["user_context_request"], 8)),
                    (".text", [*range(s["memory_rsp_capture_site"], s["descriptor_activate_return"]),
                               *(end - 4 for end in returned), s[guest.EARLY]]),
                    (early.contract.SECTION, (0, 8, 16, 24, 32, 72, 344, 352, 392, 664, 672, 712, 984))):
                original = self.image["sections"][label]
                for address in addresses:
                    with self.subTest(admission_section=label, position=address):
                        data = bytearray(original["data"])
                        data[address - original["address"]] ^= 1
                        image = dict(self.image, sections=self.image["sections"].copy())
                        image["sections"][label] = dict(original, data=bytes(data))
                        with self.assertRaises(ValueError):
                            early.verify([image], s, *objects, earlycall=self.flags["earlycall"])
            rows = list(guest.TRACE.finditer(self.trace))
            for i, (_, expected) in enumerate(guest.descriptor_trace(s) + guest.capture_trace(s),
                                               start=len(guest.start32_trace(s))):
                start, end = rows[i].start(), rows[i + 1].start()
                with self.subTest(admission_entry=i):
                    with self.assertRaises(ValueError):
                        guest.check_trace(self.trace[:start] + self.trace[end:], s, "dynamic")
                for field, value in expected.items():
                    if field == "RIP":
                        continue
                    if field in ("CS", "DS", "ES", "SS"):
                        old = f"{field:<3}={value:04x}"
                        new = f"{field:<3}={value ^ 8:04x}"
                    else:
                        old = f"{field:<3}={value:016x}"
                        new = f"{field:<3}={value ^ (1 << 32):016x}"
                    changed = self.trace[:start] + self.trace[start:end].replace(old, new, 1) + self.trace[end:]
                    with self.subTest(admission_entry=i, register=field):
                        self.assertNotEqual(changed, self.trace)
                        with self.assertRaises(ValueError):
                            guest.check_trace(changed, s, "dynamic")

        def test_descriptor_activation(self):
            if not self.descriptor:
                return
            for field in ("descriptor_request", "descriptor_idtr_address", "idt_ptr", "gdt", "idt",
                          "tss", "descriptor_state", "descriptor_activation_state", "activation_state"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            image = deepcopy(self.image)
            rodata = image["sections"][".rodata"]
            data = bytearray(rodata["data"])
            data[self.symbols["descriptor_idtr_address"] - rodata["address"]] ^= 1
            rodata["data"] = bytes(data)
            with self.assertRaises(ValueError):
                bind_transport(image, self.symbols, self.base, True, **self.flags)
            changes = [
                (guest.DESCRIPTOR, guest.DESCRIPTOR_START),
                (guest.DESCRIPTOR_START, guest.TABLES),
                (guest.TABLES, guest.IDT),
                (guest.IDT, guest.TSS),
                ("RCX=0000000000001098", "RCX=0000000000001097"),
                ("RSI=0000000000000850", "RSI=0000000000000858"),
                ("RDI=0000000000000020", "RDI=0000000000000018"),
                ("IDT=     0000000000000000 000003ff", "IDT=     0000000000425000 00000fff"),
                ("IDT=     0000000000425000 00000fff", "IDT=     0000000000000000 000003ff"),
                ("GDT=     0000000000400000 00000047", "GDT=     0000000000400000 0000003f"),
                ("TR =0020 0000000000426000 00000067", "TR =0018 0000000000426000 00000067"),
            ]
            # Earlier constructors may also return zero. Change the result
            # of the table constructor at its actual return boundary.
            returned = self.symbols["descriptor_tables_return"]
            point, = [m for m in guest.TRACE.finditer(self.trace) if int(m[3], 16) == returned]
            a = point.start()
            b = next(guest.TRACE.finditer(self.trace, point.end())).start()
            block = self.trace[a:b].replace("RAX=0000000000000000", "RAX=0000000100000000", 1)
            self.assertNotEqual(block, self.trace[a:b])
            with self.assertRaises(ValueError):
                guest.check_trace(self.trace[:a] + block + self.trace[b:], self.symbols, "dynamic")
            for old, replacement in changes:
                with self.subTest(trace=old):
                    changed = self.trace.replace(old, replacement, 1)
                    self.assertTrue(changed != self.trace, "mutation did not change the trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "dynamic")

        def test_snapshot_copy(self):
            s = self.symbols
            if "snapshot_copy_entry" not in s:
                return
            for board in ("pc", "q35"):
                for case in ("exit", guest.SHORT, guest.MISSING, *guest.LOW_MEMORY):
                    folder = args.output / (board + "-" + case)
                    dump = folder / "snapshot.bin"
                    if case in guest.LOW_MEMORY:
                        self.assertFalse(dump.exists())
                        continue
                    content = (folder / "ext2.img").read_bytes()
                    original = dump.read_bytes()
                    expected = guest.check_sector_bytes(case, content, original)
                    self.assertEqual(guest.strict_json((folder / "result.json").read_bytes())["snapshot_sha256"],
                                     expected)
                    for offset in (0, 3, 4, 511, 512, 1024, 4095, 4096, 53248, len(original)-1):
                        changed = bytearray(original)
                        changed[offset] ^= 1
                        with self.subTest(board=board, case=case, offset=offset), self.assertRaises(ValueError):
                            guest.check_sector_bytes(case, content, changed)
                    with self.assertRaises(ValueError):
                        guest.check_sector_bytes(case, content, original[:-1])

        def test_snapshot_direct(self):
            s = self.symbols
            if "snapshot_begin_entry" not in s:
                return
            driver_key = "snapshot_direct"
            if "snapshot_copy_entry" in s:
                import disk_init_snapshot_copy as driver
                driver_key = "snapshot_copy"
            else:
                import disk_init_snapshot_direct as driver
            component = guest.strict_json((args.build / "report.json").read_bytes())["snapshot_import"]
            linked = {key: value for key, value in s.items() if key in self.image["symbols"]}
            bind = driver.bind
            if "slot_tlb" in component:
                import disk_init_slot_snapshot as slots
                bind = slots.bind
            sites = bind(args.build, self.image, linked, component)
            self.assertEqual(sites, {key: s[key] for key in sites})
            for key in driver.evidence():
                wrong = deepcopy(component)
                wrong[driver_key][key] = "0" * 64
                with self.subTest(key=key), self.assertRaises(ValueError):
                    bind(args.build, self.image, linked, wrong)
            for key, address in sites.items():
                image = deepcopy(self.image)
                section = image["sections"][".text"]
                body = bytearray(section["data"])
                body[address - section["address"] - int(key.endswith("_return"))] ^= 1
                section["data"] = bytes(body)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    bind(args.build, image, linked, component)
            for board in ("pc", "q35"):
                for case in ("exit", guest.SHORT, *guest.LOW_MEMORY):
                    journal = (args.output / (board + "-" + case) / "qmp.jsonl").read_bytes()
                    rows = [guest.strict_json(line) for line in journal.splitlines()]
                    cmd = f"xp /24gx 0x{s['CTX']:x}"
                    reply, = [rows[i + 1]["value"]["return"] for i, row in enumerate(rows)
                              if row["value"].get("arguments", {}).get("command-line") == cmd]
                    words = guest.physical_words(cmd, reply)
                    guest.check_disk_progress(case, board, words)
                    for i in range(len(words)):
                        changed = list(words)
                        changed[i] ^= 1 << 63
                        with self.subTest(board=board, case=case, word=i), self.assertRaises(ValueError):
                            guest.check_disk_progress(case, board, changed)
                    if case == "exit":
                        for polls in (8191, 8192 * 1000000 + 1):
                            changed = list(words)
                            changed[17] = polls
                            with self.assertRaises(ValueError):
                                guest.check_disk_progress(case, board, changed)
        def test_slot_snapshot(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            selected = report.get("snapshot_import", {}).get("slot_tlb")
            if selected is None:
                return
            import disk_init_slot_snapshot as local
            component = report["snapshot_import"]
            prior = local.predecessor(component)
            local.verified(args.build, selected, prior)
            for other in local.PINS:
                if other is not prior:
                    with self.assertRaises(ValueError):
                        local.terminal(dict(component, slot_tlb=local.evidence(other)))
            for key in ("snapshot_start", "snapshot_direct", "snapshot_copy", "object_sha256"):
                if key in component:
                    with self.subTest(chain=key), self.assertRaises(ValueError):
                        local.terminal(dict(component, **{key: None}))
            changed = dict(self.symbols)
            self.assertEqual(changed.pop("_slot_snapshot"), 1)
            with self.assertRaises(ValueError):
                guest.check_trace(self.trace, changed, "dynamic")
            for field in selected:
                changed = dict(selected, **{field: None})
                with self.subTest(field=field), self.assertRaises(ValueError):
                    local.verified(args.build, changed, prior)
            for field in selected["previous"]:
                changed = deepcopy(selected)
                changed["previous"][field] = None
                with self.subTest(prior=field), self.assertRaises(ValueError):
                    local.verified(args.build, changed, prior)

        def test_snapshot_import(self):
            if not self.snapshot:
                return
            for field in ("DISK", "DISK_BYTES", "DMA", "import_request", "import_request_end", "state"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            short = (args.output / "pc-short-disk/trace.log").read_text()
            guest.check_trace(short, self.symbols, guest.SHORT)
            status = f"RAX={guest.EINVAL:016x}"
            normal = list(guest.TRACE.finditer(self.trace))
            start = next(i for i, row in enumerate(normal) if row[6] == guest.IMPORT)
            extra = self.trace[normal[start].start():normal[start + 2].start()]
            reader = guest.SNAPSHOT_VIEWS if self.snapcall else guest.SNAPSHOT
            before = guest.snapshot_trace(self.symbols)[1][1]["RDI"]
            at = next(row.start() for row in normal if row[6] == reader)
            changes = [
                (guest.SHORT, short.replace(status, "RAX=00000000ffffffea", 1)),
                (guest.SHORT, short.replace(status, "RAX=0000000000000000")),
                (guest.SHORT, short + extra),
                ("dynamic", self.trace.replace(reader, guest.IMPORT, 1)),
                ("dynamic", self.trace.replace(guest.IMPORT, reader, 1)),
                ("dynamic", self.trace[:at] + self.trace[at:].replace(f"RDI={before:016x}", f"RDI={before + 8:016x}", 1)),
                ("dynamic", self.trace.replace("RDI=0000000000800000", "RDI=0000000000800100", 1)),
                ("dynamic", self.trace.replace("RCX=000000000000006b", "RCX=000000000000006a", 1)),
                ("dynamic", self.trace.replace(extra, "")),
            ]
            if self.snapcall:
                stages = guest.startup_driver_trace(self.symbols, before)
                offsets = [m.start() for m in guest.TRACE.finditer(self.trace, at)][:6 + len(stages)]
                for first, last in zip(offsets, offsets[1:]):
                    changes.append(("dynamic", self.trace[:first] + self.trace[last:]))
                for name, value in (("RDX", 0x5F0000), ("RCX", 256), ("CR3", 0x41F000)):
                    orig = f"{name}={value:016x}"
                    altered = f"{name}={value + 8:016x}"
                    changes.append(("dynamic", self.trace[:at] + self.trace[at:].replace(orig, altered, 1)))
                for index, (_, record) in enumerate(stages, 2):
                    first, last = offsets[index:index + 2]
                    for register, value in record.items():
                        token = f"{register}={value:016x}"
                        altered = f"{register}={value ^ 1:016x}"
                        changed = self.trace[first:last].replace(token, altered, 1)
                        changes.append(("dynamic", self.trace[:first] + changed + self.trace[last:]))
                for index in (3 + len(stages), 4 + len(stages)):
                    first, last = offsets[index:index + 2]
                    changed = self.trace[first:last].replace("RAX=0000000000000000", "RAX=0000000100000000", 1)
                    changes.append(("dynamic", self.trace[:first] + changed + self.trace[last:]))
            for i, (case, changed) in enumerate(changes):
                with self.subTest(snapshot=i):
                    self.assertTrue(changed != (short if case == guest.SHORT else self.trace),
                                    "mutation did not change trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, case)

        def test_user_entry(self):
            if not self.flags["entrycall"]:
                return
            import disk_init_user_entry as entry
            s = self.symbols
            objects = [(args.build / name).read_bytes() for name in
                       ("user-entry.o", "prepare-user.o", "native/035-named.o")]
            handoff = entry.verify([self.image], s, *objects)
            self.assertEqual(handoff["terminal_return"], s["entry_terminal_return"])
            self.assertEqual(handoff["prepare_return"], s["entry_prepare_return"])
            for name in (guest.ENTRYCALL, guest.READY, guest.ARCH_ENTER, "user_context", "initial_frame",
                         *(("boot_flow_end", guest.BOOTTAIL) if self.flags["boottail"] else
                           ("enter_call_return", "stop_outcome_returned"))):
                with self.subTest(entry_target=name):
                    changed = dict(s)
                    changed[name] += 8
                    with self.assertRaises(ValueError):
                        entry.verify([self.image], changed, *objects)
            for name in ("enter_call_site", "syscall_start_call_site"):
                with self.assertRaises(ValueError):
                    entry.verify([self.image], dict(s, **{name: handoff["call_site"]}), *objects)
            for i in range(3):
                with self.subTest(entry_owner=i):
                    changed = objects.copy()
                    changed[i] = changed[i][:-1] + bytes([changed[i][-1] ^ 1])
                    with self.assertRaises(ValueError):
                        entry.verify([self.image], s, *changed)
            targets = [s[guest.ENTRYCALL], s[guest.ARCH_ENTER], s["entry_prepare_return"] - 4,
                       *range(handoff["argument_site"], handoff["terminal_return"]),
                       *range(s[guest.ARCH_ENTER] - 30, s[guest.ARCH_ENTER] - 2)]
            for name, addresses in ((".text", targets),
                                    (entry.contract.SECTION, [0, 8, 16, 24, 32, 344, 352, 664, 672, 712, 984])):
                original = self.image["sections"][name]
                for address in addresses:
                    with self.subTest(entry_section=name, address=address):
                        data = bytearray(original["data"])
                        data[address - original["address"]] ^= 1
                        image = dict(self.image, sections=self.image["sections"].copy())
                        image["sections"][name] = dict(original, data=bytes(data))
                        with self.assertRaises(ValueError):
                            entry.verify([image], s, *objects)
            trace = (args.output / "pc-exit/trace.log").read_text()
            rows = list(guest.TRACE.finditer(trace))
            first = next(i for i, row in enumerate(rows) if row[6] == guest.ARCH_ENTER)
            for i in range(first, first + 3):
                a, b = rows[i].start(), rows[i + 1].start() if i + 1 < len(rows) else len(trace)
                with self.assertRaises(ValueError):
                    guest.check_trace(trace[:a] + trace[b:], s, "exit", stack_page=self.stack_page)
            start = rows[first + 2].start()
            for field, value in guest.handoff_trace(s)[-1][1].items():
                width = 1 if field == "CPL" else 8 if field == "RFL" else 16
                old = f"{field:<3}={value:0{width}x}"
                new = f"{field:<3}={value ^ 1:0{width}x}"
                changed = trace[:start] + trace[start:].replace(old, new, 1)
                with self.subTest(ring3_register=field):
                    self.assertNotEqual(changed, trace)
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "exit", stack_page=self.stack_page)

        def test_prepared_entry(self):
            if not self.flags["prepared"]:
                return
            import disk_init_prepare_user as ready
            s = self.symbols
            objects = [(args.build / name).read_bytes() for name in ("prepare-user.o", "anon-stack.o", "launch.o")]
            returns = ready.verify([self.image], s, *objects, entrycall=self.flags["entrycall"])
            self.assertEqual(returns, [s["ready_anon_return"], s["ready_launch_return"]])
            for name in (guest.READY, guest.ANON, guest.HANDOFF, *ready.SLOTS, *guest.native_callback.names(s, ready.TARGETS)):
                with self.subTest(ready_target=name):
                    changed = dict(s)
                    changed[name] += 8
                    with self.assertRaises(ValueError):
                        ready.verify([self.image], changed, *objects, entrycall=self.flags["entrycall"])
            for target in guest.native_callback.names(s, ready.TARGETS):
                with self.assertRaises(ValueError):
                    guest.check_ready_slots(s, [s[name] ^ ((1 << 32) if name == target else 0) for name in guest.native_callback.names(s, ready.TARGETS)])
            sections = {
                ".data": [s[name] - self.image["sections"][".data"]["address"] for name in ready.SLOTS],
                ".text": [a - self.image["sections"][".text"]["address"]
                          for a in (s[guest.READY], *(end - 4 for end in returns))],
                ready.contract.SECTION: [0, 8, 16, 24, 32, 72, 344, 352, 392, 664, 672, 712, 984],
            }
            for label, positions in sections.items():
                for position in positions:
                    with self.subTest(ready_section=label, position=position):
                        image = deepcopy(self.image)
                        section = image["sections"][label]
                        data = bytearray(section["data"])
                        data[position] ^= 1
                        section["data"] = bytes(data)
                        with self.assertRaises(ValueError):
                            ready.verify([image], s, *objects, entrycall=self.flags["entrycall"])
            trace = (args.output / "pc-exit/trace.log").read_text()
            head = guest.ENTRYCALL if self.flags["entrycall"] else guest.READY
            first = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == head)
            offsets = [m.start() for m in guest.TRACE.finditer(trace, first)]
            for i, (_, expected) in enumerate(guest.anon_trace(s, self.stack_page)):
                a, b = offsets[i:i + 2]
                with self.subTest(ready_step=i):
                    with self.assertRaises(ValueError):
                        guest.check_trace(trace[:a] + trace[b:], s, "exit", stack_page=self.stack_page)
                for field, value in expected.items():
                    if field == "RIP":
                        continue
                    old = f"{field:<3}={value:016x}"
                    new = f"{field:<3}={value ^ (1 << 32):016x}"
                    changed = trace[:a] + trace[a:b].replace(old, new, 1) + trace[b:]
                    with self.subTest(ready_step=i, register=field):
                        self.assertNotEqual(changed, trace)
                        with self.assertRaises(ValueError):
                            guest.check_trace(changed, s, "exit", stack_page=self.stack_page)

        def test_anon_stack(self):
            if not self.anon:
                return
            for field in ("system_context", "pmm_work", "paging_request", "user_memory_work",
                          "user_memory_work_end", "anon_init_state", "stack_receipt", "elf_envelope"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            trace = (args.output / "pc-exit/trace.log").read_text()
            guest.check_trace(trace, self.symbols, "exit", stack_page=self.stack_page)
            with self.assertRaises(ValueError):
                guest.check_trace(trace, self.symbols, "exit", stack_page=self.stack_page + 4096)
            owner = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.ANON)
            changes = [
                (guest.ANON, guest.STACK),
                (guest.INIT, guest.ANON),
                (guest.STACK, guest.INIT),
                (guest.STACK_PAGE, guest.STACK),
                ("RSI=0000000000010fd0", "RSI=0000000000010fcf"),
                ("RCX=0000000000000690", "RCX=000000000000068f") if self.context else
                ("RCX=00000000000004c0", "RCX=00000000000004bf"),
                ("RDX=000000000040e040", "RDX=000000000040e048"),
                (f"RDX={self.stack_page:016x}", f"RDX={self.stack_page + 8:016x}"),
                ("RAX=0000000000000000", "RAX=0000000100000000"),
            ]
            for old, replacement in changes:
                with self.subTest(trace=old):
                    changed = trace[:owner] + trace[owner:].replace(old, replacement)
                    self.assertTrue(changed != trace, "mutation did not change anonymous stack trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "exit", stack_page=self.stack_page)

        def test_capture_admit(self):
            if not self.capture:
                return
            for field in ("boot_request", "runtime_state", "boot_work", "boot_stack", "boot_top",
                          "__kernel_end", "descriptor_activate_return", "memory_rsp_capture_site"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            trace = self.trace
            rows = list(guest.TRACE.finditer(trace))
            i = next(i for i, row in enumerate(rows) if row[6] == guest.CAPTURE)
            done_index = i + 2 + len(guest.boot_memory_trace(self.symbols, 0, 0, "pc"))
            start, provider, done, leave = [rows[j].start() for j in (i, i + 1, done_index, done_index + 1)]
            mutations = [
                trace[:start] + trace[provider:],
                trace[:provider] + trace[done:],
                trace[:done] + trace[leave:],
                trace.replace(guest.CAPTURE, guest.ADMIT, 1),
                trace[:provider] + trace[provider:].replace(guest.ADMIT, guest.CAPTURE, 1),
                trace[:provider] + trace[provider:].replace("R9 =000000000002cfb0", "R9 =000000000002cfaf", 1),
                trace[:done] + trace[done:].replace("RAX=0000000000000000", "RAX=0000000100000000", 1),
                trace[:leave] + trace[leave:].replace("RAX=0000000000000000", "RAX=0000000000000001", 1),
            ]
            for index, changed in enumerate(mutations):
                with self.subTest(capture=index):
                    self.assertTrue(changed != trace, "mutation did not change capture trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "dynamic")

        def test_import_request(self):
            if not self.initialized:
                return
            s = self.symbols
            for key in (guest.IMPORT_COPY, guest.IMPORT_SLOT):
                with self.subTest(key=key):
                    changed = dict(s)
                    changed[key] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            start = next(m.start() for m in guest.TRACE.finditer(self.trace) if m[6] == guest.EXEC)
            offsets = [m.start() for m in guest.TRACE.finditer(self.trace, start)][1:10]
            changed = [self.trace[:a] + self.trace[b:] for a, b in zip(offsets, offsets[1:])]
            for i, (_, expected) in enumerate(guest.request_trace(s)):
                if "RDI" not in expected:
                    continue
                a, b = offsets[i:i + 2]
                for name in ("RDI", "RSI"):
                    old = f"{name}={expected[name]:016x}"
                    new = f"{name}={expected[name] + 8:016x}"
                    changed.append(self.trace[:a] + self.trace[a:b].replace(old, new, 1) + self.trace[b:])
            for i, text in enumerate(changed):
                with self.subTest(request=i):
                    self.assertTrue(text != self.trace, "unchanged request trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(text, s, "dynamic")
            for i in range(14):
                def read(address, words):
                    values = [0] * words
                    if address == s[guest.IMPORT_COPY]:
                        values[i] = 1
                    return values
                with self.subTest(early_word=i):
                    with self.assertRaises(ValueError):
                        guest.import_observations(read, s, guest.SHORT)

        def test_importer_binding(self):
            if not self.imported:
                return
            import disk_init_import_block_size as reader
            s = self.symbols
            component = json.loads((args.build / "report.json").read_text())["exec_result"]
            reader.bind(args.build, self.image, s, component)
            specialized = "block_size" in component
            with self.assertRaises(ValueError):
                reader.bind(args.build, self.image, {**s, guest.IMPORT: s[guest.IMPORT] + 1}, component)
            wrong = deepcopy(component)
            wrong["admitted_object_sha256"][1] = reader.ARCHIVED if specialized else reader.OBJECT
            with self.assertRaises(ValueError):
                reader.bind(args.build, self.image, s, wrong)
            if specialized:
                # Dropping the profile and claiming the archived object must still fail on loaded text.
                del wrong["block_size"]
                with self.assertRaises(ValueError):
                    reader.bind(args.build, self.image, s, wrong)
                for field in reader.evidence():
                    with self.subTest(importer_evidence=field):
                        wrong = deepcopy(component)
                        wrong["block_size"][field] = "0" * 64
                        with self.assertRaises(ValueError):
                            reader.bind(args.build, self.image, s, wrong)

        def test_block14(self):
            s = self.symbols
            if "block14_parser" not in s:
                return
            import disk_init_block14 as blocks
            report = guest.strict_json((args.build / "report.json").read_bytes())
            for kind, key, previous in (("parser", "exec_result", "compact14-parser.o"),
                                        ("ownership", "anon_stack", "ownership-spans.o")):
                component = report[key]
                raw = blocks.checked_object(args.build, component, kind)
                old = (args.build / previous).read_bytes()
                proof = guest.strict_json((args.build / ("block14-" + kind + ".json")).read_bytes())
                self.assertEqual(proof, blocks.compare(old, raw, kind))
                self.assertEqual(s["block14_" + kind], s["compact14_" + kind])
                for field in blocks.evidence(kind):
                    changed = deepcopy(component)
                    changed["block14_" + kind][field] = 0
                    with self.subTest(kind=kind, field=field), self.assertRaises(ValueError):
                        blocks.previous.bind(args.build, self.image, s, changed, kind)
                changed = deepcopy(component)
                del changed["block14_" + kind]
                with self.subTest(missing=kind), self.assertRaises(ValueError):
                    blocks.previous.bind(args.build, self.image, s, changed, kind)
            original = {key: value for key, value in s.items() if key != "block14_ownership"}
            data = (args.output / "pc-exit/trace.log").read_text()
            with self.assertRaises(ValueError):
                guest.check_trace(data, original, "exit", stack_page=self.stack_page)

        def test_compact14(self):
            s = self.symbols
            if "compact14_parser" not in s:
                return
            import disk_init_compact14 as deep
            report = json.loads((args.build / "report.json").read_text())
            for kind, key in (("ownership", "anon_stack"), ("parser", "exec_result")):
                component = report[key]
                sites = deep.bind(args.build, self.image, s, component, kind)
                for field in component["compact14_" + kind]:
                    wrong = deepcopy(component)
                    wrong["compact14_" + kind][field] = 0
                    with self.subTest(provider=kind, key=field), self.assertRaises(ValueError):
                        deep.bind(args.build, self.image, s, wrong, kind)
                for address in sites:
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    body = bytearray(text["data"])
                    body[address - text["address"]] ^= 1
                    text["data"] = bytes(body)
                    with self.assertRaises(ValueError):
                        deep.bind(args.build, image, s, component, kind)
            import disk_init_short_vm_frame as vm_frame
            checker = vm_frame.selected(report) if "short_vm_frame" in report else deep
            self.assertEqual(checker.ownership_returns(args.build, self.image, s),
                             [s["live_ownership_return"], s["staged_ownership_return"]])
            for name in (guest.INIT, guest.OWNERSHIP):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    checker.ownership_returns(args.build, self.image, {**s, name: s[name] + 1})
            for name in ("live_ownership_return", "staged_ownership_return"):
                for byte in range(5):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    body = bytearray(text["data"])
                    body[s[name] - 5 + byte - text["address"]] ^= 1
                    text["data"] = bytes(body)
                    with self.subTest(site=name, byte=byte), self.assertRaises(ValueError):
                        checker.ownership_returns(args.build, image, s)

        def test_ownership_spans(self):
            s = self.symbols
            if "span_scanner" not in s:
                return
            import disk_init_compact14 as deep
            import disk_init_ownership_spans as spans
            with self.assertRaises(ValueError):
                deep.bind(args.build, self.image, s, {"compact14_ownership": deep.evidence("ownership")}, "ownership")
            component = guest.strict_json((args.build / "report.json").read_bytes())["anon_stack"]
            self.assertEqual(component["compact14_ownership"], spans.evidence())
            for site in [*spans.RETURNS, *(at for at, _ in spans.ENTRIES.values())]:
                image = deepcopy(self.image)
                code = image["sections"][".text"]
                body = bytearray(code["data"])
                body[s["compact14_ownership"] + site - code["address"]] ^= 1
                code["data"] = bytes(body)
                with self.subTest(scan_offset=site), self.assertRaises(ValueError):
                    deep.bind(args.build, image, s, component, "ownership")
            trace = (args.output / "pc-exit/trace.log").read_text()
            before = next(row["RSP"] + 8 for _, row in guest.anon_trace(s, self.stack_page)
                          if row["RIP"] == s[guest.OWNERSHIP])
            expected = guest.ownership_span_trace(s, before)
            markers = list(guest.TRACE.finditer(trace))
            addresses = {row["RIP"] for _, row in expected}
            indices = [i for i, marker in enumerate(markers) if int(marker[3], 16) in addresses]
            self.assertEqual(len(indices), 12)
            for i, (_, row) in zip(indices, expected, strict=True):
                a, b = markers[i].start(), markers[i + 1].start()
                with self.subTest(span_boundary=i), self.assertRaises(ValueError):
                    guest.check_trace(trace[:a] + trace[b:], s, "exit", stack_page=self.stack_page)
                for field, value in row.items():
                    if field == "RIP":
                        continue
                    old, new = f"{field:3}={value:016x}", f"{field:3}={value ^ 1:016x}"
                    changed = trace[a:b].replace(old, new, 1)
                    with self.subTest(span_boundary=i, register=field):
                        self.assertNotEqual(changed, trace[a:b])
                        with self.assertRaises(ValueError):
                            guest.check_trace(trace[:a] + changed + trace[b:], s, "exit", stack_page=self.stack_page)

        def test_short_vm_frame(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_vm_frame" not in report:
                return
            import disk_init_short_vm_frame as vm
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            vm.verify(args.build, images, report)
            for key in ("short_vm_frame", "anon_stack"):
                changed = deepcopy(report)
                del changed[key]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    vm.verify(args.build, images, changed)
            caller = report["short_vm_frame"]
            for field in caller:
                changed = deepcopy(report)
                changed["short_vm_frame"][field] = None
                with self.subTest(field=field), self.assertRaises(ValueError):
                    vm.verify(args.build, images, changed)
            mode = vm.selected(report)
            if "slots" in caller:
                self.assertEqual(caller["slots"]["smaller_frames"], 25)
                for key in caller["slots"]:
                    changed = deepcopy(report)
                    changed["short_vm_frame"]["slots"][key] = None
                    with self.subTest(slot_field=key), self.assertRaises(ValueError):
                        vm.verify(args.build, images, changed)
                if "compact14_ownership" in self.symbols:
                    changed = dict(self.symbols)
                    self.assertEqual(changed.pop("_slot_vm_frame"), 1)
                    trace = (args.output / "pc-exit/trace.log").read_text()
                    guest.check_trace(trace, self.symbols, "exit", stack_page=self.stack_page)
                    with self.assertRaises(ValueError):
                        guest.check_trace(trace, changed, "exit", stack_page=self.stack_page)
            self.assertEqual(caller["direct_proof"]["edges"], 134 if "slots" in caller else 136)
            self.assertEqual(caller["ownership_returns"], [caller["base"] + k for k in mode.RETURNS])
            raw = (args.build / mode.DIRECTORY / vm.NAME).read_bytes()
            calls = vm.short.relocations(vm.short.frames.elf(raw))
            self.assertEqual(len(calls), 11)
            for i, (at, _, _) in enumerate(calls):
                image = deepcopy(images[i % 2])
                section = image["sections"][".text"]
                data = bytearray(section["data"])
                data[caller["base"] + at - section["address"]] ^= 1
                section["data"] = bytes(data)
                with self.subTest(at=at), self.assertRaises(ValueError):
                    vm.short.bind(image, raw)
            for i in range(2):
                altered = deepcopy(images)
                abi = altered[i]["sections"][".hia.vabi"]
                raw = bytearray(abi["data"])
                raw[-1] ^= 1
                abi["data"] = bytes(raw)
                with self.assertRaises(ValueError):
                    vm.verify(args.build, altered, report)

        def test_direct_edges(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "direct_edges" not in report.get("short_views", {}):
                return
            import disk_init_short_views as short
            import disk_init_short_vm as vm
            import disk_init_short_io as io
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            if self.symbols.get("_direct_edges_clock"):
                for board in ("pc", "q35"):
                    commands = sorted(args.output.glob(board + "-*/command.json"))
                    self.assertTrue(commands)
                    for path in commands:
                        argv = guest.strict_json(path.read_bytes())
                        shift = 4 if (
                            "slots" in report.get("short_select", {}) and "slots" not in report["short_views"]
                            and "slots" not in report.get("short_file_ops", {})) else 0
                        self.assertEqual(self.symbols["_direct_edges_shift"], shift)
                        special = self.symbols.get("_short_pair_resume") and path.parent.name in (
                            board + "-exit", board + "-" + guest.RESUME)
                        rate = 6 if special else shift
                        if ((path.parent.name == board + "-dynamic" and self.symbols.get("_names_dynamic_clock")) or
                                (path.parent.name == board + "-ud2" and self.symbols.get("_shutdown_fault_clock")) or
                                (path.parent.name == board + "-" + guest.MISSING and self.symbols.get("_slot_missing_clock")) or
                                (path.parent.name == board + "-" + guest.MISSING_VFS and self.symbols.get("_provider_missing_vfs_clock"))):
                            rate = 5
                        self.assertEqual(argv[argv.index("-icount")+1], f"shift={rate},align=off,sleep=on")
            for key, module in (("short_views", short), ("short_vm", vm), ("short_io", io)):
                if key not in report:
                    continue
                group = report[key]
                copies = group["direct_edges"]
                if "slots" in group:
                    receipt = group["slots"]
                    self.assertEqual(len(receipt["providers"]), len(group["providers"]))
                    for field in receipt:
                        changed = deepcopy(report)
                        changed[key]["slots"][field] = None
                        with self.subTest(group=key, slot_field=field), self.assertRaises(ValueError):
                            module.verify(args.build, images, changed)
                    for i, row in enumerate(receipt["providers"]):
                        changed = deepcopy(report)
                        changed[key]["slots"]["providers"][i]["assignment"]["loads"] += 1
                        with self.subTest(group=key, slot=row["slot"]), self.assertRaises(ValueError):
                            module.verify(args.build, images, changed)
                self.assertGreater(copies["edges"], 0)
                self.assertEqual(copies["bytes_removed"], 14 * copies["words"])
                self.assertEqual(copies["instructions_removed"], 2 * copies["words"])
                if key == "short_views":
                    changed = deepcopy(report)
                    del changed[key]["direct_edges"]
                    with self.assertRaises(ValueError):
                        module.verify(args.build, images, changed)
                for field in copies:
                    changed = deepcopy(report)
                    changed[key]["direct_edges"][field] += 1
                    with self.subTest(group=key, field=field), self.assertRaises(ValueError):
                        module.verify(args.build, images, changed)
                for i in range(len(group["providers"])):
                    changed = deepcopy(report)
                    changed[key]["providers"][i]["staged_sha256"] = "0" * 64
                    with self.subTest(group=key, index=i), self.assertRaises(ValueError):
                        module.verify(args.build, images, changed)

        def test_short_views(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_views" not in report:
                return
            import disk_init_short_views as short
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            selected = report["short_views"]
            short.verify(args.build, images, report)
            missing = deepcopy(report)
            del missing["short_views"]
            with self.assertRaises(ValueError):
                short.verify(args.build, images, missing)
            for name in selected:
                altered = deepcopy(report)
                altered["short_views"][name] = None
                with self.subTest(name=name), self.assertRaises(ValueError):
                    short.verify(args.build, images, altered)
            if "vfs_owner_edges" in report:
                missing = deepcopy(report)
                del missing["vfs_owner_edges"]
                with self.assertRaises(ValueError):
                    short.verify(args.build, images, missing)
            rows = short.records(selected["edge_count"])
            for i, row in enumerate(rows):
                path = args.build / "short-views" / row["filename"]
                obj = path.read_bytes()
                base = selected["providers"][i]["base"]
                targets = [base, base + short.frames.elf(obj)["sections"][".text"]["size"] - 1]
                targets.extend(base + at for at, _, _ in short.relocations(short.frames.elf(obj)))
                for address in targets:
                    img = deepcopy(images[i % 2])
                    section = img["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(slot=i, address=address), self.assertRaises(ValueError):
                        short.bind(img, obj)

        def test_short_vm(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_vm" not in report:
                return
            import disk_init_short_vm as vm
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            vm.verify(args.build, images, report)
            for field in ("short_vm", "short_views"):
                changed = deepcopy(report)
                del changed[field]
                with self.subTest(field=field), self.assertRaises(ValueError):
                    vm.verify(args.build, images, changed)
            group = report["short_vm"]
            self.assertEqual((group["admitted_objects"], group["records"], group["relocations"]), (4, 4, 0))
            for field in group:
                changed = deepcopy(report)
                changed["short_vm"][field] = "invalid"
                with self.subTest(field=field), self.assertRaises(ValueError):
                    vm.verify(args.build, images, changed)
            for entry, row in zip(group["providers"], vm.records()["providers"], strict=True):
                raw = (args.build / "short-vm" / row["filename"]).read_bytes()
                for offset in (0, vm.short.frames.elf(raw)["sections"][".text"]["size"] - 1):
                    image = deepcopy(images[(entry["slot"] + offset) % 2])
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[entry["base"] + offset - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(slot=entry["slot"], offset=offset), self.assertRaises(ValueError):
                        vm.short.bind(image, raw)
            if group["paging"]:
                paging = (args.build / "short-vm" / vm.records()["providers"][0]["filename"]).read_bytes()
                with self.assertRaises(ValueError):
                    vm.paging_receipt(args.build, group["paging"]["mode"], paging + bytes(1), images)

        def test_short_io(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_io" not in report:
                return
            import disk_init_short_io as io
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            io.verify(args.build, images, report)
            for field in ("short_io", "short_views"):
                changed = deepcopy(report)
                del changed[field]
                with self.subTest(field=field), self.assertRaises(ValueError):
                    io.verify(args.build, images, changed)
            group = report["short_io"]
            self.assertEqual((group["admitted_objects"], group["records"], group["relocations"]), (14, 23, 9))
            for field in group:
                changed = deepcopy(report)
                changed["short_io"][field] = None
                with self.subTest(field=field), self.assertRaises(ValueError):
                    io.verify(args.build, images, changed)
            for entry, row in zip(group["providers"], io.records()["providers"], strict=True):
                raw = (args.build / "short-io" / row["filename"]).read_bytes()
                positions = [0, io.short.frames.elf(raw)["sections"][".text"]["size"] - 1]
                positions.extend(r[0] for r in io.short.relocations(io.short.frames.elf(raw)))
                for offset in positions:
                    image = deepcopy(images[(entry["slot"] + offset) % 2])
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[entry["base"] + offset - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(slot=entry["slot"], offset=offset), self.assertRaises(ValueError):
                        io.short.bind(image, raw)

        def test_short_select(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_select" not in report:
                return
            import disk_init_short_select as bridge
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            bridge.verify(args.build, images, report)
            selected = report["short_select"]
            if "slots" in selected:
                proof = selected["slots"]["assignment"]
                self.assertGreater(proof["largest_before"], proof["largest_after"])
                for field in proof:
                    changed = deepcopy(report)
                    changed["short_select"]["slots"]["assignment"][field] = None
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        bridge.verify(args.build, images, changed)
                for field in selected["slots"]:
                    changed = deepcopy(report)
                    changed["short_select"]["slots"][field] = None
                    with self.subTest(section=field), self.assertRaises(ValueError):
                        bridge.verify(args.build, images, changed)
            for key in ("short_views", "short_select"):
                changed = deepcopy(report)
                del changed[key]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    bridge.verify(args.build, images, changed)
            for key in selected:
                changed = deepcopy(report)
                changed["short_select"][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    bridge.verify(args.build, images, changed)
            raw = (args.build / "short-select" / bridge.NAME).read_bytes()
            sites = [0, selected["proof"]["text_after"] - 1]
            sites.extend(at for at, _, _ in bridge.short.relocations(bridge.short.frames.elf(raw)))
            for i, offset in enumerate(sites):
                image = deepcopy(images[i % 2])
                section = image["sections"][".text"]
                data = bytearray(section["data"])
                data[selected["base"] + offset - section["address"]] ^= 1
                section["data"] = bytes(data)
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    bridge.short.bind(image, raw)

        def test_slot_user_views(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "slots" not in report.get("short_user_views", {}):
                return
            import disk_init_short_user_views as user
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            selected = report["short_user_views"]["slots"]
            self.assertGreater(selected["assignment"]["largest_before"],
                               selected["assignment"]["largest_after"])
            for field in selected["assignment"]:
                altered = deepcopy(report)
                altered["short_user_views"]["slots"]["assignment"][field] = None
                with self.subTest(field=field), self.assertRaises(ValueError):
                    user.verify(args.build, images, altered)
            for i in range(len(selected["providers"])):
                altered = deepcopy(report)
                altered["short_user_views"]["slots"]["providers"][i]["object_sha256"] = "0" * 64
                with self.subTest(provider=i), self.assertRaises(ValueError):
                    user.verify(args.build, images, altered)
            for i in range(2):
                altered = deepcopy(images)
                table = altered[i]["sections"][".hia.uabi"]
                wrong = bytearray(table["data"])
                wrong[-1] ^= 1
                table["data"] = bytes(wrong)
                with self.subTest(image=i), self.assertRaises(ValueError):
                    user.verify(args.build, altered, report)

        def test_short_user_views(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_user_views" not in report:
                return
            import disk_init_short_user_views as user
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            user.verify(args.build, images, report)
            for key in ("short_user_views", "short_file_ops"):
                altered = deepcopy(report)
                del altered[key]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    user.verify(args.build, images, altered)
            selected = report["short_user_views"]
            for board in ("pc", "q35"):
                if self.symbols.get("_short_pair_resume"):
                    path = args.output / (board + "-exit") / "command.json"
                    argv = guest.strict_json(path.read_bytes())
                    rate = 4 if self.symbols["_short_pair_resume"] == 7 else 6
                    self.assertEqual(argv[argv.index("-icount")+1], f"shift={rate},align=off,sleep=on")
                path = args.output / (board + "-" + guest.RESUME) / "command.json"
                argv = guest.strict_json(path.read_bytes())
                if self.symbols.get("_short_pair_resume") or self.symbols.get("_short_user_clock"):
                    rate = self.symbols.get("_short_pair_resume", 5)
                    self.assertEqual(argv[argv.index("-icount")+1], f"shift={rate},align=off,sleep=on")
            if self.symbols.get("_short_user_clock"):
                for board in ("pc", "q35"):
                    for case in ("bad-magic", guest.MISSING):
                        path = args.output / (board + "-" + case) / "command.json"
                        argv = guest.strict_json(path.read_bytes())
                        self.assertEqual(argv[argv.index("-icount")+1], "shift=5,align=off,sleep=on")
            for field in selected:
                altered = deepcopy(report)
                altered["short_user_views"][field] = None
                with self.subTest(field=field), self.assertRaises(ValueError):
                    user.verify(args.build, images, altered)
            raw = (args.build / "short-user-views" / user.NAME).read_bytes()
            calls = user.short.relocations(user.short.frames.elf(raw))
            self.assertEqual(len(calls), selected["proof"]["relocations"])
            for index, (offset, _, _) in enumerate(calls):
                image = deepcopy(images[index % 2])
                section = image["sections"][".text"]
                data = bytearray(section["data"])
                data[selected["base"] + offset - section["address"]] ^= 1
                section["data"] = bytes(data)
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    user.short.bind(image, raw)

        def test_short_file_ops(self):
            report = guest.strict_json((args.build / "report.json").read_bytes())
            if "short_file_ops" not in report:
                return
            import disk_init_short_file_ops as ops
            images = [self.image, guest.elf((args.build / "guest.elf").read_bytes())]
            ops.verify(args.build, images, report)
            for field in ("short_file_ops", "short_views"):
                altered = deepcopy(report)
                del altered[field]
                with self.subTest(field=field), self.assertRaises(ValueError):
                    ops.verify(args.build, images, altered)
            selected = report["short_file_ops"]
            if "slots" in selected:
                actual = selected["slots"]["providers"]
                self.assertEqual(len(actual), len(selected["providers"]))
                for i, record in enumerate(actual):
                    for key in record:
                        altered = deepcopy(report)
                        altered["short_file_ops"]["slots"]["providers"][i][key] = None
                        with self.subTest(provider=i, field=key), self.assertRaises(ValueError):
                            ops.verify(args.build, images, altered)
            for field in selected:
                altered = deepcopy(report)
                altered["short_file_ops"][field] = None
                with self.subTest(field=field), self.assertRaises(ValueError):
                    ops.verify(args.build, images, altered)
            for kind, item in selected["providers"].items():
                slot = item["slot"]
                raw = (args.build / f"short-file-ops/{slot}-{kind}-ops.o").read_bytes()
                base = item["base"]
                addresses = [base, base + item["proof"]["text_after"] - 1]
                addresses.extend(base + at for at, _, _ in ops.short.relocations(ops.short.frames.elf(raw)))
                for address in addresses:
                    image = deepcopy(images[slot % 2])
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(kind=kind, address=address), self.assertRaises(ValueError):
                        ops.short.bind(image, raw)

        def test_block12(self):
            s = self.symbols
            if "block12_claim" not in s:
                return
            for board in ("pc", "q35"):
                command = guest.strict_json((args.output / (board + "-dynamic") / "command.json").read_bytes())
                shift = 4 if "memory_owner_private" in s else 2 if "block14_ownership" in s else 3
                shift = s.get("_page_clock", shift)
                shift = s.get("_pair_loader_clock", shift)
                if "_notify_clock" in s:
                    resume = guest.strict_json((args.output / (board + "-" + guest.RESUME) / "command.json").read_bytes())
                    self.assertEqual(resume[resume.index("-icount") + 1], "shift=8,align=off,sleep=on")
                if s.get("_short_vfs_clock"):
                    shift = 5
                    resume = guest.strict_json((args.output / (board + "-" + guest.RESUME) / "command.json").read_bytes())
                    self.assertEqual(resume[resume.index("-icount") + 1], f"shift={shift},align=off,sleep=on")
                if s.get("_direct_edges_clock"):
                    shift = s.get("_names_dynamic_clock", s["_direct_edges_shift"])
                self.assertEqual(command[command.index("-icount") + 1], f"shift={shift},align=off,sleep=on")
            import disk_init_block12 as blocks
            report = guest.strict_json((args.build / "report.json").read_bytes())
            for kind, key in (("claim", "boot_resources"), ("import", "exec_result")):
                component = report[key]
                raw = blocks.checked_object(args.build, component, kind)
                old = (args.build / ("compact12-" + kind + ".o")).read_bytes()
                proof = guest.strict_json((args.build / ("block12-" + kind + ".json")).read_bytes())
                self.assertEqual(proof, blocks.compare(old, raw, kind))
                self.assertEqual(s["block12_" + kind], s["compact12_" + kind])
                self.assertTrue(all(size <= original for original, size in proof["frames"].values()))
                for field in blocks.evidence(kind):
                    wrong = deepcopy(component)
                    wrong["block12_" + kind][field] = 0
                    with self.subTest(provider=kind, key=field), self.assertRaises(ValueError):
                        blocks.previous.bind(args.build, self.image, s, wrong, kind)
                wrong = deepcopy(component)
                del wrong["block12_" + kind]
                with self.assertRaises(ValueError):
                    blocks.previous.bind(args.build, self.image, s, wrong, kind)
                for i in (7, 11, 36, 49):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    data = bytearray(text["data"])
                    data[s["block12_" + kind] + i - text["address"]] ^= 1
                    text["data"] = bytes(data)
                    with self.subTest(kind=kind, offset=i), self.assertRaises(ValueError):
                        blocks.previous.bind(args.build, image, s, component, kind)

        def test_compact12(self):
            s = self.symbols
            if "compact12_import" not in s:
                return
            import disk_init_compact12 as wide
            report = json.loads((args.build / "report.json").read_text())
            for kind, key in (("claim", "boot_resources"), ("import", "exec_result")):
                component = report[key]
                sites = wide.bind(args.build, self.image, s, component, kind)
                for field in wide.evidence(kind):
                    wrong = deepcopy(component)
                    wrong["compact12_" + kind][field] = 0
                    with self.subTest(provider=kind, key=field), self.assertRaises(ValueError):
                        wide.bind(args.build, self.image, s, wrong, kind)
                for address in sites:
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    body = bytearray(text["data"])
                    body[address - text["address"]] ^= 1
                    text["data"] = bytes(body)
                    with self.assertRaises(ValueError):
                        wide.bind(args.build, image, s, component, kind)
            with self.assertRaises(ValueError):
                wide.bind(args.build, self.image, {**s, wide.PAGES: s[wide.PAGES] + 1}, report["boot_resources"], "claim")
            for case in ("dynamic", guest.MISSING_VFS):
                trace = (args.output / ("pc-" + case) / "trace.log").read_text()
                markers = list(guest.TRACE.finditer(trace))
                rows = guest.exec_trace(s, case)
                first = next(i for i, row in enumerate(rows) if row[0] == guest.IMPORT)
                at = next(i for i, row in enumerate(markers) if row[6] == guest.IMPORT)
                for j in (1, 2):
                    a, b = markers[at + j].start(), markers[at + j + 1].start()
                    with self.assertRaises(ValueError):
                        guest.check_trace(trace[:a] + trace[b:], s, case)
                    for field, value in rows[first + j][1].items():
                        old, new = f"{field:3}={value:016x}", f"{field:3}={value ^ (1 << 32):016x}"
                        section = trace[a:b].replace(old, new, 1)
                        self.assertNotEqual(section, trace[a:b])
                        with self.assertRaises(ValueError):
                            guest.check_trace(trace[:a] + section + trace[b:], s, case)

        def test_import_exec(self):
            if not self.imported:
                return
            import disk_init_import_exec as importer
            s = self.symbols
            for field in ("state", "import_arguments_site", "import_request", guest.IMPORT_COPY, "import_request_end"):
                with self.subTest(import_root=field):
                    changed = dict(s)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            missing = (args.output / "pc-missing-vfs/trace.log").read_text()
            guest.check_trace(missing, s, guest.MISSING_VFS)
            start = next(m.start() for m in guest.TRACE.finditer(missing) if m[6] == guest.EXEC)
            markers = [m.start() for m in guest.TRACE.finditer(missing, start)] + [len(missing)]
            first = 9 if self.initialized else 1
            returned = first + 1 + 2 * ("compact12_import" in s)
            rows = [markers[0], markers[first], *markers[returned:returned + 3]]
            changes = [missing[:a] + missing[b:] for a, b in zip(rows, rows[1:])]
            for i, name, value in ((0, "RCX", 83120), (1, "RDX", s[guest.IMPORT_COPY]), (1, "RCX", 107),
                                   (1, "R8 ", s["state"]), (1, "R9 ", 9024), (2, "RAX", guest.ENOENT),
                                   (3, "RAX", guest.ENOENT)):
                a, b = rows[i:i + 2]
                old, new = f"{name}={value:016x}", f"{name}={value ^ (1 << 32):016x}"
                changes.append(missing[:a] + missing[a:b].replace(old, new, 1) + missing[b:])
            at = next(m.start() for m in guest.TRACE.finditer(self.trace) if m[6] == guest.FETCH)
            after = [m.start() for m in guest.TRACE.finditer(self.trace, at)][2]
            changes.append(missing[:rows[3]] + self.trace[at:after] + missing[rows[3]:])
            for i, changed in enumerate(changes):
                with self.subTest(import_boundary=i):
                    self.assertTrue(changed != missing, "unchanged import refusal")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, s, guest.MISSING_VFS)
            for case in ("exit", guest.MISSING_VFS):
                base = s["state"]
                roots = {s[guest.IMPORT_COPY]: list(struct.unpack("<14Q", importer.request().ljust(112, b"\0"))),
                         base + 768: [1, 222, int.from_bytes(b"Alpha\nAl", "little")],
                         base + 4880: [1, 205, int.from_bytes(b"Beta\nBet", "little")],
                         base + 8992: [3544385981132393288, 1]}
                if case == guest.MISSING_VFS:
                    for offset in (768, 4880, 8992):
                        roots[base + offset] = [0] * len(roots[base + offset])

                def read(address, size):
                    self.assertEqual(size, len(roots[address]))
                    return roots[address]

                guest.import_observations(read, s, case)
                for address, values in roots.items():
                    for i in range(len(values)):
                        with self.subTest(case=case, address=address, index=i):
                            values[i] ^= 1
                            with self.assertRaises(ValueError):
                                guest.import_observations(read, s, case)
                            values[i] ^= 1

        def test_block_elf(self):
            s = self.symbols
            if "elf_prepare_private" not in s:
                return
            import disk_init_block_elf as group
            report = guest.strict_json((args.build / "report.json").read_bytes())
            component = report["exec_result"]
            sites = group.bind(args.build, self.image, s, component)
            self.assertEqual(sites, {key: s[key] for key in sites})
            for i, kind in enumerate(group.KINDS):
                raw = group.checked_object(args.build, i)
                ref = (args.build / ("compact14-" + kind + ".o")).read_bytes()
                proof = guest.strict_json((args.build / ("block14-" + kind + ".json")).read_bytes())
                self.assertEqual(group.blocks.compare(ref, raw, kind), proof)
                for field in group.evidence()["providers"][kind]:
                    wrong = deepcopy(component)
                    wrong["block14_elf"]["providers"][kind][field] = 0
                    with self.subTest(kind=kind, field=field), self.assertRaises(ValueError):
                        group.bind(args.build, self.image, s, wrong)
                wrong = deepcopy(component)
                wrong["admitted_object_sha256"][i+4] = group.pins("archived_sha256")[i]
                with self.subTest(index=i), self.assertRaises(ValueError):
                    group.bind(args.build, self.image, s, wrong)
            for key, address in sites.items():
                for off in (-5, -1) if key.endswith("_return") else (0, 7):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address + off - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(key=key, offset=off), self.assertRaises(ValueError):
                        group.bind(args.build, image, s, component)
            for case in ("bad-magic", "dynamic", "exit"):
                trace = (args.output / ("pc-" + case) / "trace.log").read_text()
                markers = list(guest.TRACE.finditer(trace))
                targets = {*sites.values(), *(s[k] for k in group.SYMBOLS[1:])}
                indices = [i for i, m in enumerate(markers) if int(m[3], 16) in targets]
                self.assertEqual(len(indices), 6 if case == "bad-magic" else 10)
                for i in indices:
                    a, b = markers[i].start(), markers[i+1].start()
                    with self.subTest(case=case, boundary=i), self.assertRaises(ValueError):
                        guest.check_trace(trace[:a] + trace[b:], s, case, stack_page=self.stack_page)

        def test_fetch_binding(self):
            if not self.imported:
                return
            import disk_init_compact_fetch as fetch
            s = self.symbols
            component = json.loads((args.build / "report.json").read_text())["exec_result"]
            fetch.bind(args.build, self.image, s, component)
            for name in (guest.FETCH, guest.PARSER):
                with self.assertRaises(ValueError):
                    fetch.bind(args.build, self.image, {**s, name: s[name] + 1}, component)
            for index in (2, 3):
                wrong = deepcopy(component)
                wrong["admitted_object_sha256"][index] = "0" * 64
                with self.assertRaises(ValueError):
                    fetch.bind(args.build, self.image, s, wrong)
            if "compact_fetch" not in component:
                return
            wrong = deepcopy(component)
            del wrong["compact_fetch"]
            wrong["admitted_object_sha256"][2] = fetch.ARCHIVED
            with self.assertRaises(ValueError):
                fetch.bind(args.build, self.image, s, wrong)
            for key in fetch.evidence():
                wrong = deepcopy(component)
                wrong["compact_fetch"][key] = "0" * 64
                with self.assertRaises(ValueError):
                    fetch.bind(args.build, self.image, s, wrong)

        def test_parser_trace(self):
            s = self.symbols
            if "fetch_stat_return" not in s:
                return
            for case in ("dynamic", guest.MISSING):
                data = (args.output / ("pc-" + case) / "trace.log").read_text()
                guest.check_trace(data, s, case)
                start = next(m.start() for m in guest.TRACE.finditer(data) if m[6] == guest.PARSER)
                markers = [m.start() for m in guest.TRACE.finditer(data, start)]
                rows = guest.exec_trace(s, case)
                first = next(i for i, (name, _) in enumerate(rows) if name == guest.PARSER)
                last = next(i for i, (_, values) in enumerate(rows) if values["RIP"] == s["exec_fetch_return"])
                for i, (_, values) in enumerate(rows[first:last]):
                    a, b = markers[i:i + 2]
                    with self.assertRaises(ValueError):
                        guest.check_trace(data[:a] + data[b:], s, case)
                    for name, value in values.items():
                        with self.subTest(case=case, index=i, register=name):
                            old = f"{name:3}={value:016x}"
                            new = f"{name:3}={value ^ (1 << 32):016x}"
                            section = data[a:b].replace(old, new, 1)
                            self.assertTrue(section != data[a:b])
                            with self.assertRaises(ValueError):
                                guest.check_trace(data[:a] + section + data[b:], s, case)

        def test_exec_result(self):
            if not self.executed:
                return
            for field in ("DISK", "DISK_BYTES", "exec_fetch_context", "exec_fetch_context_end", "startup",
                          "exec_prepare_startup_end", "elf_file", "elf_envelope",
                          "import_exec_arguments_site" if self.imported else "import_guard_return"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            trace = self.trace
            missing = (args.output / "pc-missing-init/trace.log").read_text()
            guest.check_trace(missing, self.symbols, guest.MISSING)
            start = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.EXEC)
            index = next(m.start() for m in guest.TRACE.finditer(missing) if m[6] == guest.EXEC)
            skip = 10 if self.initialized else 2 if self.imported else 0
            skip += 2 * ("compact12_import" in self.symbols)
            entry = start
            traced = "fetch_stat_return" in self.symbols
            positions = [m.start() for m in guest.TRACE.finditer(trace, start)]
            fetch = positions[1 + skip]
            parser_points = 2 * traced + 2 * ("compact14_parser" in self.symbols)
            normal_end = 2 + skip + 2 * parser_points
            missing_end = 2 + skip + parser_points
            private = len(guest.elf_provider_trace(self.symbols, 0, "dynamic", guest.EXPECTED["dynamic"][1]))
            done, prepare = positions[normal_end:normal_end + 2]
            finished, end = positions[normal_end + 2 + private:normal_end + 4 + private]
            failed, left = [m.start() for m in guest.TRACE.finditer(missing, index)][missing_end:missing_end + 2]
            changes = [
                trace[:entry] + trace[fetch:],
                trace[:fetch] + trace[prepare:],
                trace[:prepare] + trace[end:],
                trace[:finished] + trace[end:],
                trace.replace(guest.EXEC, guest.FETCH, 1),
                trace.replace(guest.FETCH, guest.ELF_PREPARE, 1),
                trace[:entry] + trace[entry:].replace("R9 =00000000000104e8", "R9 =00000000000104e7", 1),
                trace[:fetch] + trace[fetch:].replace("R9 =0000000000010000", "R9 =000000000000ffff", 1),
                trace[:done] + trace[done:].replace("RAX=0000000000000000", "RAX=0000000000000003", 1),
                trace[:prepare] + trace[prepare:].replace("RSI=0000000000001100", "RSI=0000000000001101", 1),
                trace[:finished] + trace[finished:].replace("RAX=fffffffffffffff8", "RAX=00000000fffffff8", 1),
                trace[:end] + trace[end:].replace("RAX=fffffffffffffff8", "RAX=0000000000000000", 1),
            ]
            for index, changed in enumerate(changes):
                with self.subTest(exec_result=index):
                    self.assertTrue(changed != trace, "mutation did not change exec trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "dynamic")
            changes = [
                missing[:left] + trace[prepare:end] + missing[left:],
                missing[:failed] + missing[failed:].replace("RAX=0000000000000003", "RAX=0000000000000000", 1),
                missing[:left] + missing[left:].replace("RAX=fffffffffffffffe", "RAX=00000000fffffffe", 1),
            ]
            for index, changed in enumerate(changes):
                with self.subTest(missing=index):
                    self.assertTrue(changed != missing, "mutation did not change missing-init trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, guest.MISSING)

        def test_stop_vector(self):
            if not self.flags["stopvector"]:
                return
            import disk_init_entry_vectors as vectors
            import disk_init_fault_stop as shared
            s = self.symbols
            for flag in ("stopvector", "bootvector", "framevector", "faultcall"):
                with self.subTest(stop_selector=flag), self.assertRaises(ValueError):
                    bind_transport(self.image, s, self.base, True, **{**self.flags, flag: False})
            direct = self.flags["direct_traps"]
            vector_site = (guest.DIRECT_TRAPS if direct else guest.HALTSTOP if self.flags["faultgate"]
                           else guest.STOPVECTOR)
            for name in (vectors.STOP, vectors.FRAME, vector_site, "stop_report_state", "exec_fetch_context"):
                with self.subTest(stop_root=name), self.assertRaises(ValueError):
                    shared.bind(self.image, {**s, name: s[name] + 8})
            self.assertEqual(vectors.bind_stop(self.image, s), vectors.STOP_DATA_SHA)
            if self.flags["haltstop"]:
                if direct:
                    end = s[guest.DIRECT_TRAPS]
                else:
                    self.assertEqual(s["stop_transfer_end"], s[guest.HALTSTOP] + 5)
                    end = s["stop_transfer_end"]
                size = len(shared.contract.transfer_wrapper(gate=self.flags["faultgate"]))
            else:
                self.assertEqual(s["stop_report_call_return"], s["halt_forever"])
                end, size = s["halt_forever"] + 4, 0x73
            raw = (args.build / "fault-stop.o").read_bytes()
            with self.assertRaises(ValueError):
                shared.contract.inspect_object(raw)
            image = deepcopy(self.image)
            if self.flags["bootpair"]:
                for address in (*range(s[guest.BOOTTAIL if self.flags["boottail"] else guest.BOOTPAIR], s["boot_flow_end"]),
                                *range(s[vector_site] if direct else
                                       s["fatal_trap" if self.flags["faultgate"] else "fatal_status"], s[vector_site])):
                    row = image["sections"][".text"]
                    data = bytearray(row["data"])
                    offset = address - row["address"]
                    data[offset] ^= 1
                    row["data"] = bytes(data)
                    with self.subTest(boot_pair_byte=address), self.assertRaises(ValueError):
                        shared.bind(image, s)
                    image = deepcopy(self.image)
            for section, first, end in ((".rodata", s[vectors.STOP], s[vectors.STOP] + vectors.STOP_EXTENT),
                                        (".text", s[vector_site], end),
                                        (".text", s[guest.STOP], s[guest.STOP] + size)):
                row = image["sections"][section]
                data = bytearray(row["data"])
                for address in range(first, end):
                    index = address - row["address"]
                    data[index] ^= 1
                    row["data"] = bytes(data)
                    with self.subTest(stop_byte=address), self.assertRaises(ValueError):
                        if first == s[guest.STOP]:
                            shared.contract.bind_images([image], s, raw)
                        else:
                            shared.bind(image, s)
                    data[index] ^= 1
            for case in ("dynamic", "ud2"):
                trace = (args.output / ("pc-" + case) / "trace.log").read_text()
                for _, expected in guest.stop_trace(s, case):
                    at, = [m.start() for m in guest.TRACE.finditer(trace) if int(m[3], 16) == expected["RIP"]]
                    after = next(guest.TRACE.finditer(trace, at + 1), None)
                    end = after.start() if after else len(trace)
                    for field, value in expected.items():
                        if field == "RIP":
                            continue
                        old, new = f"{field:<3}={value:016x}", f"{field:<3}={value ^ 1:016x}"
                        changed = trace[:at] + trace[at:end].replace(old, new, 1) + trace[end:]
                        self.assertNotEqual(changed, trace)
                        with self.subTest(stop_boundary=at, register=field, case=case), self.assertRaises(ValueError):
                            guest.check_trace(changed, s, case, stack_page=self.stack_page)

        def test_terminal_stop(self):
            if not self.flags["haltstop"]:
                return
            import disk_init_stop_transfer as transfer
            import disk_init_fault_stop as shared
            s = self.symbols
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "haltstop": False})
            for name in transfer.OBSOLETE:
                self.assertNotIn(name, s)
                with self.subTest(obsolete=name), self.assertRaises(ValueError):
                    transfer.bind(self.image, {**s, name: s[guest.STOP]})
            with self.assertRaises(ValueError):
                shared.contract.inspect_object((args.build / "fault-stop.o").read_bytes(), vector=True)
            for address in range(shared.contract.private(s) + 0x47e, shared.contract.terminal(s) + 4):
                image = deepcopy(self.image)
                section = image["sections"][".text"]
                data = bytearray(section["data"])
                data[address - section["address"]] ^= 1
                section["data"] = bytes(data)
                with self.subTest(stop_terminal=address), self.assertRaises(ValueError):
                    shared.contract.bind_images([image], s, (args.build / "fault-stop.o").read_bytes())
            proof = guest.strict_json((args.build / "fault.json").read_bytes())
            if self.flags["direct_traps"]:
                edge = proof["fatal_root_vectors"]
                sites = transfer.vector_edges(self.image, s, edge)
                self.assertEqual(len(sites), 256)
                for i in range(256):
                    changed = sites.copy()
                    changed[i] += 1
                    with self.subTest(vector=i), self.assertRaises(ValueError):
                        transfer.vector_edges(self.image, s, {**edge, "sites": changed})
                for field in ("target", "caller_debt", "return_address_bytes"):
                    with self.subTest(stop_edge=field), self.assertRaises(ValueError):
                        transfer.vector_edges(self.image, s, {**edge, field: edge[field] + 8})
            else:
                edge = proof["fatal_root_transfer"]
                transfer.edge({"transfers": [edge]}, s)
                for field in ("address", "target", "caller_debt", "return_address_bytes"):
                    with self.subTest(stop_edge=field), self.assertRaises(ValueError):
                        transfer.edge({"transfers": [{**edge, field: edge[field] + 8}]}, s)
            for case in ("dynamic", "ud2"):
                samples = dict(guest.callback_argument_samples(s, case))
                self.assertEqual([len(words) for words in samples.values()], [5, 1])
                for address, words in samples.items():
                    for i in range(len(words)):
                        words[i] ^= 1 << 32
                        with self.subTest(case=case, address=address, index=i), self.assertRaises(ValueError):
                            guest.check_callback_arguments(lambda a, count: samples[a][:count], s, case)
                        words[i] ^= 1 << 32

        def test_start32(self):
            if not self.flags["start32"]:
                return
            import re
            import disk_init_start32 as entry32
            s = self.symbols
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "start32": False})
            for name in (entry32.ENTRY, *entry32.LOCAL, *entry32.EXTERNAL):
                for key in ("value", "section"):
                    image = deepcopy(self.image)
                    image["symbols"][name][key] ^= 1
                    with self.subTest(name=name, key=key), self.assertRaises(ValueError):
                        entry32.bind(image, s)
            for index in range(len(entry32.CONTRACT)):
                image = deepcopy(self.image)
                row = image["sections"][entry32.ABI]
                raw = bytearray(row["data"])
                raw[index] ^= 1
                row["data"] = bytes(raw)
                with self.subTest(startup_abi=index), self.assertRaises(ValueError):
                    entry32.bind(image, s)
            rows = guest.start32_trace(s)
            self.assertEqual(len(rows), 10)
            for board in ("pc", "q35"):
                path = args.output / f"{board}-dynamic/trace.log"
                data = path.read_text()
                marks = list(guest.TRACE.finditer(data))
                for i, (_, registers) in enumerate(rows):
                    left, right = marks[i].start(), marks[i + 1].start()
                    with self.subTest(board=board, missing=i), self.assertRaisesRegex(ValueError, "trace count"):
                        guest.check_trace(data[:left] + data[right:], s, "dynamic", board=board)
                    for register, value in registers.items():
                        key = "EIP" if register == "RIP" else register
                        (item,) = re.finditer(r"\b" + key + r"\s*=([0-9a-f]+)", data[left:right], re.I)
                        self.assertEqual(int(item[1], 16), value)
                        altered = data[:left + item.start(1)] + f"{value ^ 1:x}" + data[left + item.end(1):]
                        with self.subTest(board=board, index=i, field=key), self.assertRaisesRegex(
                                ValueError, f"boundary {i} {register} differs"):
                            guest.check_trace(altered, s, "dynamic", board=board)

        def test_resident_boot(self):
            if not self.flags["bootview"]:
                return
            s = self.symbols
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "bootview": False})
            proof = guest.strict_json((args.build / "boot.json").read_bytes())
            origin = s["bootflow_private"]
            self.assertEqual(proof["bootflow_vector_reads"], [origin + offset for offset in guest.view.READS])
            self.assertEqual(proof["bootflow_wrapper_copies"], 0)
            self.assertEqual(proof["image_call_debt"], 440)
            self.assertNotIn("bootflow_image_return", s)
            samples = dict(guest.boot_record_samples(s, entered=True))
            self.assertNotIn(s["boot_top"] - 208, samples)
            self.assertEqual(samples[s["boot_top"] - 16], [s["stop_words"]])
            self.assertEqual(len(samples[s[guest.BOOT_ARGUMENTS]]), 16)
            for board in ("pc", "q35"):
                rows = guest.strict_json((args.output / (board + "-exit/result.json")).read_bytes())["boundaries"]
                by_pc = {row["RIP"]: row for row in rows}
                self.assertEqual(by_pc[origin]["RDI"], s[guest.BOOT_ARGUMENTS])
                self.assertEqual(by_pc[origin]["RSI"], s["boot_top"] - 56)
                self.assertEqual(by_pc[origin]["RSP"], s["boot_top"] - 72)

        def test_long_entry(self):
            if not self.flags["bootroot"]:
                return
            import disk_init_boot_transfer as tails
            s = self.symbols
            self.assertEqual(s["boot_flow_end"], s["trap_0"])
            self.assertEqual(s["user_context_request"] + 192, s[guest.BOOT_ARGUMENTS])
            with self.assertRaises(ValueError):
                bind_transport(self.image, s, self.base, True, **{**self.flags, "bootroot": False})
            for name in ("long64", "bootflow_arguments_site", guest.BOOTVECTOR, "bootflow_copy_site"):
                self.assertNotIn(name, self.image["symbols"])
                self.assertNotIn(name, s)
                with self.subTest(removed=name), self.assertRaises(ValueError):
                    tails.bind(self.image, {**s, name: s[guest.BOOTFLOW]})
            for name in ("loader_request_address", "boot_top", "user_context_request", guest.BOOT_ARGUMENTS):
                with self.subTest(root=name), self.assertRaises(ValueError):
                    tails.bind(self.image, {**s, name: s[name] + 8})
            sample = dict(guest.boot_record_samples(s, entered=True))
            sample[s["loader_request_address"]][0] += 8
            with self.assertRaisesRegex(ValueError, "physical boot record changed"):
                guest.check_boot_record_samples(lambda addr, count: sample[addr], s, entered=True)
            for board in ("pc", "q35"):
                case = "dynamic"
                path = args.output / f"{board}-{case}/trace.log"
                data = path.read_text()
                marks = list(guest.TRACE.finditer(data))
                begin = len(guest.start32_trace(s))
                for i in range(begin, begin + 2):
                    left, right = marks[i].start(), marks[i + 1].start()
                    for name, value in (("CS", 24), ("DS", 16), ("ES", 16), ("SS", 16)):
                        key = f"{name} ={value:04x}"
                        altered = data[:left] + data[left:right].replace(key, f"{name} =0000", 1) + data[right:]
                        with self.subTest(board=board, boundary=i, selector=name), self.assertRaisesRegex(
                                ValueError, f"boundary {i} {name} differs"):
                            guest.check_trace(altered, s, case, board=board)

        def test_terminal_boot(self):
            if not self.flags["boottail"]:
                return
            import disk_init_boot_transfer as tails
            from types import SimpleNamespace
            s = self.symbols
            for name in tails.REMOVED:
                self.assertNotIn(name, s)
                with self.subTest(obsolete=name), self.assertRaises(ValueError):
                    tails.bind(self.image, {**s, name: s[guest.BOOTTAIL]})
            proof = guest.strict_json((args.build / "boot.json").read_bytes())
            edges = proof["boot_transfer"]
            self.assertNotIn("bootflow_call_debt", proof)
            def check(links):
                root = dict(transfers=[links["entry"]], calls=[])
                wrapper = dict(transfers=[links["continuation"]], calls=[links["private_call"]], return_sites=0)
                analyzer = SimpleNamespace(functions={(s[guest.BOOTFLOW], "native"): wrapper})
                if self.flags["bootroot"]:
                    wrapper.update(entry_instructions=7, bytes=proof["maximum_stack_bytes"])
                    return tails.edges(analyzer, wrapper, s, protected=links["entry"], resident=self.flags["bootview"])
                return tails.edges(analyzer, root, s)
            self.assertEqual(edges, check(edges))
            for name, edge in edges.items():
                for field in set(edge) - {"bound"}:
                    changed = deepcopy(edges)
                    changed[name][field] += 8
                    with self.subTest(edge=name, field=field), self.assertRaises(ValueError):
                        check(changed)

        def test_stop_outcome(self):
            if not self.stopped:
                return
            stop_ends = ((guest.DIRECT_TRAPS, guest.TRAP_STUBS) if self.flags["direct_traps"] else
                         (guest.HALTSTOP, "stop_transfer_end") if self.flags["haltstop"]
                         else ("halt_forever", "stop_report_restore_return"))
            sites = (("trap_6", "stop_words") if self.flags["direct_traps"] else
                     ("fatal_trap", "stop_words") if self.flags["faultgate"] else
                     ("fault_publish_restore_return", "stop_report_arguments_site"))
            for field in (guest.BOOTTAIL if self.flags["boottail"] else "enter_call_return",
                          "stop_report_state", *stop_ends, *sites, guest.STOP):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            trace = self.trace
            points = [m.start() for m in guest.TRACE.finditer(trace)]
            if self.flags["stopvector"]:
                start, _, reporter, done, _, end = points[-6:]
                tag, status = "RDX", "RAX" if self.flags["haltstop"] else "RSI"
            else:
                start, reporter, done, end = points[-4:]
                tag, status = "R9 ", "R8 "
            changes = [
                trace[:start],
                trace[:reporter] + trace[end:],
                trace[:end],
                trace.replace(guest.STOP, guest.REPORT, 1),
                trace[:start] + trace[start:].replace(tag + "=0000000000000000", tag + "=0000000000000001", 1),
                trace[:start] + trace[start:].replace(status + "=fffffffffffffff8", status + "=00000000fffffff8", 1),
                trace[:reporter] + trace[reporter:].replace("RDI=0000000000000007", "RDI=000000000000000e", 1),
                trace[:done] + trace[done:].replace("RAX=0000000000000000", "RAX=0000000100000000", 1),
                trace[:end] + trace[end:].replace("RAX=0000000000000000", "RAX=0000000000000001", 1),
            ]
            for index, changed in enumerate(changes):
                with self.subTest(stop=index):
                    self.assertTrue(changed != trace, "mutation did not change stop trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "dynamic")

        def test_anon_context(self):
            if not self.context:
                return
            for field in (guest.CONTEXT_COPY, "user_context", "user_context_state", "user_context_request",
                          guest.native_callback.name(self.symbols), "syscall_top", "native_disk_init_timer_irq", "user_context_guard_return"):
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            for name, field in ((".data", guest.CONTEXT_COPY), (".rodata", "user_context_request")):
                image = deepcopy(self.image)
                section = image["sections"][name]
                data = bytearray(section["data"])
                data[self.symbols[field] - section["address"] + 79] ^= 1
                section["data"] = bytes(data)
                with self.assertRaises(ValueError):
                    bind_transport(image, self.symbols, self.base, True, **self.flags)
            trace = (args.output / "pc-exit/trace.log").read_text()
            index = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.CONTEXT)
            start, called, done, end = [m.start() for m in guest.TRACE.finditer(trace, index)][:4]
            changes = [
                trace[:start] + trace[called:],
                trace[:called] + trace[end:],
                trace[:done] + trace[end:],
                trace.replace(guest.CONTEXT, guest.STACK, 1),
                trace.replace(guest.USER_CONTEXT, guest.CONTEXT, 1),
                trace[:start] + trace[start:].replace("RDI=0000000000400270", "RDI=0000000000400278", 1),
                trace[:called] + trace[called:].replace("R9 =00000000000000c0", "R9 =00000000000000bf", 1),
            ]
            for i, changed in enumerate(changes):
                with self.subTest(context=i):
                    self.assertTrue(changed != trace, "mutation did not change context trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "exit", stack_page=self.stack_page)
            s = self.symbols
            request = [2, s["__kernel_start"], s["__kernel_end"], s[guest.native_callback.name(s)], s["syscall_stack"],
                       s["syscall_top"], s["user_context"], 0, s["native_disk_init_timer_irq"], s["irq_state"]]
            frame = [request[i] for i in (3, 5, 8, 9)] + [0] * 15 + [guest.ENTRY, 67, 514, guest.USER_RSP, 59]
            roots = {s["user_context_request"]: request, s[guest.CONTEXT_COPY]: request.copy(),
                     s["user_context_state"]: [1, 0], s["user_context"]: frame}

            def read(address, size):
                self.assertEqual(len(roots[address]), size)
                return roots[address]

            guest.context_observations(read, s, True)
            for address, values in roots.items():
                for i in range(len(values)):
                    with self.subTest(address=address, word=i):
                        values[i] ^= 1
                        with self.assertRaises(ValueError):
                            guest.context_observations(read, s, True)
                        values[i] ^= 1

        def test_loader_claim(self):
            s = self.symbols
            if "las_provider_entry" not in s:
                return
            import disk_init_loader_claim as claim
            report = guest.strict_json((args.build / "report.json").read_bytes())
            component = report["loader_context"]
            linked = {key: value for key, value in s.items() if key in self.image["symbols"]}
            sites = claim.bind(args.build, self.image, linked, component)
            self.assertEqual(sites, {key: s[key] for key in sites})
            for field in claim.evidence():
                altered = deepcopy(component)
                altered["loader_claim"][field] = "f" * 64
                with self.subTest(field=field), self.assertRaises(ValueError):
                    claim.bind(args.build, self.image, linked, altered)
            for key, address in sites.items():
                image = deepcopy(self.image)
                section = image["sections"][".text"]
                data = bytearray(section["data"])
                data[address - section["address"] - int(key.endswith("_return"))] ^= 1
                section["data"] = bytes(data)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    claim.bind(args.build, image, linked, component)
            trace = (args.output / "pc-exit/trace.log").read_text()
            markers = list(guest.TRACE.finditer(trace))
            points = [row for _, row in guest.pages_loader_trace(s) if row["RIP"] in sites.values()]
            self.assertEqual(len(points), 14)
            for row in points:
                index, = [j for j, item in enumerate(markers) if int(item[3], 16) == row["RIP"]]
                a, b = markers[index].start(), markers[index+1].start()
                for field, value in row.items():
                    before, after = f"{field}={value:016x}", f"{field}={value ^ 1:016x}"
                    changed = trace[:a] + trace[a:b].replace(before, after, 1) + trace[b:]
                    self.assertNotEqual(trace, changed)
                    with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "exit", stack_page=self.stack_page)

        def test_loader_context(self):
            if not self.loader:
                return
            roots = ("paging_request", "pml4", "loader_alias_retire_state", "loader_alias_retire_receipt",
                     "loader_alias_retire_guard_return", guest.DIRECT_TRAPS if self.flags["direct_traps"] else
                     "fatal_trap" if self.flags["faultgate"] else "fatal_status")
            if self.pages:
                arguments = "image_prepare_arguments_site" if self.imagecall else "elf_pages_arguments_site"
                roots += ("loader_request_address", arguments, guest.PAGES_LOADER,
                          "runtime_state", "startup", "USER_LOAD", "user_context_request")
            else:
                roots += ("elf_pages_guard_return", guest.LOADER)
            for field in roots:
                with self.subTest(root=field):
                    changed = dict(self.symbols)
                    changed[field] += 8
                    with self.assertRaises(ValueError):
                        bind_transport(self.image, changed, self.base, True, **self.flags)
            trace = (args.output / "pc-exit/trace.log").read_text()
            terminal = guest.VIEWS_LOADER if self.pages else guest.LOADER
            length = "0258" if self.pages else "0050"
            index = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == terminal)
            extra = 14 if "las_provider_entry" in self.symbols else 0
            rows = [m.start() for m in guest.TRACE.finditer(trace, index)][:4 + extra]
            start, called, done, end = rows[0], rows[1], rows[-2], rows[-1]
            changes = [
                trace[:start] + trace[called:],
                trace[:called] + trace[end:],
                trace[:done] + trace[end:],
                trace.replace(terminal, guest.ANON, 1),
                trace[:start] + trace[start:].replace("RSI=000000000000" + length, "RSI=000000000000004f", 1),
                trace[:called] + trace[called:].replace("CR3=000000000041f000", "CR3=000000000041f018", 1),
                trace[:done] + trace[done:].replace("RAX=0000000000000000", "RAX=0000000100000000", 1),
                trace[:end] + trace[end:].replace("RAX=0000000000000000", "RAX=0000000000000001", 1),
            ]
            for i, changed in enumerate(changes):
                with self.subTest(loader=i):
                    self.assertTrue(changed != trace, "mutation did not change loader trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "exit", stack_page=self.stack_page)
            s = self.symbols
            cr3 = s["pml4"]
            receipt = [1, 0, 0x31303052444C4B48, 1, cr3, 0x610000, 5, cr3, cr3, 0]
            roots = {s["loader_alias_retire_state"]: receipt, cr3 + 12416: [0] * 5}

            def read(address, size):
                self.assertEqual(len(roots[address]), size)
                return roots[address]

            guest.loader_observations(read, s, True)
            for address, values in roots.items():
                for i in range(len(values)):
                    with self.subTest(address=address, word=i):
                        values[i] ^= 1
                        with self.assertRaises(ValueError):
                            guest.loader_observations(read, s, True)
                        values[i] ^= 1

        def test_image_transport(self):
            if not self.imagecall:
                return
            import disk_init_image_prepare as owner
            s = self.symbols
            raw = (args.build / "image-prepare.o").read_bytes()
            returns = owner.verify([self.image], s, raw)
            self.assertEqual(returns, [s["exec_result_call_return"], s["pages_loader_call_return"]])
            sites = owner.SITES if not self.nested else (owner.SITES[0], *owner.SITES[3:])
            for name in (*sites, *owner.EXTERNAL):
                with self.subTest(site=name), self.assertRaises(ValueError):
                    owner.verify([self.image], {**s, name: s[name] + 1}, raw)
            ranges = [(s["image_prepare_arguments_site"], s["loader_alias_retire_guard_return"])]
            for offset, _ in owner.READS:
                first = s[guest.IMAGE_PREPARE] + offset
                ranges.append((first, first + 14))
            for first, end in ranges:
                for address in range(first, end):
                    image = deepcopy(self.image)
                    text = image["sections"][".text"]
                    changed = bytearray(text["data"])
                    changed[address - text["address"]] ^= 1
                    text["data"] = bytes(changed)
                    with self.subTest(address=address), self.assertRaises(ValueError):
                        owner.verify([image], s, raw)
            sections = guest.elf(raw)["sections"]
            for name in (owner.contract.SECTION, ".rela.text"):
                section = sections[name]
                for index in range(0, section["size"], 8):
                    changed = bytearray(raw)
                    changed[section["offset"] + index] ^= 1
                    with self.subTest(section=name, index=index), self.assertRaises(ValueError):
                        owner.verify([self.image], s, bytes(changed))
            for case in ("exit", "dynamic", guest.MISSING, guest.MISSING_VFS):
                data = (args.output / ("pc-" + case) / "trace.log").read_text()
                stack = self.stack_page if case == "exit" else None
                guest.check_trace(data, s, case, stack_page=stack)
                status = 0 if case == "exit" else guest.EXPECTED[case][1] if case == "dynamic" else guest.ENOENT
                markers = list(guest.TRACE.finditer(data))
                for label, values in guest.image_trace(s) + guest.image_return(s, status):
                    point = values["RIP"]
                    index, = [i for i, marker in enumerate(markers) if int(marker[3], 16) == point]
                    a = markers[index].start()
                    b = markers[index + 1].start() if index + 1 < len(markers) else len(data)
                    with self.assertRaises(ValueError):
                        guest.check_trace(data[:a] + data[b:], s, case, stack_page=stack)
                    for key, value in values.items():
                        with self.subTest(case=case, point=point, key=key):
                            before, after = f"{key:3}={value:016x}", f"{key:3}={value ^ (1 << 32):016x}"
                            section = data[a:b].replace(before, after, 1)
                            self.assertNotEqual(section, data[a:b])
                            with self.assertRaises(ValueError):
                                guest.check_trace(data[:a] + section + data[b:], s, case, stack_page=stack)

        def test_block_pages(self):
            s = self.symbols
            if "page_pages_private" not in s:
                return
            import disk_init_block_pages as group
            report = guest.strict_json((args.build / "report.json").read_bytes())
            component = report["pages_loader"]
            linked = {key: value for key, value in s.items() if key in self.image["symbols"]}
            sites = group.bind(args.build, self.image, linked, component)
            self.assertEqual(sites, {key: s[key] for key in sites})
            for i, kind in enumerate(group.KINDS):
                raw = group.checked_object(args.build, i)
                ref = (args.build / ("compact14-" + kind + ".o")).read_bytes()
                proof = guest.strict_json((args.build / ("block14-" + kind + ".json")).read_bytes())
                self.assertEqual(group.blocks.compare(ref, raw, kind), proof)
                for field in group.evidence()["providers"][kind]:
                    wrong = deepcopy(component)
                    wrong["block14_pages"]["providers"][kind][field] = 0
                    with self.subTest(kind=kind, field=field), self.assertRaises(ValueError):
                        group.bind(args.build, self.image, linked, wrong)
            for key, address in sites.items():
                for off in (-5, -1) if "_return" in key else (0, 7):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address + off - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(key=key, offset=off), self.assertRaises(ValueError):
                        group.bind(args.build, image, linked, component)

        def test_pages_loader(self):
            if not self.pages:
                return
            s = self.symbols
            trace = (args.output / "pc-exit/trace.log").read_text()
            start = next(m.start() for m in guest.TRACE.finditer(trace) if m[6] == guest.PAGES_LOADER)
            extended = []
            if "page_pages_private" in s:
                extended = guest.pages_loader_trace(s)[2:40]
                self.assertEqual(len(extended), 38)
                self.assertEqual(extended[-1][1]["RIP"], s["page_pages_private_return"])
            extra = 14 if "las_provider_entry" in s else 0
            offsets = [m.start() for m in guest.TRACE.finditer(trace, start)][:9 + len(extended) + extra]
            changes = [trace[:a] + trace[b:] for a, b in zip(offsets, offsets[1:])]
            for i, (_, expected) in enumerate(extended, 2):
                a, b = offsets[i:i + 2]
                for field, value in expected.items():
                    before = f"{field:<3}={value:016x}"
                    after = f"{field:<3}={value ^ 1:016x}"
                    changes.append(trace[:a] + trace[a:b].replace(before, after, 1) + trace[b:])
            for i, name, old in ((0, "RSI", 600), (1, "RSI", 512), (1, "R8 ", 0x610000),
                                 (1, "R9 ", 20480), (2, "RAX", 0), (3, "RCX", 66792),
                                 (3, "RDX", 0x4c11d0), (6, "RAX", 0), (7, "RAX", 0)):
                if i >= 5:
                    i += extra
                if i >= 2:
                    i += len(extended)
                a, b = offsets[i:i + 2]
                before, after = f"{name}={old:016x}", f"{name}={old ^ (1 << 32):016x}"
                changes.append(trace[:a] + trace[a:b].replace(before, after, 1) + trace[b:])
            for i, changed in enumerate(changes):
                with self.subTest(page_boundary=i):
                    self.assertTrue(trace != changed, "page trace was not altered")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, s, "exit", stack_page=self.stack_page)
            for entered in (True, False):
                state = [0] * 32
                state[10] = state[11] = state[26] = 5 * int(entered)
                roots = {s["loader_request_address"]: [s["user_context_request"]],
                         s["elf_pages_state"]: [int(entered), 0]}

                def read(address, size):
                    self.assertEqual(size, len(roots[address]))
                    return roots[address]

                guest.page_observations(read, s, state, entered)
                for values in (*roots.values(), state):
                    for i in ((10, 11, 26) if values is state else range(len(values))):
                        with self.subTest(entered=entered, words=len(values), word=i):
                            values[i] ^= 1
                            with self.assertRaises(ValueError):
                                guest.page_observations(read, s, state, entered)
                            values[i] ^= 1

        def test_cpu_and_order(self):
            first, second, *_ = guest.TRACE.finditer(self.trace)
            changes = [
                self.trace[second.start():],
                self.trace[first.start():second.start()] + self.trace,
                self.trace.replace("Trace 0:", "Trace 1:", 1),
                self.trace.replace("CPL=0", "CPL=3", 1),
                self.trace.replace("R9 =000000000002cfb0", "R9 =000000000002cfaf", 1)
                if self.capture else self.trace.replace("RCX=000000000043d000", "RCX=000000000043cff8", 1),
                self.trace.replace("RAX=fffffffffffffff8", "RAX=00000000fffffff8"),
            ]
            if self.coordinated or self.combined:
                changes += [self.trace.replace("RSI=000000000002cfb0", "RSI=000000000002cfaf", 1),
                            self.trace.replace("RDI=0000000000429000", "RDI=0000000000428ff8", 1),
                            self.trace.replace(guest.PUBLISH, guest.ALLOCATE, 1)]
            if self.activated or self.combined:
                changes += [self.trace.replace(guest.PIC, guest.RELOAD, 1),
                            self.trace.replace(guest.PREPARE, guest.PIC, 1),
                            self.trace.replace("RDI=000000000041f000", "RDI=000000000041f008", 1),
                            self.trace.replace("CR3=000000000041f000", "CR3=000000000041f018"),
                            self.trace.replace("RDX=00000000005f0000", "RDX=00000000005f0001")]
            if self.combined:
                changes += [self.trace.replace("RCX=00000000000001d0", "RCX=00000000000001cf", 1),
                            self.trace.replace("RDX=00000000004c1460", "RDX=00000000004c1468", 1)]
            if self.phase:
                changes += [self.trace.replace(guest.ADMIT, guest.SYMBOL, 1),
                            self.trace.replace("RSI=0000000000100000", "RSI=00000000000fffff", 1)]
            for i, changed in enumerate(changes):
                with self.subTest(change=i):
                    self.assertTrue(changed != self.trace, "mutation did not change the trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(changed, self.symbols, "dynamic")
            with self.assertRaises(ValueError):
                guest.check_trace(self.trace, self.symbols, "bad-magic")

        def test_block_memory(self):
            s = self.symbols
            if "memory_owner_private" not in s:
                return
            import disk_init_block_memory as memory
            report = guest.strict_json((args.build / "report.json").read_bytes())
            component = report["capture_admit"]
            sites = memory.bind(args.build, self.image, s, component)
            self.assertEqual(sites, {key: s[key] for key in sites})
            for i, kind in enumerate(memory.KINDS):
                raw = memory.checked_object(args.build, i)
                old = (args.build / "native" / memory.ARCHIVE[i]).read_bytes()
                prefix = args.build / ("boot-memory-" + kind)
                prior = prefix.with_suffix(".compact.o").read_bytes()
                proof = guest.strict_json(prefix.with_suffix(".json").read_bytes())
                self.assertEqual(proof, memory.compare(i, old, prior, raw))
                for field in component["block12_memory"]["providers"][kind]:
                    wrong = deepcopy(component)
                    wrong["block12_memory"]["providers"][kind][field] = 0
                    with self.subTest(kind=kind, field=field), self.assertRaises(ValueError):
                        memory.bind(args.build, self.image, s, wrong)
                wrong = deepcopy(component)
                wrong["admitted_object_sha256"][i + 1] = memory.pins("archived_sha256")[i]
                with self.subTest(admitted=kind), self.assertRaises(ValueError):
                    memory.bind(args.build, self.image, s, wrong)
            for key, address in sites.items():
                for offset in (-5, -1) if key.endswith("_return") else (0, 7):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address + offset - section["address"]] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(key=key, offset=offset), self.assertRaises(ValueError):
                        memory.bind(args.build, image, s, component)
            for board, case in (("pc", "dynamic"), ("q35", "low-admit")):
                folder = args.output / (board + "-" + case)
                if not folder.exists():
                    continue
                data = (folder / "trace.log").read_text()
                markers = list(guest.TRACE.finditer(data))
                addresses = {*sites.values(), *(s[k] for k in memory.SYMBOLS[1:])}
                targets = [i for i, m in enumerate(markers) if int(m[3], 16) in addresses]
                self.assertEqual(len(targets), 62 if case == "low-admit" else 66)
                for i in targets:
                    a, b = markers[i].start(), markers[i+1].start()
                    with self.subTest(board=board, memory_boundary=i), self.assertRaises(ValueError):
                        guest.check_trace(data[:a] + data[b:], s, case, board=board)
                    if markers[i][6] in memory.SYMBOLS[1:]:
                        text = data[a:b]
                        address = int(markers[i][3], 16)
                        # Both public entry and the private return carry the
                        # public symbol. R9 is live only at the call boundary.
                        entry = address in {s[k] for k in memory.SYMBOLS[1:]}
                        register = "R9 " if entry else "RAX"
                        field = re.search(register + r"=(\w{16})", text)
                        self.assertIsNotNone(field)
                        changed = text[:field.start(1)] + f"{int(field[1], 16) ^ 1:016x}" + text[field.end(1):]
                        with self.subTest(board=board, memory_register=register, site=i), self.assertRaises(ValueError):
                            guest.check_trace(data[:a] + changed + data[b:], s, case, board=board)

        def test_block_pmm(self):
            s = self.symbols
            if "block12_pmm" not in s:
                return
            import disk_init_block12 as blocks
            import disk_init_compact_pmm as pmm
            report = guest.strict_json((args.build / "report.json").read_bytes())
            component = report["boot_resources"]
            self.assertEqual(s["block12_pmm"], s["pmm_coordinator_private"])
            for key in ("compact_pmm", "block12_pmm", "block12_claim"):
                wrong = deepcopy(component)
                del wrong[key]
                with self.subTest(missing=key), self.assertRaises(ValueError):
                    pmm.bind(args.build, self.image, s, wrong)
            for kind, provider in zip(pmm.KINDS, blocks.PMM, strict=True):
                raw = blocks.checked_object(args.build, component, provider)
                old = (args.build / ("compact-pmm-" + kind + ".o")).read_bytes()
                proof = guest.strict_json((args.build / ("block12-" + provider + ".json")).read_bytes())
                self.assertEqual(proof, blocks.compare(old, raw, provider))
                for field in blocks.evidence(provider):
                    wrong = deepcopy(component)
                    wrong["block12_pmm"][kind][field] = 0
                    with self.subTest(kind=kind, field=field), self.assertRaises(ValueError):
                        pmm.bind(args.build, self.image, s, wrong)
                wrong = deepcopy(component)
                del wrong["block12_pmm"][kind]
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    pmm.bind(args.build, self.image, s, wrong)
            original = {key: value for key, value in s.items() if key != "block12_pmm"}
            for board in ("pc", "q35"):
                data = (args.output / (board + "-dynamic") / "trace.log").read_text()
                with self.subTest(board=board), self.assertRaises(ValueError):
                    guest.check_trace(data, original, "dynamic", board=board)

        def test_compact_pmm(self):
            s = self.symbols
            if "pmm_coordinator_private" not in s:
                return
            import disk_init_compact_pmm as pmm
            import disk_init_compact_memory as allocation
            component = json.loads((args.build / "report.json").read_text())["boot_resources"]
            sites = pmm.bind(args.build, self.image, s, component)
            self.assertEqual(sites, {key: s[key] for key in sites})
            for key in ("compact_pmm", "compact12_claim", "compact_memory"):
                wrong = deepcopy(component)
                del wrong[key]
                with self.subTest(missing_provider=key), self.assertRaises(ValueError):
                    allocation.bind(args.build, self.image, s, wrong)
            for kind, name in zip(pmm.KINDS, pmm.SYMBOLS, strict=True):
                with self.subTest(pmm_symbol=name), self.assertRaises(ValueError):
                    pmm.bind(args.build, self.image, {**s, name: s[name] + 1}, component)
                for field in component["compact_pmm"][kind]:
                    wrong = deepcopy(component)
                    wrong["compact_pmm"][kind][field] = 0
                    with self.subTest(pmm=kind, field=field), self.assertRaises(ValueError):
                        pmm.bind(args.build, self.image, s, wrong)
            for key, address in sites.items():
                for offset in (range(-5, 1) if key.endswith("_return") else range(11)):
                    image = deepcopy(self.image)
                    section = image["sections"][".text"]
                    data = bytearray(section["data"])
                    data[address - section["address"] + offset] ^= 1
                    section["data"] = bytes(data)
                    with self.subTest(pmm_site=key, byte=offset), self.assertRaises(ValueError):
                        pmm.bind(args.build, image, s, component)
            for board, other in (("pc", "q35"), ("q35", "pc")):
                data = (args.output / (board + "-dynamic") / "trace.log").read_text()
                guest.check_trace(data, s, "dynamic", board=board)
                with self.subTest(firmware_board=board), self.assertRaises(ValueError):
                    guest.check_trace(data, s, "dynamic", board=other)

        def test_compact_memory(self):
            if not self.combined:
                return
            import disk_init_compact_memory as allocation
            s = self.symbols
            component = json.loads((args.build / "report.json").read_text())["boot_resources"]
            returns = allocation.bind(args.build, self.image, s, component)
            for name in (guest.ALLOCATE, guest.PMM, guest.CLAIM):
                with self.assertRaises(ValueError):
                    allocation.bind(args.build, self.image, {**s, name: s[name] + 1}, component)
            if "compact_memory" not in component:
                return
            self.assertEqual(returns, [s["memory_pmm_return"], s["memory_claim_return"]])
            wrong = deepcopy(component)
            del wrong["compact_memory"]
            with self.assertRaises(ValueError):
                allocation.bind(args.build, self.image, s, wrong)
            for key in allocation.evidence():
                wrong = deepcopy(component)
                wrong["compact_memory"][key] = "0" * 64
                with self.assertRaises(ValueError):
                    allocation.bind(args.build, self.image, s, wrong)
            for case in ("dynamic", "low-claim"):
                path = args.output / ("pc-" + case) / "trace.log"
                if case == "low-claim" and not path.exists():
                    continue
                data = path.read_text()
                guest.check_trace(data, s, case)
                start = next(m.start() for m in guest.TRACE.finditer(data) if m[6] == guest.PMM)
                markers = [m.start() for m in guest.TRACE.finditer(data, start)]
                rows = guest.startup_trace(s, memory_refusal=case == "low-claim")
                first = next(i for i, (name, _) in enumerate(rows) if name == guest.PMM)
                last = next(i for i, (_, row) in enumerate(rows) if row["RIP"] == s["memory_claim_return"])
                for i, (_, expected) in enumerate(rows[first:last + 1]):
                    a, b = markers[i:i + 2]
                    with self.assertRaises(ValueError):
                        guest.check_trace(data[:a] + data[b:], s, case)
                    for name, value in expected.items():
                        with self.subTest(case=case, index=i, register=name):
                            old = f"{name:3}={value:016x}"
                            new = f"{name:3}={value ^ (1 << 32):016x}"
                            section = data[a:b].replace(old, new, 1)
                            self.assertNotEqual(section, data[a:b])
                            with self.assertRaises(ValueError):
                                guest.check_trace(data[:a] + section + data[b:], s, case)

        def test_refusal_traces(self):
            if not self.combined or not (args.output / "pc-low-admit").exists():
                return
            traces = {name: (args.output / f"pc-{name}/trace.log").read_text()
                      for name in guest.LOW_MEMORY}
            for name, trace in traces.items():
                guest.check_trace(trace, self.symbols, name)
            admit, claim = traces["low-admit"], traces["low-claim"]
            status = f"RAX={guest.ENOMEM:016x}"
            normal = list(guest.TRACE.finditer(self.trace))
            publish = next(i for i, row in enumerate(normal) if row[6] == guest.PUBLISH)
            extra = self.trace[normal[publish].start():normal[publish + 1].start()]
            changes = [
                ("low-admit", admit.replace(status, "RAX=0000000000000000")),
                ("low-admit", claim),
                ("low-claim", claim.replace(status, "RAX=00000000fffffff4", 1)),
                ("low-claim", claim.replace(status, "RAX=0000000000000000")),
                ("low-claim", claim + extra),
                ("low-claim", admit),
            ]
            for index, (case, trace) in enumerate(changes):
                with self.subTest(refusal=index):
                    self.assertTrue(trace != traces[case], "refusal mutation did not change trace")
                    with self.assertRaises(ValueError):
                        guest.check_trace(trace, self.symbols, case)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    if not unittest.TextTestRunner().run(suite).wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="saved guest campaign")
    controls(parser.parse_args())
