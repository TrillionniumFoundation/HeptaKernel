#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real host ELF checks for runtime107; no kernel execution or runtime credit."""
from __future__ import annotations
from pathlib import Path
import shutil
import json
import struct
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_uname_runtime107_v1 as author
import build_disk_init_uname_runtime107_v1 as composer
PREDECESSOR="native_disk_init_usercopy_frame"
OWNER_REPORT=None

def run(arguments,descriptors=()):
    result=subprocess.run(list(map(str,arguments)),env={"PATH":""},capture_output=True,
                          pass_fds=descriptors,timeout=30)
    if result.returncode: raise AssertionError(result.stderr.decode(errors="replace"))
    return result.stdout

def relocations(parsed):
    rows=[]
    for name,section in parsed["sections"].items():
        if section["type"]!=4: continue
        assert section["stride"]==24
        for at in range(0,section["size"],24):
            offset,info,addend=struct.unpack_from("<QQq",section["data"],at)
            rows.append((name,offset,info&0xffffffff,parsed["records"][info>>32]["name"],addend))
    return rows

class Runtime107Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assembler,cls.linker=shutil.which("as"),shutil.which("ld")
        if cls.assembler is None or cls.linker is None: raise RuntimeError("GNU as and ld are required")
        cls.source=author.check()

    def test_real_observer_changes_only_one_call_relocation(self):
        with tempfile.TemporaryDirectory(prefix="uname107-observer-") as output:
            output=Path(output); objects=[]
            for name,source in (("old",author.previous.TARGET),("new",author.BOOT)):
                target=output/(name+".o");run([self.assembler,"--64","-o",target,source])
                objects.append(composer.native.object_elf(target.read_bytes()))
            before,after=objects
            allocated=lambda obj:{n:dict({k:r[k] for k in ("type","flags","size","alignment")},
                                        data=r["data"] if r["type"]!=8 else None)
                                  for n,r in obj["sections"].items() if r["flags"]&2}
            self.assertEqual(allocated(before),allocated(after))
            self.assertEqual((set(before["symbols"])-{PREDECESSOR})|{author.EXPORT},set(after["symbols"]))
            for name,row in before["symbols"].items():
                target=author.EXPORT if name==PREDECESSOR else name
                self.assertEqual(dict(row,name=target),after["symbols"][target])
            old,new=relocations(before),relocations(after)
            changed=[(a,b) for a,b in zip(old,new,strict=True) if a!=b]
            self.assertEqual(len(changed),1)
            a,b=changed[0];self.assertEqual(a[3],PREDECESSOR)
            self.assertEqual(b,(*a[:3],author.EXPORT,a[4]))
            self.assertEqual((b[2],b[4]),(4,-4))
            self.assertEqual(sum(r[3]=="native_disk_init_user_entry_state" for r in new),2)

    def test_real_linker_metadata_ownership_and_explicit_order(self):
        with tempfile.TemporaryDirectory(prefix="uname107-linker-") as output:
            output=Path(output);paths=[]
            for n in range(7):
                source,target=output/f"{n}.S",output/f"{n}.o"
                entry=(".global _start\n.set _start,fixture0\n"
                       ".global boot_stack,boot_top,fault_stack,fault_top,syscall_stack,syscall_top,irq_stack,irq_top\n"
                       ".set boot_stack,0\n.set boot_top,65536\n.set fault_stack,0\n.set fault_top,16384\n"
                       ".set syscall_stack,0\n.set syscall_top,262144\n.set irq_stack,0\n.set irq_top,262144\n") if n==0 else ""
                metadata=('.section .hia.abi,"",@progbits\n.byte 201\n'
                          '.section .hia.uabi,"",@progbits\n.byte 202\n') if n==0 else (
                    f'.section {".hia.uabi" if n==5 else ".hia.abi"},"",@progbits\n.byte {n}\n')
                source.write_text(f".text\n.global fixture{n}\n.type fixture{n},@function\n"
                                  f"fixture{n}:\n.byte 0xc3\n.size fixture{n},.-fixture{n}\n"
                                  +entry+metadata+'.section .note.GNU-stack,"",@progbits\n')
                run([self.assembler,"--64","-o",target,source]);paths.append(target)
            with composer.uname.sealed_objects(paths,[composer.identity(p)["sha256"] for p in paths]) as sealed:
                script,image=output/"fixture.ld",output/"fixture.elf"
                script.write_bytes(author.linker_bytes(list(sealed["descriptors"])[1:]))
                run([self.linker,"-nostdlib","-z","noexecstack","-z","max-page-size=0x1000",
                     "-T",script,"-o",image,*sealed["paths"]],sealed["descriptors"])
            parsed=composer.native.image_elf(image.read_bytes())
            names=[".hia.anon_config",".hia.paging_config",".hia.memory_commit",".hia.user_entry",
                   author.OWNED_SECTION,author.OWNER_SECTION]
            for n,name in enumerate(names,1):
                section=parsed["sections"][name]
                self.assertEqual((section["data"],section["flags"],section["address"]),(bytes([n]),0,0))
            self.assertEqual(parsed["sections"][".hia.abi"]["data"],b"\xc9")
            self.assertEqual(parsed["sections"][".hia.uabi"]["data"],b"\xca")
            starts=[parsed["symbols"][f"fixture{n}"]["value"] for n in range(7)]
            self.assertEqual(starts,sorted(set(starts)))

    def test_descriptor_collisions_unsealed_inputs_and_wrong_selectors_refused(self):
        descriptors=list(range(10,117)); selected={"object_sha256":["fixture"]*107}
        sealed=dict(native_descriptors=descriptors,host_descriptors=[117,118],native_seals=15,
                    host_seals=15,object_sha256=selected["object_sha256"])
        script=author.linker_bytes(descriptors[101:])
        self.assertTrue(composer.descriptor_binding(sealed,selected,script)["singleton_selectors"])
        for field,value in (("native_seals",7),("host_seals",0),("host_descriptors",[116,118]),
                            ("native_descriptors",[True]+descriptors[1:])):
            with self.subTest(field=field),self.assertRaises(ValueError):
                composer.descriptor_binding(dict(sealed,**{field:value}),selected,script)
        with self.assertRaises(ValueError):
            composer.descriptor_binding(sealed,selected,script.replace(b"[1][1][1]",b"[1][1][2]",1))

    def test_inexact_source_derivation_refused(self):
        for raw in (b"before before",b"unrelated",b"before after"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                author.transform(raw,[("before","after",1)])
        for name in ("complete_runtime105_boot_inverse","complete_cold_memory_proof_inverse",
                     "complete_bootcall_proof_inverse"):
            self.assertTrue(self.source[name])

    def test_old_runtime_and_false_acceptance_refused(self):
        valid=dict(schema=composer.SCHEMA,status="BUILT",native_linked_object_count=107,
                   full_linux_acceptance="HOLD",hia_compiler_invocations=0,new_native_calls=0,guest_executions=0,
                   **dict.fromkeys(composer.FALSE_CLAIMS,False))
        for change in (dict(schema="heptakernel.disk-init-uname-owned-runtime.v1"),
                       dict(native_linked_object_count=103),dict(full_linux_acceptance="PASS"),
                       dict(runtime_qualified=True),dict(guest_executions=1),
                       dict(executable={"image_frozen_monotonic_ns":0}),
                       dict(executable={"image_frozen_monotonic_ns":-1}),
                       dict(executable={"image_frozen_monotonic_ns":True})):
            with self.subTest(change=change),self.assertRaises(ValueError):
                composer.verify(dict(valid,**change))

    def test_real_native_owner_graph_refuses_object_and_library_mutations(self):
        if OWNER_REPORT is None: self.skipTest("Supply --owner-report for original native evidence")
        report=json.loads(Path(OWNER_REPORT).read_bytes())
        binder=composer.owner_binding
        self.assertEqual(binder.binding(report)["status"],"BOUND")
        raws=[Path(row["path"]).read_bytes() for row in report["build"]["objects"]]
        shared=Path(report["build"]["library"]["path"]).read_bytes()
        self.assertEqual(binder.shared_bindings(raws,shared),report["build"]["graph"]["linked"]["bindings"])
        for number,raw in enumerate(raws):
            section=binder.elf(raw)["sections"][".text"]
            changed=bytearray(raw);changed[section["offset"]+section["size"]-1]^=1
            altered=raws[:];altered[number]=bytes(changed)
            with self.subTest(object=number),self.assertRaises(ValueError):
                binder.shared_bindings(altered,shared)
        parsed=binder.elf(shared)
        for name in (".text",".hia.abi"):
            changed=bytearray(shared);changed[parsed["sections"][name]["offset"]]^=1
            with self.subTest(shared_section=name),self.assertRaises(ValueError):
                binder.shared_bindings(raws,bytes(changed))

    def test_uts_input_cannot_claim_linux_acceptance(self):
        with tempfile.TemporaryDirectory(prefix="uname107-scope-") as output:
            path=Path(output)/"report.json"
            path.write_text('{"schema":"heptakernel.uname64-initial-native.v1","status":"PASS",'
                            '"full_linux_acceptance":"PASS"}')
            with self.assertRaises(ValueError): composer.select_owner(path)

    def test_source_and_input_output_overlap_refused_before_writes(self):
        for output in (ROOT/"new-output",ROOT.parent):
            with self.subTest(output=output),self.assertRaises(ValueError):
                composer.safe_output(output,())
        with tempfile.TemporaryDirectory(prefix="uname107-output-") as name:
            root=Path(name);report=root/"report.json";report.write_text("{}")
            with self.assertRaises(ValueError): composer.safe_output(root/"nested",(report,))
            self.assertFalse((root/"nested").exists())

if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser(add_help=False)
    parser.add_argument("--owner-report",type=Path)
    arguments,remaining=parser.parse_known_args()
    OWNER_REPORT=arguments.owner_report
    unittest.main(argv=[sys.argv[0],*remaining])
