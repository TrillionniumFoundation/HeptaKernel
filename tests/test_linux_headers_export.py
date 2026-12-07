#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host fixtures for actual-header export provenance and replay boundaries."""
import importlib.util
import json
import lzma
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("headers_export", ROOT / "tools/linux_headers_export.py")
EXP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EXP)


def put(root, name, data):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    return p


class HeadersExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="headers-export-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.build = self.root / "build"
        self.installed = self.root / "installed"
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        sources = {"Makefile": b"VERSION = 7\n",
                   "scripts/headers_install.sh": b"# fixture identity, never executed\n",
                   "include/uapi/linux/example.h": b"#define EXPORTED 1\n",
                   "include/uapi/linux/omitted.h": b"#define OMITTED 1\n"}
        self.inputs = {}
        for path, content in sources.items():
            p = put(self.source, path, content)
            p.chmod(0o644)
            self.inputs[path] = {"path": path, "oid": EXP.SOURCE.TREE.git_object_oid(b"blob", content),
                                 "mode": "100644", "bytes": len(content), "sha256": EXP.sha(content)}
        artifact = EXP.write_rows(self.evidence / "source-inputs.jsonl.xz", list(self.inputs.values()))
        EXP.write_json(self.evidence / "source-preparation.json",
                       {"source_inputs": artifact, "source_input_count": len(self.inputs)})
        self.make_header("linux/example.h", b"#define EXPORTED 1\n",
                         str(self.source / "include/uapi/linux/example.h"))
        put(self.build, "include/generated/uapi/linux/version.h", b"#define LINUX_VERSION_CODE 459524\n")
        self.make_header("linux/version.h", b"#define LINUX_VERSION_CODE 459524\n",
                         "include/generated/uapi/linux/version.h")
        self.log = ("make -f " + str(self.source / "scripts/Makefile.headersinst") + " obj=include/uapi\n"
                    "UPD include/generated/uapi/linux/version.h\n")

    def make_header(self, relative, content, original):
        target = put(self.build, "usr/include/" + relative, content)
        put(self.installed, "include/" + relative, content)
        command = ("savedcmd_usr/include/" + relative + " := sh " +
                   str(self.source / "scripts/headers_install.sh") + " " + original +
                   " usr/include/" + relative + "\n")
        target.with_name("." + target.name + ".cmd").write_text(command)

    def collect(self):
        return EXP.collect_export(self.source, self.build, self.installed, self.inputs, self.log)

    def test_source_manifest_rehash_and_extra_file_detection(self):
        _, found = EXP.load_source(self.source, self.evidence)
        self.assertEqual(set(found), set(self.inputs))
        put(self.source, "untracked-poison.h", b"poison")
        with self.assertRaisesRegex(ValueError, "path set/count mismatch"):
            EXP.load_source(self.source, self.evidence)

    def test_source_content_poisoning_rejected(self):
        put(self.source, "Makefile", b"tampered")
        with self.assertRaisesRegex(ValueError, "source identity mismatch"):
            EXP.load_source(self.source, self.evidence)

    def test_source_selector_keeps_headers_and_excludes_kernel_bodies(self):
        for path in ["Makefile", "scripts/unifdef.c", "scripts/basic/fixdep.c",
                     "include/uapi/linux/a.h", "arch/x86/include/uapi/asm/a.h",
                     "arch/x86/entry/syscalls/syscall_64.tbl", "arch/x86/Makefile"]:
            self.assertTrue(EXP.source_selected(path, {"x86"}), path)
        for path in ["kernel/fork.c", "drivers/net/ethernet/e1000/e1000_main.c",
                     "arch/arm64/include/uapi/asm/a.h", "arch/x86/kernel/entry.c"]:
            self.assertFalse(EXP.source_selected(path, {"x86"}), path)
        self.assertTrue(EXP.source_selected("arch/arm64/tools/syscall_64.tbl", {"arm64"}))
        self.assertFalse(EXP.source_selected("arch/arm64/tools/sysreg", {"arm64"}))

    def add_table_symlink(self):
        target = "scripts/syscall.tbl"
        data = b"0 common read sys_read\n"
        put(self.source, target, data).chmod(0o644)
        self.inputs[target] = {"path": target, "mode": "100644", "bytes": len(data),
                               "sha256": EXP.sha(data), "oid": EXP.SOURCE.TREE.git_object_oid(b"blob", data)}
        link = "arch/arm64/tools/syscall_64.tbl"
        text = "../../../scripts/syscall.tbl"
        path = self.source / link
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(text)
        self.inputs[link] = {"path": link, "mode": "120000", "bytes": len(text),
                            "sha256": EXP.sha(text.encode()),
                            "oid": EXP.SOURCE.TREE.git_object_oid(b"blob", text.encode()),
                            "symlink_target": text, "symlink_destination": target}
        artifact = EXP.write_rows(self.evidence / "source-inputs.jsonl.xz", list(self.inputs.values()))
        EXP.write_json(self.evidence / "source-preparation.json",
                       {"source_inputs": artifact, "source_input_count": len(self.inputs)})
        return link, target

    def test_pinned_table_symlink_preserves_link_and_target_identities(self):
        link, target = self.add_table_symlink()
        _, actual = EXP.load_source(self.source, self.evidence)
        self.assertEqual(actual[link]["symlink_destination"], target)
        self.assertNotEqual(actual[link]["oid"], actual[target]["oid"])
        (self.source / link).unlink()
        (self.source / link).write_bytes((self.source / target).read_bytes())
        with self.assertRaisesRegex(ValueError, "source symlink is missing"):
            EXP.load_source(self.source, self.evidence)

    def test_source_symlinks_cannot_escape_chain_or_target_unselected_paths(self):
        link, target = self.add_table_symlink()
        for value in [b"/etc/passwd", b"../../../../outside", b"missing.tbl",
                      b"syscall_64.tbl", b"../../../scripts/syscall.tbl\n"]:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    EXP.source_link_destination(link, value, self.inputs)
        (self.source / target).write_bytes(b"changed actual table")
        with self.assertRaisesRegex(ValueError, "source identity mismatch"):
            EXP.load_source(self.source, self.evidence)

    def test_generated_table_provenance_binds_symlink_and_table(self):
        link, target = self.add_table_symlink()
        relative = "arch/arm64/include/generated/uapi/asm/unistd_64.h"
        generated = put(self.build, relative, b"#define __NR_read 0\n")
        generated.with_name("." + generated.name + ".cmd").write_text(
            "savedcmd_" + relative + " := sh " + str(self.source / "scripts/syscallhdr.sh") +
            " --abis common,64 " + str(self.source / link) + " " + relative + "\n")
        provenance = EXP.generated_provenance(relative, generated, self.source, self.build,
                                              self.inputs, "SYSHDR " + relative + "\n")
        self.assertEqual(provenance["kind"], "SYSCALL_HEADER_FROM_TRACKED_TABLE")
        dependencies = {row["path"]: row for row in provenance["rule_and_input_identities"]}
        self.assertEqual(dependencies[link]["mode"], "120000")
        self.assertEqual(dependencies[target]["oid"], self.inputs[target]["oid"])

    def test_unmanifested_special_source_path_rejected(self):
        import os
        os.mkfifo(self.source / "unmanifested-fifo")
        with self.assertRaisesRegex(ValueError, "unmanifested special source"):
            EXP.load_source(self.source, self.evidence)

    def test_tracked_generated_and_excluded_export_records(self):
        headers, generated, excluded = self.collect()
        self.assertEqual([r["input_kind"] for r in headers],
                         ["TRACKED_UPSTREAM", "GENERATED_UPSTREAM_MAKE"])
        self.assertEqual(generated[0]["kind"], "TOPLEVEL_VERSION_HEADER")
        self.assertEqual(generated[0]["make_log_line_witnesses"], [2])
        self.assertEqual([r["path"] for r in excluded], ["include/uapi/linux/omitted.h"])
        independent = EXP.independent_installed_files(self.installed)
        self.assertEqual(independent, [{k: r[k] for k in ["path", "bytes", "sha256", "mode"]} for r in headers])

    def test_installed_copy_must_match_prepared_bytes(self):
        put(self.installed, "include/linux/example.h", b"corrupt")
        with self.assertRaisesRegex(ValueError, "installed bytes differ"):
            self.collect()

    def test_unaccounted_installed_header_rejected(self):
        put(self.installed, "include/linux/unaccounted.h", b"extra")
        with self.assertRaisesRegex(ValueError, "installed set differs"):
            self.collect()

    def test_generated_header_requires_original_log_witness(self):
        self.log = self.log.splitlines()[0] + "\n"
        with self.assertRaisesRegex(ValueError, "no original make-log witness"):
            self.collect()

    def test_saved_sanitizer_commands_fail_closed(self):
        prefix = "savedcmd_usr/include/linux/example.h := "
        script = str(self.source / "scripts/headers_install.sh")
        for command in [
            "evil " + script + " a usr/include/linux/example.h",
            "sh /unexpected/script a usr/include/linux/example.h",
            "sh " + script + " ../../escape usr/include/linux/example.h",
            "sh " + script + " /outside/input.h usr/include/linux/example.h",
            "sh " + script + " input.h usr/include/linux/example.h; touch bad",
        ]:
            with self.subTest(command=command):
                with self.assertRaises(ValueError):
                    EXP.saved_install_source(prefix + command + "\n", "linux/example.h", self.source, self.build)

    def test_replay_enumerator_does_not_silently_ignore_symlinks(self):
        (self.installed / "include/symlink.h").symlink_to("linux/example.h")
        with self.assertRaisesRegex(ValueError, "nonregular independent replay"):
            EXP.independent_installed_files(self.installed)

    def test_manifest_duplicate_and_path_traversal_rejected(self):
        rows = list(self.inputs.values())
        artifact = EXP.write_rows(self.evidence / "source-inputs.jsonl.xz", rows + rows[:1])
        EXP.write_json(self.evidence / "source-preparation.json",
                       {"source_inputs": artifact, "source_input_count": len(rows) + 1})
        with self.assertRaisesRegex(ValueError, "duplicate materialized source"):
            EXP.load_source(self.source, self.evidence)
        for path in ["../escape", "/absolute", "normal//double", "normal/./dot"]:
            with self.assertRaises(ValueError):
                EXP.relative_path(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
