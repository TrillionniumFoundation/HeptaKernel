#!/usr/bin/env python3
"""Read already captured runtime105 artifacts; no subject import or execution."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

BUILD_SHA = "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"
INDEX_SHA = "9031f0a2eed1338dcd7bbaa45ccdc28074d75c23817d00ab9d9e1da9d91c4103"
EXEC_SHA = "5b2192d91733676a094fdb68fa7e1116a160f33bb21b1dfaeca32d6b71724222"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def load_pinned(path, sha):
    data = path.read_bytes()
    assert digest(data) == sha, (str(path), "sha256")
    return json.loads(data), {"path": str(path), "bytes": len(data), "sha256": sha}

def words(data):
    assert len(data) % 8 == 0
    return [int.from_bytes(data[i:i+8], "little") for i in range(0, len(data), 8)]

def hexwords(data):
    return [f"0x{x:016x}" for x in words(data)]

def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--original-build-report", type=Path, required=True)
    p.add_argument("--artifact-root", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    a.output.mkdir(exist_ok=False, parents=True)
    build, build_id = load_pinned(a.original_build_report, BUILD_SHA)
    index, index_id = load_pinned(a.artifact_root / "archive/runtime105-guest-resume-52949703838-1.tar.xz.index.json", INDEX_SHA)
    root = a.artifact_root / "complete-new-evidence"
    execution, execution_id = load_pinned(root / "execution/report.json", EXEC_SHA)
    entries = index["files"]
    syms = build["proofs"]["physical_binding"]["symbols"]
    reads = {}
    def member(name, reference=None):
        rel = Path(name)
        assert not rel.is_absolute() and ".." not in rel.parts
        path = root / rel
        st = path.lstat()
        assert stat.S_ISREG(st.st_mode) and not path.is_symlink()
        data = path.read_bytes()
        ident = {"member": name, "bytes": len(data), "sha256": digest(data), "mode": stat.S_IMODE(st.st_mode)}
        row = entries[name]
        assert row["kind"] == "file"
        assert ident["bytes"] == row["bytes"]
        assert ident["sha256"] == row["sha256"]
        assert ident["mode"] == row["mode"]
        if reference:
            assert reference["bytes"] == len(data) and reference["sha256"] == ident["sha256"]
            assert reference["path"].endswith("/" + name)
            ident["original_report_path"] = reference["path"]
        reads[name] = ident
        return data, ident
    def nonzero_rows(raw):
        return [{"index": i, "raw": f"0x{v:016x}"} for i, v in enumerate(words(raw)) if v != 0]
    results = []
    table_pages = ("pml4", "pdpt", "kernel_pd", "copy_pt", "user_pd", "user_pt", "anon_pt_a", "anon_pt_b")
    for result in execution["results"]:
        suite, case = result["suite"], result["case"]
        prefix = "execution/" + suite + "/" + case["name"]
        case_raw, case_id = member(prefix + "/report.json")
        report = json.loads(case_raw)
        machine = report["machine"]
        dump = machine["dumps"].get("kernel-memory")
        if dump is None:
            results.append({"suite": suite, "case": case, "case_report": case_id, "kernel_dump_present": False})
            continue
        raw, dump_id = member(prefix + "/kernel-memory.bin", dump["file"])
        assert len(raw) == dump["bytes"]
        first = dump["address"]
        def region(address, count):
            start = address - first
            assert start >= 0 and start + count <= len(raw), (suite, case["name"], address, count)
            return raw[start:start+count]
        context = region(syms["system_context"], 122880)
        cfg = context[:256]
        claim = context[53312:65600]
        publication = context[256:384]
        book = context[8192:8736]
        parsed_pages = {}
        for name in table_pages:
            page = region(syms[name], 4096)
            parsed_pages[name] = {"address": hex(syms[name]), "bytes": 4096, "sha256": digest(page), "entries_read": 512, "nonzero_words": nonzero_rows(page)}
        pdpt1 = int.from_bytes(region(syms["pdpt"]+8, 8), "little")
        pd0, pd1 = words(region(syms["user_pd"], 16))
        pml40 = int.from_bytes(region(syms["pml4"],8), "little")
        pml4256 = int.from_bytes(region(syms["pml4"]+2048,8), "little")
        capture_pointer = int.from_bytes(region(syms["captured_frame"],8),"little")
        captured = None
        if capture_pointer and first <= capture_pointer <= first + len(raw) - 160:
            frame = region(capture_pointer,160)
            captured = {"pointer":hex(capture_pointer),"bytes":160,"sha256":digest(frame),"words":hexwords(frame)}
        cpu_ref = machine["cpu_registers_snapshot"]
        cpu_raw, cpu_id = member(prefix + "/cpu-registers.txt", cpu_ref)
        cpu_text = cpu_raw.decode("utf-8")
        control = dict(re.findall(r"\b(CR0|CR2|CR3|CR4|EFER)=([0-9a-fA-F]+)", cpu_text))
        publication_words = words(publication)
        book_words = words(book)
        item = {
            "suite": suite, "case": case, "case_report": case_id, "kernel_dump_present": True,
            "kernel_dump": dump_id, "kernel_dump_physical_first": hex(first),
            "cpu_registers": cpu_id, "control_registers": control,
            "live_user_observed_at_cpl3": machine["live_user_observed_at_cpl3"],
            "config_magic": cfg[:8].decode("ascii", "backslashreplace"), "config_words": hexwords(cfg),
            "config_sha256": digest(cfg), "pages": parsed_pages,
            "parent": {"pdpt1_slot_address":hex(syms["pdpt"]+8),"pdpt1_raw":f"0x{pdpt1:016x}",
                       "pdpt1_without_accessed":f"0x{pdpt1 & ~32:016x}",
                       "pml4_0_raw":f"0x{pml40:016x}","pml4_256_raw":f"0x{pml4256:016x}",
                       "user_pd0_raw":f"0x{pd0:016x}","user_pd1_raw":f"0x{pd1:016x}"},
            "initial_claim": {"offset":53312,"bytes":12288,"sha256":digest(claim),"magic":claim[:8].decode("ascii","backslashreplace"),
                              "header_words":hexwords(claim[:256]),"six_frames":hexwords(claim[128:176])},
            "anon_publication": {"offset":256,"bytes":128,"sha256":digest(publication),"words":hexwords(publication),
                                 "generation":publication_words[2],"active_index":publication_words[3],
                                 "live_pages":publication_words[6],"free_pages":publication_words[7]},
            "anon_book": {"offset":8192,"bytes":544,"sha256":digest(book),"header_words":hexwords(book[:32]),
                          "frames":hexwords(book[32:]),"nonzero_frame_count":sum(v!=0 for v in book_words[4:])},
            "official_pmm": {"offset":4096,"bytes":4096,"sha256":digest(context[4096:8192])},
            "captured_frame":captured,
            "heap_draft_locations": {"not_admitted_as_heap_by_HKVMC001":cfg[:8]==b"HKVMC001",
                                    "state_752_64_nonzero_bytes":sum(x!=0 for x in context[752:816]),
                                    "book_8736_544_nonzero_bytes":sum(x!=0 for x in context[8736:9280])},
            "original_execve_qualified_observation": report["observations"].get("execve_qualified"),
        }
        results.append(item)
        if case["name"] == "pc-a":
            out = a.output / "selected-original-windows" / suite
            out.mkdir(parents=True)
            windows = {
                "system-context-owners-65600.bin":context[:65600],
                "paging-slab-24576.bin":region(syms["pml4"],24576),
            }
            if captured:
                windows["captured-frame-160.bin"] = region(capture_pointer,160)
            for name, data in windows.items():
                (out/name).write_bytes(data)
    positive = [r for r in results if r["case"]["kind"] == "positive"]
    assert len(results) == 24 and len(positive) == 16
    # These are assertions over saved bytes, not execution of kernel code.
    assert all(r["kernel_dump_present"] for r in results)
    assert all(r["config_magic"] == "HKVMC001" for r in positive)
    assert all(int(r["parent"]["pdpt1_without_accessed"],16) == syms["user_pd"]|7 for r in positive)
    assert all(int(r["parent"]["pml4_0_raw"],16)&~32 == syms["pdpt"]|7 for r in positive)
    assert all(int(r["parent"]["pml4_256_raw"],16)&~32 == syms["pdpt"]|3 for r in positive)
    assert all(r["heap_draft_locations"]["state_752_64_nonzero_bytes"] == 0 and r["heap_draft_locations"]["book_8736_544_nonzero_bytes"] == 0 for r in positive)
    summary = {
        "schema":"heptakernel.runtime105-saved-topology-readback.v1", "status":"READONLY_SAVED_BYTES_PASS",
        "original_build_report":build_id, "original_build_status":build["status"],
        "original_build_runtime_qualified":build["runtime_qualified"],"original_build_guest_executions":build["guest_executions"],
        "execution_report":execution_id,"archive_index":index_id,
        "github_run":52949703838,"github_artifact":18326623437,
        "qualification_scope":"Saved old runtime105 bytes only; no new exec qualification.",
        "new_guest_executions":0,"new_native_subject_calls":0,"hia_compiler_invocations":0,
        "new_subject_imports":0,"observer_reexecution":False,
        "original_cases":len(results),"positive_cases":len(positive),
        "table_pages_read":len(results)*len(table_pages),"table_words_read":len(results)*len(table_pages)*512,
        "positive_pdpt1_raw_values":sorted({r["parent"]["pdpt1_raw"] for r in positive}),
        "positive_user_pd1_raw_values":sorted({r["parent"]["user_pd1_raw"] for r in positive}),
        "positive_control_register_variants":sorted({json.dumps(r["control_registers"],sort_keys=True) for r in positive}),
        "positive_anon_final_live_pages":sorted({r["anon_publication"]["live_pages"] for r in positive}),
        "symbols":{k:hex(syms[k]) for k in (*table_pages,"system_context","pmm_metadata","pmm_work","user_memory_work","captured_frame","syscall_stack","syscall_top")},
        "case_reads":results,
    }
    write_json(a.output/"report.json",summary)
    write_json(a.output/"input-identities.json",list(reads.values()))
    windows = [{"path":str(p.relative_to(a.output)),"bytes":p.stat().st_size,"sha256":digest(p.read_bytes())}
               for p in sorted((a.output/"selected-original-windows").rglob("*.bin"))]
    write_json(a.output/"window-identities.json",windows)
    print(json.dumps({k:v for k,v in summary.items() if k not in ("case_reads","symbols")},sort_keys=True))
if __name__ == "__main__":
    main()
