#!/usr/bin/env python3
"""Negative source-shape controls only; no HIA interpreter or compiler is used."""
import hashlib,importlib.util,json,re
from pathlib import Path
root=Path("/tmp/HeptaKernel-current-mm-retire-apply-532aafcf-v1/source")
destination=root.parent/"source-shape-controls-01"
destination.mkdir(parents=True,exist_ok=False)
spec=importlib.util.spec_from_file_location("retire_apply_author",root/"tools/author_disk_init_exec_old_mm_retire_apply_v1.py")
author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
raw=author.SOURCE.read_bytes()
base=author.source_contract(raw)
pmm_before=b"import native_disk_init_pmm_pages(readbuf,mutbuf,mutbuf) -> (u32)"
assert raw.count(pmm_before)==1
pmm_bad=raw.replace(pmm_before,pmm_before.replace(b"(u32)",b"(u64)"),1)
first_end=re.search(rb"^  _ = loan.end\(([A-Za-z0-9_]+)\)\n",raw,re.M)
assert first_end
missing_end=raw[:first_end.start()]+raw[first_end.end():]
entry=author.functions(raw)[author.EXPORT]
extra=entry[:-4]+b"block control_unreachable()\n  control_status:u64 = const() {\"value\":0}\n  ret(control_status)\nend\n"
assert entry.endswith(b"end\n")
unreachable=raw.replace(entry,extra,1)
first_branch=re.search(rb"^  branch ([A-Za-z0-9_]+) validate\(([^)]*)\) invalid\(\)\n",raw,re.M)
assert first_branch
old=first_branch[0];new=old.replace(b"validate(owners0,plan0,work0)",b"validate(work0,plan0,owners0)")
assert new!=old
wrong_edge=raw.replace(old,new,1)
cases=[("whole-pmm-result-width",pmm_bad),("unended-read-loan",missing_end),
       ("unreachable-block",unreachable),("changed-root-edge-kinds",wrong_edge)]
report={"schema":"heptakernel.exec-old-mm-retire-apply.source-shape-controls.v1",
 "scope":"Pure source parser checks, not HIA execution, compiler acceptance or runtime qualification.",
 "baseline_sha256":hashlib.sha256(raw).hexdigest(),"baseline_functions":len(base),
 "controls":[],"compiler_invocations":0,"hia_interpretations":0,"native_subject_executions":0,"guest_executions":0}
for name,mutant in cases:
    (destination/(name+".hepta")).write_bytes(mutant)
    try:author.source_contract(mutant)
    except AssertionError as error:
        report["controls"].append({"name":name,"expected_rejection":True,"rejected":True,
          "diagnostic":str(error),"bytes":len(mutant),"sha256":hashlib.sha256(mutant).hexdigest()})
    else:raise AssertionError("Source control not rejected: "+name)
report.update(status="SOURCE_SHAPE_CONTROLS_PASS",cases=len(cases))
(destination/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
