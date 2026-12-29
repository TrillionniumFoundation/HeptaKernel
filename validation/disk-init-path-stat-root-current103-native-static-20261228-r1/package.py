#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package completed original current103 native and transport gates; no guest execution."""
from pathlib import Path
import hashlib, io, json, re, tarfile
ROOT=Path("/home/qq/heptakernel-b6dee9659703/repo")
TASK=ROOT.parent
RUN=TASK/"path-stat-root-current103-r1"
OUT=ROOT/"validation/disk-init-path-stat-root-current103-native-static-20261228-r1"
DRIVER=TASK/"path-stat-root-current103-acquire-r1.py"
PHASES=(
 "source-test_disk_init_path_stat_root_successor_author",
 "source-test_disk_init_path_stat_root_current_support",
 "source-test_disk_init_path_stat_root_current_transport",
 "source-test_disk_init_path_stat_root_current_runtime_support",
 "source-test_disk_init_path_stat_root_current_boot_stack_support",
 "source-test_disk_init_path_stat_root_current_stack_controls_support",
 "baseline101-verify","candidate-native","successor-native","selection","image103","transport103")
TEST_COUNTS=(8,26,18,16,11,19)
PART_BYTES=9*1024*1024
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write(path,value):Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n")
def load(path):return json.loads(Path(path).read_bytes())
def checked(row):
    raw=Path(row["path"]).read_bytes()
    assert len(raw)==row["bytes"] and sha(raw)==row["sha256"],row["path"]
    return raw
run=load(RUN/"report.json")
assert run["driver"]==identity(DRIVER)
assert tuple(row["name"] for row in run["stages"][:len(PHASES)])==PHASES
stages=run["stages"][:len(PHASES)]
assert all(row["status"]=="PASS" and row["exit_code"]==0 for row in stages)
for row in stages:
    checked(row["stdout"]);checked(row["stderr"])
assert run["guest_executions"]==run["native_owner_executions"]==run["actual_privileged_calls"]==0
assert run["default_runtime_integrated"] is run["runtime_qualified"] is False
for name,row in run["source_inputs"].items():
    raw=checked(row);assert (RUN/"input-sources"/name).read_bytes()==raw
candidate=load(RUN/"candidate/report.json")
successor=load(RUN/"successor/report.json")
image=load(RUN/"image/link-report.json")
transport=load(RUN/"transport/report.json")
original=load(run["native"]["path"])
assert candidate["status"]==successor["status"]=="COMPILED"
assert candidate["identical_native_compiles"]==2
assert sum(row["identical_native_compiles"] for row in successor["objects"].values())==4
assert image["status"]=="LINKED" and image["linked_object_count"]==103
assert image["inventory"]["object_paths"][:101]==original["object_paths"]
assert image["inventory"]["object_sha256"][:101]==original["object_sha256"]
assert image["inventory"]["object_paths"][101:]==successor["object_paths"]
assert transport["status"]=="PASS" and transport["image_report"]==identity(RUN/"image/link-report.json")
assert transport["proof"]["original_transport_bindings"]==29
assert transport["proof"]["observer_calls"]==25
assert transport["proof"]["all_four_stack_proofs_recomputed"] is True
assert transport["default_runtime_integrated"] is transport["runtime_qualified"] is False
for source in (image["source_inputs"],transport["source_inputs"]):
    for name,row in source.items():checked(row)
tests=[]
for row,wanted in zip(stages[:6],TEST_COUNTS,strict=True):
    content=checked(row["stderr"]).decode()
    match=re.search(r"Ran (\d+) tests? in ([0-9.]+)s",content)
    assert match and int(match[1])==wanted and re.search(r"\nOK\s*$",content)
    tests.append(dict(name=row["name"],tests=wanted,seconds=float(match[2]),
                      stdout=row["stdout"],stderr=row["stderr"]))
OUT.mkdir(parents=True,exist_ok=False)
write(OUT/"source-tests.json",dict(status="PASS",tests=tests,total_tests=sum(TEST_COUNTS),
                                  hia_compiler_invocations=0,native_owner_calls=0,guest_executions=0))
write(OUT/"stage-journal.json",dict(schema="heptakernel.current103-native-static-completed-prefix.v1",
    status="PASS",driver=run["driver"],python=run["python"],stages=stages,
    phase_boundary="transport103 complete; separate control cohorts are excluded",
    all_original_clis=True,original_tracked_sources_modified=False,
    full_linux_acceptance="HOLD",guest_executions=0,native_owner_calls=0))
files={}
def add(name,path):
    path=Path(path).resolve()
    assert path.is_file() and not path.is_symlink() and name not in files
    files[name]=identity(path)
for name in ("candidate","successor","image","transport","input-sources"):
    base=RUN/name
    for path in sorted(base.rglob("*")):
        assert not path.is_symlink(),path
        if path.is_file():add("current103/"+str(path.relative_to(RUN)),path)
add("current103/selection.json",RUN/"selection.json")
for row in stages:
    for stream in ("stdout","stderr"):
        path=Path(row[stream]["path"])
        if path.name=="selection.json":continue
        add("current103/logs/"+path.name,path)
add("acquisition/acquire.py",DRIVER)
add("acquisition/package.py",Path(__file__))
add("acquisition/stage-journal.json",OUT/"stage-journal.json")
add("acquisition/source-tests.json",OUT/"source-tests.json")
add("retained-original/runtime101-report.json",run["baseline"]["path"])
add("retained-original/native101-report.json",run["native"]["path"])
objects=[]
for index,(path,wanted) in enumerate(zip(image["inventory"]["object_paths"],image["inventory"]["object_sha256"],strict=True)):
    row=identity(path);assert row["sha256"]==wanted
    name="selected-objects/%03d.o"%index
    add(name,path);objects.append(dict(index=index,archive_name=name,**row))
archive=OUT/"current103-native-static.tar.xz"
with tarfile.open(archive,"w:xz",preset=6) as tar:
    for name,row in sorted(files.items()):
        raw=checked(row);item=tarfile.TarInfo(name);item.size=len(raw)
        item.mode=0o644;item.mtime=0;item.uid=item.gid=0;item.uname=item.gname=""
        tar.addfile(item,io.BytesIO(raw))
observed={}
with tarfile.open(archive,"r:xz") as tar:
    for item in tar:
        assert item.isfile() and item.name in files and item.name not in observed
        raw=tar.extractfile(item).read();expected=checked(files[item.name])
        assert raw==expected and len(raw)==item.size
        observed[item.name]=dict(bytes=len(raw),sha256=sha(raw),original_path=files[item.name]["path"])
assert set(observed)==set(files)
archive_row=identity(archive)
manifest=dict(schema="heptakernel.current103-native-static-capsule-manifest.v1",
 archive=archive_row,members=len(observed),uncompressed_bytes=sum(r["bytes"] for r in observed.values()),
 files=observed,selected_objects=objects,recorded_absolute_paths_preserved=True,
 original_baseline_tree_required_for_saved_verification=True,
 qualified_toolchains_external=True,external_baseline=run["baseline"],external_native=run["native"],
 source_snapshot_count=len(run["source_inputs"]))
write(OUT/"manifest.json",manifest)
parts=[];offset=0;reassembled=hashlib.sha256()
with archive.open("rb") as source:
    index=0
    while raw:=source.read(PART_BYTES):
        path=OUT/("current103-native-static.tar.xz.part%03d"%index);path.write_bytes(raw)
        assert path.read_bytes()==raw
        row=identity(path);row.update(index=index,offset=offset,filename=path.name,
            git_blob_sha=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
        parts.append(row);offset+=len(raw);index+=1;reassembled.update(raw)
assert offset==archive_row["bytes"] and reassembled.hexdigest()==archive_row["sha256"]
write(OUT/"archive-parts.json",dict(schema="heptakernel.file-parts.v1",archive=archive_row,
 parts=parts,part_bytes=PART_BYTES,concatenation_order="ascending index",byte_identical_roundtrip=True))
stack={}
for key in ("boot_stack","syscall_stack","fault_stack","callback_stack"):
    proof=transport["proof"][key]
    stack[key]={k:v for k,v in proof.items() if isinstance(v,(str,int,float,bool)) or v is None}
summary=dict(schema="heptakernel.current103-native-static-capsule-summary.v1",status="PASS",
 scope="ordinary root-path metadata native construction and static image/transport proof",
 source_oracle_tests=sum(TEST_COUNTS),source_files_captured=len(run["source_inputs"]),
 hia_compiler_invocations=6,preserved_object_count=101,appended_object_count=2,linked_object_count=103,
 successor_objects={k:dict(object=v["object"],text=v["text"],records=len(v["records"]),
                           external_rel32=len(v["relocations"])) for k,v in successor["objects"].items()},
 original_transport_bindings=29,observer_calls=25,static_stack_proofs=4,stack=stack,
 image_report=identity(RUN/"image/link-report.json"),transport_report=identity(RUN/"transport/report.json"),
 candidate_report=identity(RUN/"candidate/report.json"),successor_report=identity(RUN/"successor/report.json"),
 selection_report=identity(RUN/"selection.json"),original_baseline=run["baseline"],original_native=run["native"],
 separate_boot_syscall_fault_control_cohorts_in_this_capsule=0,
 native_owner_calls=0,actual_privileged_calls=0,guest_executions=0,
 runtime_qualified=False,default_runtime_integrated=False,unified_mixed_profile_gate_claimed=False,
 full_linux_acceptance="HOLD")
write(OUT/"summary.json",summary)
(OUT/"README.md").write_text("""# Current103 root pathname metadata: native and static evidence

This is the recorded native construction of the existing explicit current103
ordinary stat/lstat root-path successor. The original 101 objects retain their
exact order and complete bytes. The ordinary frame and active owned caller are
appended at zero-based slots 101 and 102. The old owned-getcwd object is a
derivation prerequisite and is not linked as an additional object.

Six unchanged source/oracle suites passed 98 tests. The unchanged builders
performed six actual HIA compiler invocations: two for the previous owned
caller and two for each of the two successor objects. Each component's repeated
ELF bytes are identical. The original selection and complete image verifiers
passed. The original transport verifier recomputed all 29 bindings, 25 observer
calls and all four boot/syscall/fault/callback stack proofs for this exact
103-object image. The unchanged margins and source/metadata/relocation gates
remain in effect.

All 103 selected object files, complete original compiler/build/source records,
captured source bytes, final ELF64/ELF32 images, linked text and relocation
bindings, original command streams, and complete stack/transport reports are in
the archive. The manifest records every regular member and its original path.
Every archived member was compared byte-for-byte with its original after
compression. archive-parts.json lists ordered parts; concatenating their bytes
reconstructs current103-native-static.tar.xz exactly.

The original runtime101 tree and thirteen qualified compiler profiles remain
external prerequisites at their recorded absolute paths. This capsule retains
the full original baseline/native report bytes and the complete selected object
bytes but does not claim an independently relocatable ancestral toolchain.

The separate boot, syscall and fault control cohorts are excluded from this
capsule. Their later results must identify these exact image and transport
reports. This phase performs zero native kernel-owner calls and zero guest
executions. Source/oracle tests and static checks do not qualify guest returns
or a Linux ABI. runtime_qualified=false, default_runtime_integrated=false,
unified_mixed_profile_gate_claimed=false, full_linux_acceptance=HOLD.

Independent saved verification uses the unchanged commands:

    python3 -I -S -B tests/disk_init_path_stat_root_current_support.py \\
      --verify-only /home/qq/heptakernel-b6dee9659703/path-stat-root-current103-r1/image/link-report.json
    python3 -I -S -B tools/check_disk_init_path_stat_root_current_transport.py \\
      --verify-only /home/qq/heptakernel-b6dee9659703/path-stat-root-current103-r1/transport/report.json

See docs/disk-init-path-stat-root-current-runtime.md for the distinct required
guest cohorts and docs/disk-init-path-stat-root-current-boot-stack.md and
docs/disk-init-path-stat-root-current-stack-controls.md for the separate
complete static control cohorts.
""")
(OUT/"acquire.py").write_bytes(DRIVER.read_bytes())
(OUT/"package.py").write_bytes(Path(__file__).read_bytes())
publish=[p for p in sorted(OUT.iterdir()) if p.is_file() and p!=archive and p.name!="receipt.json"]
write(OUT/"receipt.json",dict(schema="heptakernel.current103-native-static-capsule-receipt.v1",
 status="PASS",files=[identity(p) for p in publish],archive=archive_row,
 roundtrip_members_compared=len(observed),roundtrip_bytes_compared=manifest["uncompressed_bytes"],
 source_oracle_tests=sum(TEST_COUNTS),hia_compiler_invocations=6,linked_object_count=103,
 static_stack_proofs=4,guest_executions=0,native_owner_calls=0,
 default_runtime_integrated=False,full_linux_acceptance="HOLD"))
inventory=[]
for path in sorted(OUT.iterdir()):
    if not path.is_file() or path==archive:continue
    raw=path.read_bytes();inventory.append(dict(path=str(path.relative_to(ROOT)),bytes=len(raw),
        sha256=sha(raw),expected_git_blob_sha=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()))
write(TASK/"path-stat-root-current103-native-static-publication-r1.json",inventory)
print(json.dumps(dict(status="PASS",output=str(OUT),archive=archive_row,parts=len(parts),
 members=len(observed),uncompressed_bytes=manifest["uncompressed_bytes"],publication_files=len(inventory)),sort_keys=True))
