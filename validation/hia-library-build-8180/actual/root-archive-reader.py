import hashlib, io, json, lzma, pathlib, stat, tarfile
ROOT=pathlib.Path("/tmp/heptakernel-hia-library-build-8180-01")
SEAL=pathlib.Path("/tmp/heptakernel-hia-library-build-8180-seal-01")
def identity(data):
    return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())
def same(data,row):
    got=identity(data)
    assert all(got[k]==row[k] for k in got), (row.get("path"),got)
    return got
review_raw=(SEAL/"saved-byte-review.json").read_bytes()
assert identity(review_raw)["git_blob"]=="2d3c7f55fd27f435a084a8c4f78f30ac71b1100b"
review=json.loads(review_raw)
raw=(SEAL/"complete-task.tar.xz").read_bytes()
assert len(raw)==190408 and identity(raw)["sha256"]=="95b7362be3bf41802f156df9cf65fe00b84c9929f0d920bf0193236b8bc9008e"
decoder=lzma.LZMADecompressor(memlimit=67108864)
tar_raw=decoder.decompress(raw,max_length=8388608)
assert decoder.eof and not decoder.unused_data
same(tar_raw,review["archive"]["tar"])
expected={x["path"]:x for x in review["complete_task_inventory"]}
assert len(expected)==229
files={}
kinds=dict(file=0,directory=0,symlink=0)
seen=set()
with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as archive:
    for member in archive:
        assert member.name not in seen and member.name in expected
        seen.add(member.name)
        row=expected[member.name]
        assert member.mode==row["mode"]
        assert member.uid==0 and member.gid==0 and member.mtime==0
        original=ROOT/member.name
        original_stat=original.lstat()
        assert stat.S_IMODE(original_stat.st_mode)==row["mode"]
        if row["kind"]=="file":
            assert member.isfile() and stat.S_ISREG(original_stat.st_mode)
            payload=archive.extractfile(member).read()
            same(payload,row)
            assert payload==original.read_bytes()
            files[member.name]=payload
        elif row["kind"]=="directory":
            assert member.isdir() and stat.S_ISDIR(original_stat.st_mode)
        else:
            assert row["kind"]=="symlink" and member.issym() and original.is_symlink()
            assert member.linkname==row["linkname"]==str(original.readlink())
        kinds[row["kind"]]+=1
assert seen==set(expected)
report=json.loads(files["ordinary-output-01/report.json"])
fixture=json.loads(files["fixture-output-01/report.json"])
original_execution=json.loads(files["actual/original-execution.json"])
assert report["status"]==fixture["status"]=="PASS"
for row in review["post_inputs"]:
    p=pathlib.Path(row["path"])
    assert p.is_file() and not p.is_symlink()
    same(p.read_bytes(),row)
    assert stat.S_IMODE(p.stat().st_mode)==row["mode"]
for component in review["components"]:
    name=component["id"]
    saved=files["ordinary-output-01/objects/"+name+".o"]
    same(saved,component["object"])
    old=pathlib.Path(component["previous_original"]["path"])
    previous=old.read_bytes()
    same(previous,component["previous_original"])
    assert previous==saved
    for index in (1,2):
        assert files[f"ordinary-output-01/{name}/compile-{index}.stdout"]==saved
        assert files[f"ordinary-output-01/{name}/compile-{index}.stderr"]==b""
for case in fixture["recorded_failures"]:
    p=pathlib.Path(case["simulated_build_report"]["path"])
    payload=files[str(p.relative_to(ROOT))]
    same(payload,case["simulated_build_report"])
    failure=json.loads(payload)
    assert failure["status"]=="FAIL" and len(failure["components"])==2
    assert [(x["id"],x["status"]) for x in failure["components"]]==[("crc16","FAIL"),("lcm","PENDING")]
    assert all("object" not in x for x in failure["components"])
    assert failure["compiler_attempts"]==case["simulated_Popen_calls"]
    assert failure["compiler_calls"]==case["simulated_Popen_calls"]
    assert all(x["pid"]==0 for x in failure["commands"])
assert fixture["actual_cases"]==11 and fixture["actual_subprocess_calls"]==0
assert report["compiler_calls"]==10 and len(report["components"])==5
print(json.dumps(dict(status="ROOT_FULL_ARCHIVE_AND_ORIGINAL_FILES_PASS",archive=identity(raw),tar=identity(tar_raw),members=kinds,regular_payload_bytes=sum(len(v) for v in files.values()),all_original_member_bytes_modes_targets_equal=True,all_previous_five_objects_byte_equal=True,ten_full_stdout_objects_equal=True,ten_stderr_empty=True,four_original_simulated_FAIL_reports_retained=True,post_roles_unchanged=len(review["post_inputs"]),new_subject_calls=0),sort_keys=True))
