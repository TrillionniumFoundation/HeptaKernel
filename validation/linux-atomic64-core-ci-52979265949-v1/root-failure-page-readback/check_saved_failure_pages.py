#!/usr/bin/env python3
"""Read only: exact whole-page effects of the two original core CI failures."""
import hashlib, json, pathlib, struct, sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved core failure-page check requires assertions")
ROOT=pathlib.Path(sys.argv[1]).resolve(strict=True)
OUT=pathlib.Path(sys.argv[2])
assert not OUT.exists()
INDEX_SHA="ffe9fb6eecfebc9b120bcb6a7f88e38cb24a39911e36f4d8429de56025d91e24"
raw=(ROOT/"linux-atomic64-unless-52979265949-1.tar.xz.index.json").read_bytes()
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(raw)==INDEX_SHA
index=json.loads(raw)["files"]
def get(name):
    path=ROOT/"retained"/name
    assert path.resolve(strict=True)==path and not path.is_symlink()
    b=path.read_bytes();row=index[name]
    assert row["kind"]=="file" and len(b)==row["bytes"] and sha(b)==row["sha256"]
    return b
report=dict(schema="heptakernel.atomic64-core-ci-full-failure-page-readback.v1",
    status="FAIL",run_id=52979265949,index_sha256=INDEX_SHA,new_native_subject_calls=0,
    new_reference_c_calls=0,new_hia_compiler_invocations=0,new_c_compiler_invocations=0,
    guest_executions=0,original_reports_modified=False,controls=[])
try:
    for variant,count,op in (("fetch-add-returns-new",1,12),("try-cmpxchg-drops-expected",2,15)):
        prefix="atomic64-core/"+variant+"/native/"
        execution=json.loads(get(prefix+"worker-result.json"));f=execution["first_failure"]
        assert execution["status"]=="FAIL" and execution["behavioral_mismatch"] is True
        assert execution["native_subject_calls"]==execution["native_reference_calls"]==count
        assert f["case"]==count-1 and f["op"]==op and f["kind"]=="control-sensitive"
        assert f["old"]==0x8123fedc4567ba90
        words=[((i+1)*0x9e3779b97f4a7c15^0xc65d8ab31472e901)&((1<<64)-1) for i in range(17)]
        words[8]=f["old"];words[0]=0 if count==1 else 0x8123fedc4567ba91
        assert f["expected"]==words[0]
        before=get(prefix+"failure-before.bin");subject=get(prefix+"failure-subject.bin");reference=get(prefix+"failure-reference.bin")
        assert len(before)==len(subject)==len(reference)==4096
        expected=bytearray(b"\xa5"*4096);struct.pack_into("<17Q",expected,64,*words)
        assert before==bytes(expected)
        candidate=bytearray(before);original=bytearray(before)
        if count==1:
            assert f["operand"]==7 and f["replacement"]==0
            value=(f["old"]+7)&((1<<64)-1)
            struct.pack_into("<Q",candidate,128,value);struct.pack_into("<Q",original,128,value)
            assert f["actual"]==value and f["expected_return"]==f["old"]
            interval=[128,136]
        else:
            assert f["operand"]==0 and f["replacement"]==0xfedcba9876543210
            struct.pack_into("<Q",original,64,f["old"])
            assert f["actual"]==f["expected_return"]==0
            interval=[64,72]
        assert subject==bytes(candidate) and reference==bytes(original)
        assert sha(subject)==f["subject_after_sha256"] and sha(reference)==f["reference_after_sha256"]
        report["controls"].append(dict(variant=variant,status="PRECISE_COMPLETE_PAGE_EFFECT_PASS",
            page_bytes=4096,candidate_calls=count,reference_calls=count,
            reference_write_interval=interval,all_other_bytes_unchanged=True,
            before_sha256=sha(before),subject_sha256=sha(subject),reference_sha256=sha(reference)))
    report["status"]="PASS"
except BaseException as error:
    report["error"]=repr(error)
    raise
finally:
    OUT.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
