from pathlib import Path
import copy,json,sys
base=Path("/home/qq/heptakernel-2a79-20261221/tls-legacy");root=base/"source"
out=base/"released-consumer-controls-r1";out.mkdir(exist_ok=False)
sys.path[:0]=[str(root/"tools"),str(root/"tests")]
import tlscall_released_source as release
import bootstrap_hia_tlscall as current
import disk_init_tls_set_build_support as native
compiler=base/"tlscall-native-r2";materialization=base/"tlscall-materialized/report.json"
original=json.loads((base/"owned-native-r1/coordinator-native/report.json").read_bytes())
files={p:release.identity(p) for p in set(release.source_paths())|{Path(native.__file__).resolve(),Path(current.__file__).resolve()}}
qualified,receipt=release.validation(compiler,materialization)
assert native.verify(copy.deepcopy(original))==original
rejections=[]
def rejected(name,callback):
 try:callback()
 except (AssertionError,ValueError) as error:
  rejections.append(dict(name=name,error_type=type(error).__name__,error=str(error)))
 else:raise AssertionError("negative control accepted: "+name)
rejected("current-validator-does-not-silently-load-frozen-source",lambda:current.validate_compiler(compiler))
for name,mutate in (
 ("missing-explicit-frozen-source-receipt",lambda q:q.pop("tlscall_source_materialization")),
 ("null-explicit-frozen-source-receipt",lambda q:q.update(tlscall_source_materialization=None)),
 ("changed-frozen-source-receipt-identity",lambda q:q["tlscall_source_materialization"].update(sha256="0"*64)),
 ("changed-qualified-release-lock",lambda q:q["compiler_qualification"].update(lock_sha256="0"*64)),
 ("fabricated-current-runtime-qualification",lambda q:q["compiler_qualification"].update(runtime_qualified=True)),
 ("fabricated-unreleased-producer",lambda q:q["compiler_qualification"].update(released=False))):
 changed=copy.deepcopy(original);mutate(changed)
 rejected(name,lambda changed=changed:native.verify(changed))
assert release.validate_compiler(compiler,materialization)==qualified
assert all(release.identity(p)==row for p,row in files.items())
report=dict(schema="heptakernel.tlscall-current-consumer-binding-controls.v1",status="PASS",positive_controls=3,negative_controls=len(rejections),rejected_controls=rejections,source_inputs={str(p.relative_to(root)):row for p,row in sorted(files.items())},materialization=release.identity(materialization),native_report=release.identity(base/"owned-native-r1/coordinator-native/report.json"),original_report_unchanged=json.loads((base/"owned-native-r1/coordinator-native/report.json").read_bytes())==original,current_source_map_differs_from_release=current.identities()!=json.loads((compiler/"report.json").read_bytes())["source_inputs"],additional_compiler_invocations=0,additional_subject_calls=0,guest_executions=0,physical_ownership_proved=False,runtime_qualified=False,full_linux_acceptance="HOLD")
assert len(rejections)==7 and report["original_report_unchanged"] and report["current_source_map_differs_from_release"]
(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(dict(status=report["status"],positive_controls=3,negative_controls=7,additional_compiler_invocations=0,additional_subject_calls=0,guest_executions=0),sort_keys=True))
