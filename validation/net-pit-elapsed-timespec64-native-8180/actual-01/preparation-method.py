from pathlib import Path
import hashlib,json,os,stat
out=Path("/workspace/scratch/8180d1087e74/source-review-02/pit-elapsed-unit-01")
pins=json.loads(r'''[{"to":"fixture.c","from":"/workspace/scratch/8180d1087e74/source-review-02/pit-ordinary-fixture-01/fixture.c","bytes":14291,"sha256":"2ec3e4c6f13695a7ea5364dc49829c4fe4c05794031f73bd81e545d1f28f4d0c","git_blob":"6c1f8604cd8b2c78f785385e4acc1f8f4f8bfeec"},{"to":"pit-elapsed-timespec64.o","from":"/workspace/scratch/8180d1087e74/source-review-02/root-pit-elapsed-compile-01/pit-elapsed-timespec64-1.o","bytes":3056,"sha256":"620e6c19411a2c042c42c093e9d88aaa1ab7f0c7ff93878776272f94d4721bf6","git_blob":"e75bdda9de06b0757b94945324afdb736cdac9fd"},{"to":"ns-time-pair.o","from":"/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01/candidate.o","bytes":3968,"sha256":"194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2","git_blob":"e34be1f63e9d662bcd92c354c760db0689ce061f"},{"to":"source.hepta.in","from":"/workspace/scratch/8180d1087e74/source-review-02/root-pit-elapsed-compile-01/pit-elapsed-timespec64.hepta.in","bytes":2414,"sha256":"30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb","git_blob":"1a98880b51f4113e8b719c85857a0e7aba2820b9"},{"to":"provider-source.hepta.in","from":"/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01/source.hepta.in","bytes":3657,"sha256":"eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969","git_blob":"e43b9d61a39a7d3c27772270493eeedefb920d49"},{"to":"compile-report.json","from":"/workspace/scratch/8180d1087e74/source-review-02/root-pit-elapsed-compile-01/report.json","bytes":5768,"sha256":"65ca20207e897091646226022f9605687aba0fead094018a612bc4eb7c73d0f5","git_blob":"db59997f607d96530bd9228a3cf5c00d130114f6"},{"to":"provider-native-result.json","from":"/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01/actual-result.json","bytes":4236,"sha256":"19de17f16739c3e2a98b91581514ae825dca9ac24cdb5310cd47cfb75b499b91","git_blob":"3e2cbac17238defde49c0ba6d88a838451579d7a"},{"to":"source-abi.json","from":"/workspace/scratch/8180d1087e74/source-review-02/pit-compile-preparation-01/validation/net-pit-elapsed-timespec64-source-8180/abi.json","bytes":4230,"sha256":"0e6c33f7a3813d5c77d2ea7dc2ddb827110d80fd7908a68feb83cd1700e4e9f4","git_blob":"9f70bb4aa078d1bd404a4e3838206ee72001a348"},{"to":"expected-recipe.json","from":"/workspace/scratch/8180d1087e74/source-review-02/pit-ordinary-fixture-01/expected-recipe.json","bytes":8702,"sha256":"8591ceffcf9d5b26fa430645590f6115a7b3cef5dd3018debeb934ddc2fa3c86","git_blob":"d366b3fa940533dfa0f7f0f81adfbb4a47fba3b9"}]''')
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
raws={}
for pin in pins:
 path=Path(pin["from"])
 assert stat.S_ISREG(path.lstat().st_mode)
 raw=path.read_bytes()
 assert ident(raw)=={k:pin[k] for k in ("bytes","sha256","git_blob")},pin["to"]
 raws[pin["to"]]=raw
recipe=json.loads(raws["expected-recipe.json"])
compiler={k:recipe["compiler_expected"][k] for k in ("path","bytes","sha256","git_blob")}
assert ident(Path(compiler["path"]).read_bytes())=={k:compiler[k] for k in ("bytes","sha256","git_blob")}
assert recipe["expected_success"]["calls"]==264120
out.mkdir(mode=0o700)
for name,raw in raws.items():
 with (out/name).open("xb") as f:f.write(raw)
 os.chmod(out/name,0o600)
 assert (out/name).read_bytes()==raw
argv=recipe["compile_link"]["argv"]
assert argv[0]==compiler["path"]
record={"schema":"heptakernel.pit-elapsed-ordinary-unit-preparation.v1","status":"INPUTS_STAGED_NO_C_OR_UNIT_LAUNCH","source_commit":"ae2d7ccd53fea55165b38628e81035de9cb53834","inputs":[{"path":n,**ident(b)} for n,b in raws.items()],"compiler":compiler,"compiler_argv":argv,"compiler_environment":{"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(out)},"compile_timeout_seconds":45,"unit_argv":[str(out/"pit-elapsed-lower-unit")],"unit_timeout_seconds":20,"expected_summary":recipe["expected_success"],"provider_recompiled":False,"HIA_compiler_calls":0,"C_build_calls":0,"unit_processes":0,"old_native_path_resumed":False}
data=(json.dumps(record,indent=2)+"\n").encode()
with (out/"preparation.json").open("xb") as f:f.write(data)
assert (out/"preparation.json").read_bytes()==data
print(json.dumps({"inputs":len(raws),"preparation":ident(data),"C_build_calls":0,"unit_processes":0,"compiler_argv":argv}))
