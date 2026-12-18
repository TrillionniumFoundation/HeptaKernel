#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One finite corrected-fixture data check; no HIA/compiler/native invocation."""
from pathlib import Path
import ast, base64, hashlib, json, os, platform, sys, types
PINS = {"oracle":{"bytes":4859,"sha256":"d7b09fb8f2bf76c3feb0e6e7c7a9cbc475eda1f7d5cc1d5e297cf823c4ccbb98","git_blob":"b926f18f0d471ed1bdbfc5dec4abba10c7d7c002"},"fixture_b64":{"bytes":303693,"sha256":"ebe45b3242c361d5fa344037d9e3b6e918a54b3bbee4b0f19756c87bc63318d2","git_blob":"04649ae5669cac7374efdfc6ad2ae928830160e0"},"fixture":{"bytes":227768,"sha256":"50a1d76e7b65fb900f172de3c22789b377cd6c0b2c545c592d6d98e8c6dce483","git_blob":"e04b497d04dccc24c50a969b220cca3237321e7e"},"plan":{"bytes":501966,"sha256":"bc625486f829d93116f806cf1b6ef4ddbebdb9c9fc0c2dbf95758276ece0954b","git_blob":"d5fb596f8cd58d38e3aaec54e85711f6904925ed"},"expected_stdout":{"bytes":340908,"sha256":"cb4386491ba3389a310f4bfbd0b88fb5ef169c22841198ac6b3ad5f7a364463b","git_blob":"d04eba440055df084ce28072a752770cecce060e"}}
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def fixed(path, wanted):
    raw=path.read_bytes()
    if identity(raw)!=wanted:
        raise ValueError("fixed whole data source: "+str(path))
    return raw
def main():
    if not(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError("Python -I -S -B")
    root=Path(__file__).resolve().parent
    oracle=fixed(root/"review_fixture.py",PINS["oracle"])
    encoded=fixed(root/"fixture.bin.b64",PINS["fixture_b64"])
    if not encoded.endswith(b"\n") or b"\n" in encoded[:-1]:
        raise ValueError("one canonical base64 line")
    fixture=base64.b64decode(encoded[:-1],validate=True)
    if identity(fixture)!=PINS["fixture"] or base64.b64encode(fixture)+b"\n"!=encoded:
        raise ValueError("whole binary fixture")
    plan=json.loads(fixed(root/"fixture-plan.json",PINS["plan"]))
    ast.parse(oracle)
    module=types.ModuleType("original_fixed_data_oracle")
    module.__file__=str(root/"review_fixture.py")
    exec(compile(oracle,module.__file__,"exec"),module.__dict__)
    report,stdout=module.review_fixture(fixture,plan)
    if identity(stdout)!=PINS["expected_stdout"]:
        raise ValueError("whole expected native stdout")
    report.update(schema="heptakernel.linux-bitmap-weight-corrected-fixture-data-review.v1",
                  method=identity(Path(__file__).read_bytes()),oracle=PINS["oracle"],
                  plan=PINS["plan"],python=sys.version,uid=os.getuid(),platform=platform.platform(),
                  subject_invocations=0,source_or_object_execution=False,
                  original_fixture_failure="6d656faec38b9a3455e990d07ca73ff37cbe3803")
    raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    with (root/"result.json").open("xb") as out:
        out.write(raw)
    print(raw.decode(),end="")
if __name__=="__main__":
    main()
