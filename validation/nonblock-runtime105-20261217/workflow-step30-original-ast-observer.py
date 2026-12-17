import ast,hashlib,json,sys
p=json.load(sys.stdin);raw=p["workflow"].encode()
actual=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest();assert actual==p["workflow_git_blob"]
lines=p["workflow"].split("\n");assert lines[345].strip()=="- name: Record the exact coordinated runtime receipt"
assert lines[347].strip()=="python3 -I -S -B - <<'PYCODE'" and lines[2411].strip()=="PYCODE"
body="\n".join(line[10:] if line.startswith("          ") else line for line in lines[348:2411])+"\n"
assert body==p["python"]
tree=ast.parse(body,filename=p["path"]+":step30");compile(tree,p["path"]+":step30","exec",dont_inherit=True,optimize=0)
assertions=[n for n in ast.walk(tree) if isinstance(n,ast.Assert)]
counts={}
for wanted in (104,105,41,43,31,33,179,223):
 counts[str(wanted)]=[dict(workflow_line=n.lineno+348,python_line=n.lineno,text=ast.get_source_segment(body,n)) for n in assertions if any(isinstance(v,ast.Constant) and type(v.value) is int and v.value==wanted for v in ast.walk(n))]
print(json.dumps(dict(status="PASS",workflow_git_blob=actual,workflow_bytes=len(raw),python_bytes=len(body.encode()),python_sha256=hashlib.sha256(body.encode()).hexdigest(),assertions=len(assertions),numeric_assertion_sites=counts,original102_receipt_source_only=True,source_executed=False,native_executions=0,guest_boots=0,runtime_qualified=False),sort_keys=True))
