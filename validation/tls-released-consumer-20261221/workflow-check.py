from pathlib import Path
import ast,hashlib,json,re,subprocess
base=Path("/home/qq/heptakernel-2a79-20261221/tls-legacy");root=base/"source";out=base/"workflow-check-r1";out.mkdir(exist_ok=False)
results=[]
for name in ("native-hia-tlscall.yml","native-disk-init-tls-set.yml","native-x86-tls-set-commit-normal.yml"):
 path=root/".github/workflows"/name;raw=path.read_bytes();lines=raw.decode().splitlines();blocks=[]
 for i,line in enumerate(lines):
  m=re.fullmatch(r"( +)run: \|",line)
  if not m:continue
  width=len(m[1])+2;body=[]
  for s in lines[i+1:]:
   if s.strip() and len(s)-len(s.lstrip())<width:break
   body.append(s[width:] if s.strip() else "")
  text="\n".join(body)+"\n";block=out/(name+"."+str(len(blocks))+".sh");block.write_text(text)
  p=subprocess.run(["/bin/bash","-n",str(block)],capture_output=True);assert p.returncode==0,(name,p.stderr)
  python_count=0
  for marker in ("PYCODE","PY"):
   pattern=r"python3[^\n]*<<'"+marker+r"'\n(.*?)\n"+marker+r"(?:\n|$)"
   for match in re.finditer(pattern,text,re.S):
    ast.parse(match.group(1),filename=str(block));python_count+=1
  blocks.append(dict(line=i+1,sha256=hashlib.sha256(text.encode()).hexdigest(),embedded_python_blocks=python_count,bash_syntax_exit=0))
 assert blocks
 results.append(dict(path=str(path.relative_to(root)),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),run_blocks=blocks))
probe=subprocess.run(["/usr/bin/python3.14","-c","import yaml; print(yaml.__version__)"],capture_output=True)
yaml_version=probe.stdout.decode().strip() if probe.returncode==0 else None
if yaml_version:
 code="import pathlib,sys,yaml; [yaml.safe_load(pathlib.Path(p).read_text()) for p in sys.argv[1:]]"
 p=subprocess.run(["/usr/bin/python3.14","-c",code,*[str(root/row["path"]) for row in results]],capture_output=True);assert p.returncode==0,p.stderr
report=dict(schema="heptakernel.tls-workflow-structural-review.v1",status="PASS",workflows=results,yaml_parser_version=yaml_version,yaml_parser_ran=bool(yaml_version),run_blocks=sum(len(row["run_blocks"]) for row in results),embedded_python_blocks=sum(b["embedded_python_blocks"] for row in results for b in row["run_blocks"]),compiler_invocations=0,subject_calls=0,guest_executions=0,runtime_qualified=False)
(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({k:v for k,v in report.items() if k!="workflows"},sort_keys=True))
