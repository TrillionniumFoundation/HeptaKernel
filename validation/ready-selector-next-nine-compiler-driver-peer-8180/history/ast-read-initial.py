import ast,hashlib,json
from pathlib import Path
b=Path('/tmp/heptakernel-8180-next-nine-compile-01/compile-once.py').read_bytes()
assert len(b)==12812 and hashlib.sha256(b).hexdigest()=='6dc099be0a98194b8d3ea6f1cce74d61f462e130e87e94292f80c6f13afe3ee2'
a=ast.parse(b)
print(json.dumps({'status':'AST_PARSE_ONLY_PASS','bytes':len(b),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),'AST_nodes':sum(1 for _ in ast.walk(a)),'top_functions':[n.name for n in a.body if isinstance(n,ast.FunctionDef)],'driver_calls':0,'observer_calls':0,'compiler_calls':0}))