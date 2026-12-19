import ast,hashlib,json,sys
raw=sys.argv[1].encode("ascii")
assert len(raw)==37224
assert hashlib.sha256(raw).hexdigest()=="237aac7e1d1a225922587bd060f49afe319254229069e1c91a3cebed3d013096"
assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="41b7c655912c0cc88f907cf143a74074ddc0520b"
tree=ast.parse(raw.decode("ascii"))
assert not any(isinstance(n,(ast.ImportFrom,ast.AsyncFunctionDef)) for n in ast.walk(tree))
print(json.dumps({"status":"SOURCE_IDENTITY_AND_AST_ONLY","source_bytes":len(raw),"top_definitions":[n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))],"checker_invocations":0,"target_invocations":0},sort_keys=True))
