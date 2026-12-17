import ast, hashlib, json, platform, sys, traceback
rows=json.load(sys.stdin)
print(json.dumps(dict(schema='heptakernel.nonblock105-python-syntax-run.v1',source_commit='014e498f81705b4923e0241b985ad3f021823224',python=sys.version,platform=platform.system(),files=len(rows),source_execution=False),sort_keys=True),flush=True)
errors=[]
for row in rows:
    raw=row['content'].encode('utf-8')
    blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    result=dict(path=row['path'],git_blob=blob,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    try:
        assert blob==row['git_blob'],('Git blob identity mismatch',row['path'])
        tree=ast.parse(row['content'],filename=row['path'],mode='exec')
        code=compile(tree,row['path'],'exec',dont_inherit=True,optimize=0)
        result.update(status='PASS',ast_nodes=sum(1 for _ in ast.walk(tree)),bytecode_created=True,bytecode_executed=False)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        errors.append(result)
    print(json.dumps(result,sort_keys=True),flush=True)
print(json.dumps(dict(status='PASS' if not errors else 'FAIL',files=len(rows),errors=len(errors),source_execution=False),sort_keys=True),flush=True)
raise SystemExit(1 if errors else 0)