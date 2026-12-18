import hashlib,json,os,re,ssl,subprocess,urllib.parse
from pathlib import Path

ROOT=Path(__file__).resolve().parent
REMOTE='https://github.com/TrillionniumFoundation/HeptaKernel'
def redacted_url(value,*,path=True):
    try:
        u=urllib.parse.urlsplit(value)
        if u.scheme and u.hostname:
            authority=u.hostname
            if ':' in authority:authority='['+authority+']'
            if u.port:authority+=':'+str(u.port)
            if u.username is not None or u.password is not None:authority='<redacted>@'+authority
            p=u.path if path else ''
            p=re.sub(r'(?i)(github_pat_|gh[pousr]_)[A-Za-z0-9_]+','<redacted>',p)
            p='/'.join('<opaque>' if len(part)>80 else part for part in p.split('/'))
            return urllib.parse.urlunsplit((u.scheme,authority,p,'<redacted>' if u.query else '', '<redacted>' if u.fragment else ''))
    except (ValueError,TypeError):pass
    return '<non-URL value>'
def safe_text(value):
    return re.sub(r'(?i)(github_pat_|gh[pousr]_)[A-Za-z0-9_]+','<redacted>',value)
def run(args):
    try:
        p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,timeout=20)
        return dict(returncode=p.returncode,stdout=p.stdout,stderr_bytes=len(p.stderr),timeout=False)
    except subprocess.TimeoutExpired as exc:
        return dict(returncode=None,stdout=b'',stderr_bytes=len(exc.stderr or b''),timeout=True)
def config_pairs(args):
    p=run(['git','config','--null','--show-origin',*args])
    entries=[];format_valid=True
    if p['returncode']==0:
        parts=p['stdout'].decode('utf-8').split('\0')
        if parts and parts[-1]=='':parts.pop()
        if len(parts)%2:format_valid=False
        else:entries=list(zip(parts[::2],parts[1::2]))
    return p,entries,format_valid
def ca_path(value):
    p=Path(value)
    if not p.exists():return dict(configured=True,exists=False,path=safe_text(value))
    v=dict(configured=True,exists=True,path=safe_text(str(p)),resolved_path=safe_text(str(p.resolve())),is_file=p.is_file(),is_directory=p.is_dir())
    if p.is_file():
        raw=p.read_bytes();v.update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),certificate_blocks=raw.count(b'-----BEGIN CERTIFICATE-----'))
        if b'PRIVATE KEY-----' in raw:v['contains_private_key_material']=True
        else:
            try:v['loadable_CA_store']=ssl.create_default_context(cafile=str(p)).cert_store_stats()
            except (ssl.SSLError,OSError):v['loadable_CA_store']=False
    return v

report=dict(schema='heptakernel.read-only-existing-git-trust-inspection.v1',remote_requested=REMOTE,
    network_connections_by_this_script=0,global_configuration_mutations=0,new_trust_material_accepted=0,
    raw_configuration_or_environment_values_persisted=False,userinfo_and_known_token_patterns_redacted=True)
version=run(['git','--version']);report['git_version']=version['stdout'].decode().strip()
p,entries,valid=config_pairs(['--get-regexp',r'^url\..*\.insteadof$'])
rewrites=[]
for origin,entry in entries:
    if '\n' not in entry:valid=False;continue
    key,value=entry.split('\n',1)
    if not key.startswith('url.') or not key.endswith('.insteadof'):valid=False;continue
    target=key[len('url.'):-len('.insteadof')]
    rewrites.append(dict(origin=safe_text(origin),target_redacted=redacted_url(target),source_prefix_redacted=redacted_url(value)))
report['configured_URL_rewrites']=dict(returncode=p['returncode'],stderr_bytes=p['stderr_bytes'],format_valid=valid,entries=rewrites)
effective=run(['git','ls-remote','--get-url',REMOTE])
effective_raw=effective['stdout'].decode().strip() if effective['returncode']==0 else ''
parsed=urllib.parse.urlsplit(effective_raw) if effective_raw else None
effective_host=parsed.hostname if parsed else None
report['effective_remote_without_network']=dict(returncode=effective['returncode'],stderr_bytes=effective['stderr_bytes'],url_redacted=redacted_url(effective_raw) if effective_raw else None,
    scheme=parsed.scheme if parsed else None,host=effective_host,
    approved_mirror_host=effective_host=='git.chatgpt-team.site',https_transport=bool(parsed and parsed.scheme=='https'))
config=[]
for name in ('http.sslCAInfo','http.sslCAPath','http.sslVerify'):
    q,items,valid=config_pairs(['--get-all',name])
    values=[]
    for origin,value in items:
        if name.endswith('Verify'):
            safe=value.strip().lower();item={'configured_value':safe if safe in ('true','false','yes','no','on','off','1','0') else '<non-boolean>'}
        else:item=ca_path(value)
        values.append(dict(origin=safe_text(origin),**item))
    config.append(dict(key=name,returncode=q['returncode'],stderr_bytes=q['stderr_bytes'],format_valid=valid,values=values))
report['existing_default_HTTP_TLS_configuration']=config
matched=[]
for name in ('http.sslCAInfo','http.sslCAPath','http.sslVerify'):
    q=run(['git','config','--get-urlmatch',name,effective_raw or REMOTE]);raw=q['stdout'].decode().strip()
    value=raw if name.endswith('Verify') and raw in ('true','false','yes','no','on','off','1','0') else ca_path(raw) if raw and not name.endswith('Verify') else None
    matched.append(dict(key=name,returncode=q['returncode'],stderr_bytes=q['stderr_bytes'],matched_value=value))
report['effective_remote_TLS_configuration']=matched
env={}
for name in ('GIT_SSL_CAINFO','GIT_SSL_CAPATH','SSL_CERT_FILE','SSL_CERT_DIR','REQUESTS_CA_BUNDLE','CURL_CA_BUNDLE'):
    if name in os.environ:env[name]=ca_path(os.environ[name])
report['existing_CA_environment_paths']=env
report['GIT_SSL_NO_VERIFY_present']='GIT_SSL_NO_VERIFY' in os.environ
report['proxy_configuration']={name:redacted_url(os.environ[name],path=False) for name in ('HTTPS_PROXY','HTTP_PROXY','ALL_PROXY','https_proxy','http_proxy','all_proxy') if name in os.environ}
defaults=ssl.get_default_verify_paths();report['Python_OpenSSL_default_CA_locations']=defaults._asdict()
paths=[]
for path in (defaults.cafile,defaults.capath,'/etc/ssl/certs/ca-certificates.crt','/etc/ssl/cert.pem','/etc/pki/tls/certs/ca-bundle.crt'):
    if path and path not in paths:paths.append(path)
report['existing_default_CA_path_details']=[ca_path(p) for p in paths]
try:report['default_trust_store_stats']=ssl.create_default_context().cert_store_stats()
except (ssl.SSLError,OSError):report['default_trust_store_stats']=False
report['safe_remote_HEAD_probe_candidate']=bool(parsed and parsed.scheme=='https' and effective_host=='git.chatgpt-team.site')
report['remote_HEAD_probe_performed']=False
(ROOT/'git-trust-inspection.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,sort_keys=True,indent=2))
