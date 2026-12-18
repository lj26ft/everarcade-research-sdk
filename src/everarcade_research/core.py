# SPDX-License-Identifier: Apache-2.0
"""Draft research evidence packaging; no governed runtime or external effects."""
import hashlib,json,os,re,stat
from pathlib import Path
CONTRACT=json.loads(Path(__file__).with_name('contract.json').read_text())
def need(x,msg):
    if not x: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def string(x): return type(x) is str and len(x)<=65536 and all(32<=ord(c)<=126 for c in x)
def canonical(x,depth=0):
    need(depth<=32,'depth')
    if x is None or type(x) is bool:return b'true' if x is True else b'false' if x is False else b'null'
    if type(x) is int:
        need(abs(x)<=9007199254740991,'unsafe integer');return str(x).encode()
    if type(x) is str:
        need(string(x),'ASCII string required');return json.dumps(x,ensure_ascii=True,separators=(',',':')).encode()
    if type(x) is list:return b'['+b','.join(canonical(v,depth+1) for v in x)+b']'
    need(type(x) is dict and all(string(k) for k in x),'plain object')
    return b'{'+b','.join(canonical(k,depth+1)+b':'+canonical(x[k],depth+1) for k in sorted(x))+b'}'
def parse(b):
    need(len(b)<=16*1024*1024,'JSON size');v=json.loads(b)
    need(canonical(v)==b,'noncanonical JSON');return v
def hexdigest(x):return type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None
def name(x):
    return type(x) is str and len(x)<=240 and x.lower()!='manifest.json' and all(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}',v) and not v.endswith('.') and not re.match(r'^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)',v,re.I) for v in x.split('/'))
def exact(o,keys):need(type(o) is dict and set(o)==set(keys),'schema fields')
def validate(m):
    exact(m,['version','standards','module_revision','profile','modules','world','artifacts'])
    need(all(m[k]==CONTRACT[k] for k in ('version','standards','module_revision')) and m['profile'] in CONTRACT['profiles'],'unsupported profile')
    need(m['modules']==CONTRACT['profiles'][m['profile']] and type(m['world']) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}',m['world']),'scope')
    a=m['artifacts'];need(type(a) is list and 0<len(a)<=4096,'artifact count')
    last='';lower=set();roles=set();total=0
    for r in a:
        exact(r,['path','role','bytes','sha256']);p=r['path'];n=r['bytes'];k=r['role']
        need(name(p) and p>last and p.lower() not in lower and k in ('code','input','protocol','result','environment','history','metadata') and type(n) is int and 0<=n<=64*1024*1024 and hexdigest(r['sha256']),'artifact descriptor')
        last=p;total+=n;lower.add(p.lower());roles.add(k)
    need(total<=256*1024*1024 and {'protocol','result'}<=roles and ({'history'} if m['profile']=='game' else {'code','environment'})<=roles,'required roles/size')
    return m
def inventory(root,rel=''):
    need(root.is_dir() and not root.is_symlink(),'directory required')
    result=[]
    for p in root.iterdir():
        r=rel+'/'+p.name if rel else p.name;s=p.lstat()
        need(not stat.S_ISLNK(s.st_mode),'symlink refused')
        if stat.S_ISDIR(s.st_mode):
            need(name(r),'directory name');children=inventory(p,r);need(children,'empty directory');result.extend(children)
        else:
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and (r=='manifest.json' or name(r)),'unsafe file');result.append(r)
    return result
def verify_bundle(root,expected):
    root=Path(root);need(hexdigest(expected),'external manifest pin required')
    entries=sorted(inventory(root));need('manifest.json' in entries and len(entries)<=4097,'manifest missing or too many files')
    need((root/'manifest.json').stat().st_size<=16*1024*1024,'manifest size')
    prefixes={}
    for f in entries:
        parts=f.split('/')
        for i in range(1,len(parts)+1):
            p='/'.join(parts[:i]);k=p.lower();need(k not in prefixes or prefixes[k]==p,'case alias');prefixes[k]=p
    b=(root/'manifest.json').read_bytes();need(sha(b)==expected,'manifest pin mismatch')
    m=validate(parse(b));need(entries==sorted(['manifest.json']+[a['path'] for a in m['artifacts']]),'extra/missing file')
    for a in m['artifacts']:
        p=root/a['path'];need(p.stat().st_size==a['bytes'] and sha(p.read_bytes())==a['sha256'],'artifact mismatch '+a['path'])
    return {'status':'ARTIFACT_INTEGRITY_ONLY','profile':m['profile'],'world':m['world'],'manifestSha256':expected,'artifacts':len(m['artifacts']),'nativeReplay':'NOT_RUN','scientificValidity':'NOT_ASSERTED','effects':0}
def create_manifest(root,world,profile,roles):
    root=Path(root);entries=sorted(inventory(root));need(set(entries)==set(roles),'explicit complete artifact mapping required')
    a=[{'path':p,'role':roles[p],'bytes':(root/p).stat().st_size,'sha256':sha((root/p).read_bytes())} for p in entries]
    m=validate({**{k:CONTRACT[k] for k in ('version','standards','module_revision')},'profile':profile,'modules':list(CONTRACT['profiles'][profile]),'world':world,'artifacts':a})
    b=canonical(m);(root/'manifest.json').write_bytes(b);return sha(b)
