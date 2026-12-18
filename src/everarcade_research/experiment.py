# SPDX-License-Identifier: Apache-2.0
"""Trusted local Python replay. This is not a sandbox or native host."""
import platform,sys,os,shutil,tempfile,subprocess,threading,signal
from pathlib import Path
from .core import canonical,parse,sha,need,verify_bundle,create_manifest,inventory,name
MAX_OUTPUT=16*1024*1024
MAX_FILE=64*1024*1024
MAX_BUNDLE=256*1024*1024
RESERVED={'manifest.json','sdk-protocol.json','sdk-environment.json','sdk-expected.stdout'}
def environment():
    return {'implementation':sys.implementation.name,'version':platform.python_version(),'executable_sha256':sha(Path(sys.executable).resolve().read_bytes()),'machine':platform.machine(),'system':platform.system()}
def descriptor(output,entries):
    need(type(output) is dict and set(output)=={'entry','roles','description','seed_policy','expected_exit'},'protocol fields')
    entry=output['entry'];roles=output['roles']
    need(type(entry) is str and name(entry) and entry.endswith('.py') and entry in entries,'entrypoint')
    need(type(roles) is dict and set(roles)==set(entries) and roles[entry]=='code','complete role declarations')
    need(all(v in ('code','input','protocol','result','metadata','environment') for v in roles.values()),'artifact role')
    need(type(output['description']) is str and bool(output['description']) and type(output['seed_policy']) is str and bool(output['seed_policy']),'description and seed policy required')
    need(type(output['expected_exit']) is int and output['expected_exit']==0,'only successful exit replay supported')
    canonical(output)
    return output
def destination_guard(source,destination):
    src=source.resolve();dst=destination.resolve()
    need(not destination.exists() and not destination.is_symlink(),'destination exists')
    need(not dst.is_relative_to(src) and not src.is_relative_to(dst),'overlapping source/destination')
    need(destination.parent.is_dir(),'destination parent missing')
def build(source,destination,world,entry,protocol,expected_stdout=None):
    """Copy a curated workload, preserving the caller's pre-existing expected stdout."""
    source=Path(source);destination=Path(destination);destination_guard(source,destination)
    entries=inventory(source)
    need(0<len(entries)<=4093 and not any(x.lower() in RESERVED for x in entries),'file count/reserved name')
    sizes=[(source/p).stat().st_size for p in entries]
    need(all(v<=MAX_FILE for v in sizes) and sum(sizes)<=MAX_BUNDLE,'source size')
    need(type(expected_stdout) is bytes and len(expected_stdout)<=MAX_OUTPUT,'expected stdout bytes required')
    proto=descriptor({'entry':entry,**protocol},entries)
    need(proto['entry']==entry,'entrypoint override')
    with tempfile.TemporaryDirectory(prefix='.evr-stage-',dir=destination.parent) as td:
        stage=Path(td)/'bundle';stage.mkdir()
        for p in entries:
            q=stage/p;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source/p,q)
        (stage/'sdk-protocol.json').write_bytes(canonical(proto))
        (stage/'sdk-environment.json').write_bytes(canonical(environment()))
        (stage/'sdk-expected.stdout').write_bytes(expected_stdout)
        pin=create_manifest(stage,world,'research',{**proto['roles'],'sdk-protocol.json':'protocol','sdk-environment.json':'environment','sdk-expected.stdout':'result'})
        verify_bundle(stage,pin)
        need(not destination.exists() and not destination.is_symlink(),'destination exists')
        stage.rename(destination)
        return pin
def _stop(proc):
    try:
        if os.name=='posix':os.killpg(proc.pid,signal.SIGKILL)
        else:proc.kill()
    except ProcessLookupError:pass
def _execute(work,entry,td,timeout):
    env={'PATH':os.defpath,'HOME':td,'TMPDIR':td,'LC_ALL':'C','TZ':'UTC'}
    buffers=[bytearray(),bytearray()];overflow=threading.Event()
    with subprocess.Popen([sys.executable,'-I','-B',str(work/entry)],cwd=work,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=os.name=='posix') as proc:
        def read(stream,buf):
            while True:
                chunk=stream.read1(65536)
                if not chunk:break
                if len(buf)+len(chunk)>MAX_OUTPUT:
                    overflow.set();_stop(proc);break
                buf.extend(chunk)
        threads=[threading.Thread(target=read,args=(s,b),daemon=True) for s,b in zip((proc.stdout,proc.stderr),buffers)]
        for t in threads:t.start()
        try:code=proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop(proc);proc.wait();raise ValueError('workload timeout') from None
        finally:
            for t in threads:t.join(timeout=2)
            if any(t.is_alive() for t in threads):_stop(proc)
        need(not any(t.is_alive() for t in threads) and not overflow.is_set(),'workload output limit or inherited open pipes')
        return code,bytes(buffers[0]),bytes(buffers[1])
def replay(root,pin,*,trust_code=False,timeout=180):
    need(trust_code is True,'explicit trusted-code approval required; not sandboxed')
    need(type(timeout) is int and 1<=timeout<=3600,'timeout must be 1..3600 seconds')
    root=Path(root);status=verify_bundle(root,pin);need(status['profile']=='research','research profile required')
    with tempfile.TemporaryDirectory(prefix='evr-replay-') as td:
        work=Path(td)/'bundle';shutil.copytree(root,work);verify_bundle(work,pin)
        m=parse((work/'manifest.json').read_bytes());roles={a['path']:a['role'] for a in m['artifacts']}
        for n,r in [('sdk-protocol.json','protocol'),('sdk-environment.json','environment'),('sdk-expected.stdout','result')]:need(roles.pop(n,None)==r,'SDK artifact role mismatch')
        proto=descriptor(parse((work/'sdk-protocol.json').read_bytes()),roles)
        need(proto['roles']==roles,'protocol/manifest role mismatch')
        expected=parse((work/'sdk-environment.json').read_bytes())
        need(environment()==expected,'interpreter/environment mismatch')
        expected_stdout=(work/'sdk-expected.stdout').read_bytes();need(len(expected_stdout)<=MAX_OUTPUT,'expected output size')
        code,out,err=_execute(work,proto['entry'],td,timeout)
        need(code==proto['expected_exit']==0,'workload exit failure')
        need(out==expected_stdout,'stdout mismatch')
        verify_bundle(work,pin)
        return {**status,'status':'TRUSTED_LOCAL_WORKLOAD_REPLAY_MATCH','stdoutSha256':sha(out),'stderrSha256':sha(err),'nativeReplay':'NOT_RUN','externalOperator':'NOT_RUN','workloadExternalEffects':'NOT_ASSERTED'}
