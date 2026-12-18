# SPDX-License-Identifier: Apache-2.0
"""Stable, offline command line interface. No implicit workload execution."""
import argparse,json,sys,zipfile
from pathlib import Path
from .core import verify_bundle
from .experiment import build,replay,MAX_OUTPUT
from .archive import pack,unpack
def main(argv=None):
    p=argparse.ArgumentParser(prog='evr-research',description='Offline research evidence SDK preview (not native world.evr)')
    p.add_argument('--version',action='version',version='0.1.0rc1')
    sub=p.add_subparsers(dest='command',required=True)
    b=sub.add_parser('build',help='package a curated existing Python workload without running it')
    b.add_argument('--source',required=True);b.add_argument('--destination',required=True);b.add_argument('--world',required=True);b.add_argument('--protocol',required=True,help='JSON descriptor with entry, roles, description, seed_policy, expected_exit');b.add_argument('--expected-stdout',required=True)
    for cmd in ('verify','replay','pack','unpack'):
        q=sub.add_parser(cmd);q.add_argument('source');q.add_argument('--pin',required=True,help='externally trusted manifest SHA-256')
        if cmd in ('pack','unpack'):q.add_argument('destination')
        if cmd=='replay':q.add_argument('--trust-code',action='store_true',help='explicit permission to execute reviewed code (NOT sandboxed)');q.add_argument('--timeout',type=int,default=180)
    a=p.parse_args(argv)
    try:
        if a.command=='build':
            protocol_file=Path(a.protocol);expected_file=Path(a.expected_stdout)
            if protocol_file.stat().st_size>1024*1024 or expected_file.stat().st_size>MAX_OUTPUT:raise ValueError('input size limit')
            def unique(pairs):
                d={}
                for k,v in pairs:
                    if k in d:raise ValueError('duplicate protocol key')
                    d[k]=v
                return d
            proto=json.loads(protocol_file.read_bytes(),object_pairs_hook=unique);entry=proto.pop('entry')
            pin=build(a.source,a.destination,a.world,entry,proto,expected_file.read_bytes())
            result={'status':'PACKAGE_CREATED','manifestSha256':pin}
        elif a.command=='verify':result=verify_bundle(a.source,a.pin)
        elif a.command=='replay':result=replay(a.source,a.pin,trust_code=a.trust_code,timeout=a.timeout)
        elif a.command=='pack':result=pack(a.source,a.pin,a.destination)
        else:result=unpack(a.source,a.pin,a.destination)
        print(json.dumps(result,sort_keys=True));return 0
    except (ValueError,OSError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,zipfile.BadZipFile,RuntimeError) as e:
        print(json.dumps({'status':'REFUSED','error':str(e)},sort_keys=True),file=sys.stderr);return 1
