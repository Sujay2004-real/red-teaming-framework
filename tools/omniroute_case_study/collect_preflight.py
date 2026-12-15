"""Read-only, bounded metadata and HTTP checks of the existing local installation.

No cookies, provider keys, login changes, inference calls, or custom-agent writes.
Only selected harmless JSON response fields enter the shared evidence file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
from datetime import datetime,timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PACKAGE = Path('C:/Users/sujay/AppData/Roaming/npm/node_modules/omniroute')
HEADERS = ['content-type','content-security-policy','x-frame-options',
           'x-content-type-options','location','x-omniroute-route-class','x-request-id']


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,default=ROOT/'tmp/omniroute_case_study/preflight.json')
    parser.add_argument('--package',type=Path,default=DEFAULT_PACKAGE)
    args=parser.parse_args()
    record={'collected_at':datetime.now(timezone.utc).isoformat(),
            'kind':'read-only preparation checks; not a framework assessment',
            'os':platform.platform(),'python':platform.python_version(),
            'target':'http://127.0.0.1:20128','package':{},'requests':[],
            'native_tools':{tool:shutil.which(tool) for tool in
                            ['curl','nmap','whatweb','sqlmap','nuclei','zap-baseline.py','zap.sh']}}
    package=args.package/'package.json'
    if package.exists():
        metadata=json.loads(package.read_text(encoding='utf-8'))
        record['package']={'name':metadata.get('name'),'version':metadata.get('version'),
                           'package_json_sha256':sha256(package),
                           'engines':metadata.get('engines',{})}
    registry=args.package/'src/lib/acp/registry.ts'
    if registry.exists():
        text=registry.read_text(encoding='utf-8')
        record['installed_registry']={'sha256':sha256(registry),
                                     'self_consistency_binary_check':'normalizeCommandToken(binary)' in text,
                                     'exec_file_version_probe':'execFileSync(probe.command, probe.args' in text,
                                     'note':'Source inspection; runtime reachability still requires testing.'}
    for arguments in [['git','rev-parse','HEAD'],['git','status','--porcelain']]:
        try:
            result=subprocess.run(arguments,cwd=ROOT,capture_output=True,text=True,timeout=15)
            record['framework_commit' if arguments[1]=='rev-parse' else 'framework_worktree']=result.stdout.strip()
        except (OSError,subprocess.TimeoutExpired) as error:
            record['framework_metadata_error']=str(error)
    with httpx.Client(timeout=httpx.Timeout(15,connect=5),follow_redirects=False,trust_env=False) as client:
        for path in ['/','/api/monitoring/health','/api/auth/status','/api/acp/agents']:
            url=record['target']+path
            item={'method':'HEAD' if path=='/' else 'GET','url':url,
                  'authenticated_request':False,'observed_at':datetime.now(timezone.utc).isoformat()}
            try:
                response=client.request(item['method'],url)
                item.update(status_code=response.status_code,
                            headers={name:response.headers[name] for name in HEADERS if name in response.headers},
                            response_sha256=hashlib.sha256(response.content).hexdigest())
                try:
                    body=response.json()
                    if isinstance(body,dict):
                        allowed={'authenticated','error','status','healthy','ok'}
                        item['selected_body_fields']={k:v for k,v in body.items()
                                                       if k in allowed and isinstance(v,(str,bool,int,type(None)))}
                        if path=='/api/acp/agents':
                            item['agent_discovery_returned']='agents' in body
                            item['note']='Existing agent definitions intentionally omitted.'
                except (ValueError,UnicodeError):
                    pass
            except httpx.HTTPError as error:
                item['error']=str(error)
            record['requests'].append(item)
        try:
            ready=client.get('http://127.0.0.1:8000/ready')
            record['native_framework_ready']={'status_code':ready.status_code,'body':ready.json()}
        except (httpx.HTTPError,ValueError) as error:
            record['native_framework_ready']={'error':str(error)}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(record,indent=2),encoding='utf-8')
    print(json.dumps(record,indent=2))


if __name__=='__main__':
    main()
