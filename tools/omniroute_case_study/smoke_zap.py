"""Exercise the packaged ZAP baseline against an owned in-container HTTP fixture."""
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
import re
import signal
import subprocess
import threading
from datetime import datetime,timezone


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body=b'<!doctype html><html lang="en"><title>Scanner smoke fixture</title><p>Owned local fixture.</p><a href="/second">Second page</a></html>'
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.send_header('X-Frame-Options','DENY')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self,*args):
        pass


def main():
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    url=f'http://127.0.0.1:{server.server_address[1]}'
    process=None
    try:
        process=subprocess.Popen(['zap-baseline.py','-t',url,'-m','1','-D','5','-I'],
                                 stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                 text=True,start_new_session=True)
        stdout,stderr=process.communicate(timeout=180)
        output=stdout+stderr
        record={'collected_at':datetime.now(timezone.utc).isoformat(),
                'kind':'ZAP installation smoke test against an owned synthetic in-container fixture',
                'target':url,'return_code':process.returncode,'output':output,
                'output_sha256':hashlib.sha256(output.encode()).hexdigest(),
                'summary_present':bool(re.search(r'\bPASS:\s*\d+',output))}
        print(json.dumps(record,indent=2))
        if process.returncode not in (0,1,2) or not record['summary_present']:
            raise SystemExit(1)
    except subprocess.TimeoutExpired:
        print(json.dumps({'kind':'ZAP smoke test','error':'The 180-second smoke-test timeout expired.'}))
        raise SystemExit(1)
    finally:
        if process is not None:
            try:
                os.killpg(process.pid,signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid,signal.SIGKILL)
                process.wait(timeout=5)
        server.shutdown()
        server.server_close()


if __name__=='__main__':
    main()
