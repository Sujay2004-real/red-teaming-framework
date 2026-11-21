"""Pocket Lab: a portable, synthetic SQL-injection demo for Android / Termux.

Run with Python 3.10+: python phone-lab.py --host 0.0.0.0 --port 8765
Restart with --mode patched to demonstrate remediation. All records and request
events live in memory; the lab has no filesystem, shell or phone-control API.
"""
import argparse
from collections import deque
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import threading
from urllib.parse import parse_qs, urlsplit


STYLE = """
:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#101214;color:#f1f3f3}
*{box-sizing:border-box}body{margin:0;padding:28px 20px}main{max-width:780px;margin:auto}
nav{display:flex;justify-content:space-between;align-items:center;margin-bottom:48px}
.wordmark{font-weight:750;letter-spacing:-.5px}.badge{font-size:12px;padding:7px 11px;
border:1px solid #485046;border-radius:30px;color:#c4ec9e;background:#283421}
h1{font-size:clamp(32px,6vw,52px);letter-spacing:-2px;line-height:1.08;margin:18px 0}
h2{font-size:20px;margin:0 0 16px}.kicker{font-size:11px;letter-spacing:2px;color:#bddf9d}
p{color:#a4a9ac;line-height:1.65}a{color:#c2eba0}code{font-family:ui-monospace,monospace}
.card{padding:24px;margin-top:24px;border:1px solid #34383b;border-radius:18px;background:#191c1e}
.product{padding:16px 0;border-top:1px solid #34383b}.product b{display:block;margin-bottom:7px}
.product p{margin:0;font-size:14px}.action{display:inline-block;padding:12px 18px;border-radius:9px;
background:#c2eba0;color:#1d2914;font-weight:700;text-decoration:none;margin-top:12px}
.events{list-style:none;padding:0;margin:0}.events li{padding:12px 0;border-bottom:1px solid #34383b;
font-size:13px;overflow-wrap:anywhere}.events small{display:block;color:#949ba0;margin-bottom:5px}
.events code{color:#d7ddda}.empty{font-size:14px;color:#949ba0}.footer{font-size:12px;margin-top:28px}
"""

APP_JS = """
const list = document.querySelector('#events');
async function refresh() {
  try {
    const response = await fetch('/events', {cache: 'no-store'});
    if (!response.ok) throw new Error('Request log unavailable');
    const events = await response.json();
    list.replaceChildren();
    if (!events.length) {
      const empty = document.createElement('li');
      empty.textContent = 'Waiting for requests from the laptop.';
      list.append(empty);
    }
    for (const event of events.slice().reverse().slice(0, 8)) {
      const row = document.createElement('li');
      const meta = document.createElement('small');
      meta.textContent = `${event.at.slice(11, 19)} UTC · ${event.client} · ${event.rows} result(s)`;
      const path = document.createElement('code');
      path.textContent = event.path;
      row.append(meta, path);
      list.append(row);
    }
  } catch {
    list.textContent = 'Connection lost. Check that the lab is still running on the phone.';
  }
}
refresh();
const timer = setInterval(refresh, 2000);
window.addEventListener('pagehide', () => clearInterval(timer), {once: true});
"""


def page(title, content, mode, live=False):
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{escape(title)} | Pocket Lab</title><style>{STYLE}</style></head>'
            f'<body><main><nav><a class="wordmark" href="/">Pocket Lab / RTCC</a>'
            f'<span class="badge">{escape(mode)} mode · synthetic data</span></nav>{content}'
            f'<p class="footer">Temporary application lab · Stop with Ctrl+C · '
            f'Restart with --mode patched to retest.</p></main>'
            f'{"<script src=/app.js></script>" if live else ""}</body></html>').encode('utf-8')


class PhoneLab(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, host='127.0.0.1', port=8765, mode='vulnerable'):
        if mode not in {'vulnerable', 'patched'}:
            raise ValueError('Mode must be vulnerable or patched')
        self.mode = mode
        self.lock = threading.Lock()
        self.events = deque(maxlen=60)
        self.connection = sqlite3.connect(':memory:', check_same_thread=False)
        self.connection.execute('CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT)')
        self.connection.executemany('INSERT INTO products VALUES (?, ?, ?)', [
            (1, 'Demo notebook', 'The public product returned by the normal lookup.'),
            (2, 'Demo headphones', 'A second synthetic record exposed by an unbounded query.'),
            (3, 'LAB-ONLY-ACCESS-CODE', 'DEMO-4821 — a fictional value, created only for this presentation.'),
        ])
        self.connection.commit()
        self.connection.execute('PRAGMA query_only = ON')
        # The intentional flaw permits SELECT evidence only. SQLmap can inspect
        # SQLite and its version, but ATTACH, writes and expensive queries fail.
        self.connection.set_authorizer(lambda action, *_: sqlite3.SQLITE_OK
                                       if action in {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
                                       else sqlite3.SQLITE_DENY)
        self.connection.set_progress_handler(lambda: 1, 50000)
        try:
            super().__init__((host, port), PhoneHandler)
        except Exception:
            self.connection.close()
            raise

    def lookup(self, value):
        with self.lock:
            try:
                if self.mode == 'vulnerable':
                    # Intentional positive control; confined to the in-memory lab.
                    rows = self.connection.execute(
                        'SELECT name, description FROM products WHERE id = ' + value).fetchmany(50)
                else:
                    rows = self.connection.execute(
                        'SELECT name, description FROM products WHERE id = ?', (value,)).fetchmany(50)
                return rows, False
            except sqlite3.Error:
                return [], True

    def server_close(self):
        super().server_close()
        self.connection.close()


class PhoneHandler(BaseHTTPRequestHandler):
    server_version = 'PocketLab/1.0'
    sys_version = ''

    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.respond(head=True)

    def do_GET(self):
        self.respond()

    def respond(self, head=False):
        parsed = urlsplit(self.path)
        status, content_type = 200, 'text/html; charset=utf-8'
        if parsed.path == '/':
            body = page('Phone demo', '''<span class="kicker">PHONE-HOSTED SECURITY DEMO</span>
<h1>A small app.<br>A real, observable flaw.</h1>
<p>Run the framework from your laptop. Watch its requests arrive here,
verify the product lookup, then patch the query and repeat the test.</p>
<section class="card"><h2>01 / Product lookup</h2>
<p>The normal query returns one product. The vulnerable variant concatenates
the <code>id</code> parameter into SQL. The patched variant binds it as data.</p>
<a class="action" href="/products?id=1">Open synthetic product →</a></section>
<section class="card"><h2>02 / Requests from the laptop</h2>
<ul id="events" class="events" aria-live="off"><li>Waiting for requests.</li></ul></section>''',
                        self.server.mode, live=True)
        elif parsed.path == '/products':
            value = parse_qs(parsed.query, keep_blank_values=True).get('id', [''])[0]
            if len(value) > 4096:
                status, body = 400, b'Query exceeds the lab input limit'
            else:
                rows, failed = self.server.lookup(value)
                products = ''.join(f'<article class="product"><b>{escape(str(name))}</b>'
                                   f'<p>{escape(str(description))}</p></article>' for name, description in rows)
                body = page('Product lookup', '<span class="kicker">SYNTHETIC RECORDS ONLY</span>'
                            '<h1>Product lookup</h1><section class="card">'
                            + (products or '<p>No matching product.</p>') + '</section>', self.server.mode)
                event = {'at': datetime.now(timezone.utc).isoformat(), 'client': self.client_address[0],
                         'path': self.path, 'rows': len(rows), 'query_rejected': failed}
                with self.server.lock:
                    self.server.events.append(event)
        elif parsed.path == '/events':
            with self.server.lock:
                body = json.dumps(list(self.server.events)).encode()
            content_type = 'application/json; charset=utf-8'
        elif parsed.path == '/status':
            body = json.dumps({'app': 'Pocket Lab', 'version': '1.0.0', 'mode': self.server.mode,
                               'data': 'synthetic', 'storage': 'in-memory'}).encode()
            content_type = 'application/json; charset=utf-8'
        elif parsed.path == '/app.js':
            body, content_type = APP_JS.encode(), 'text/javascript; charset=utf-8'
        else:
            status, body = 404, b'Not found'
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; "
                         "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='127.0.0.1', help='Use 0.0.0.0 for your phone network demo')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--mode', choices=('vulnerable', 'patched'), default='vulnerable')
    options = parser.parse_args()
    if not 1 <= options.port <= 65535:
        parser.error('--port must be between 1 and 65535')
    with PhoneLab(options.host, options.port, options.mode) as server:
        print(f'\nPocket Lab / {options.mode} / synthetic in-memory data', flush=True)
        print(f'On the phone: http://127.0.0.1:{server.server_port}/', flush=True)
        print(f'Framework endpoint: http://<PHONE-WIFI-IP>:{server.server_port}/products?id=1', flush=True)
        print('Keep Termux in the foreground. Ctrl+C stops and clears the lab.\n', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('\nLab stopped. In-memory records and request events cleared.', flush=True)


if __name__ == '__main__':
    main()
