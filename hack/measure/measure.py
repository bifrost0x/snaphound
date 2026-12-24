"""Lets a fresh Snaphound scan sets of snapshots and reports what it says.

usage: measure.py <url> <setup code> <output.json> [--rules] <directory>...
Alerts are received by a webhook on this container, so that the messages a
user would get are counted and not the entries of a table.

With PBS_SERVER, PBS_TOKEN and PBS_FINGERPRINT set, the machines of that
Proxmox Backup Server are scanned as well.
"""
import http.server, json, os, socket, sys, threading, time

import requests

args = [a for a in sys.argv[1:] if a != '--rules']
url, code, output, dirs = args[0], args[1], args[2], args[3:]
api = url + '/api/v1'
s = requests.Session()
messages = []


class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        messages.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


server = http.server.ThreadingHTTPServer(('', 9000), Hook)
threading.Thread(target=server.serve_forever, daemon=True).start()


def call(method, path, body=None):
    r = s.request(method, api + path, json=body, timeout=900)
    if r.status_code >= 400:
        sys.exit(f'{method} {path}: {r.status_code} {r.text[:300]}')
    return r.json() if r.content else None


s.headers['X-CSRF-Token'] = call('POST', '/setup', {'username': 'admin', 'password': 'measurement password', 'code': code})['csrf']
call('POST', '/channels', {'name': 'hook', 'kind': 'webhook', 'min_severity': 'info', 'enabled': True,
                          'values': {'url': f'http://{socket.gethostname()}:9000/'}})
if '--rules' in sys.argv:
    call('POST', '/rules/feed', {})
    print([(r['name'], r.get('description') or r.get('feed')) for r in call('GET', '/rules')])
print(json.dumps(call('GET', '/system'))[:600])
started = time.time()
for d in dirs:
    name = '/'.join(d.rstrip('/').split('/')[-2:])
    call('POST', '/sources', {'name': name, 'kind': 'dir', 'enabled': True, 'interval_sec': 86400, 'backfill': 60,
                              'values': {'path': d, 'name': name}})
expected = len(dirs)
if os.environ.get('PBS_SERVER'):
    expected += 2  # each machine is listed by blocks and by files
    call('POST', '/sources', {'name': 'pbs', 'kind': 'pbs', 'enabled': True, 'interval_sec': 86400, 'backfill': 60,
                              'values': {'server': os.environ['PBS_SERVER'], 'datastore': 'main', 'vm_files': 'Files and blocks',
                                         'token_id': 'snaphound@pbs!scan', 'token_secret': os.environ['PBS_TOKEN'],
                                         'fingerprint': os.environ['PBS_FINGERPRINT']}})
while True:
    time.sleep(3)
    w = call('GET', '/workloads')
    left = sum(x['pending'] for x in w)
    if len(w) >= expected and not left:
        break
    if int(time.time()) % 60 < 3:
        print(int(time.time() - started), 's', len(w), 'workloads', left, 'snapshots left', flush=True)
seconds = time.time() - started
time.sleep(25)  # deliveries run every few seconds
result = {'seconds': round(seconds), 'messages': messages, 'workloads': {}}
for x in w:
    snaps = call('GET', f"/workloads/{x['id']}/snapshots?limit=100")
    found = call('GET', f"/findings?workload={x['id']}&limit=200")
    result['workloads'][x['name']] = {'snapshots': snaps, 'findings': found}
with open(output, 'w') as f:
    json.dump(result, f)
print('done in', result['seconds'], 's,', len(messages), 'messages')
