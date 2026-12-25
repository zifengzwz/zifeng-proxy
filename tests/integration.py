"""End-to-end compatibility checks; requires only Python 3 and openssl."""
import base64
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

TEST, PROD = sys.argv[1:]
ROOT = Path(__file__).resolve().parents[1]
LO = '127.0.0.1'
PREFIX = '/random-path_123'
AUTH = {'username': 'operator', 'password': 'private #secret-2026'}
OLD_SECRET = 'previous-key-123'
OLD_LINK = 'old_subscription_' + 'A'*26
CTX = ssl._create_unverified_context()


def unused_port():
    with socket.socket() as s:
        s.bind((LO, 0))
        return s.getsockname()[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


@contextlib.contextmanager
def echo(server_type, handler):
    with server_type((LO, 0), handler) as server:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()


def provision():
    shutil.copytree(ROOT/'public', 'public')
    os.mkdir('data')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=localhost',
                    '-keyout','key.pem','-out','cert.pem','-days','1'],check=True,stderr=subprocess.DEVNULL)
    # Snapshot of the first per-device Node.js schema (before UDP columns).
    with sqlite3.connect('data/panel.db') as db:
        db.executescript('''CREATE TABLE settings(id INTEGER PRIMARY KEY,hash TEXT NOT NULL);
          CREATE TABLE devices(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE COLLATE NOCASE,
          link TEXT UNIQUE NOT NULL,secret TEXT NOT NULL,credential TEXT UNIQUE NOT NULL,
          enabled INTEGER DEFAULT 1,ip TEXT DEFAULT '',client TEXT DEFAULT '',up INTEGER DEFAULT 0,
          down INTEGER DEFAULT 0,last INTEGER DEFAULT 0);''')
        db.execute('INSERT INTO devices(name,link,secret,credential,up,down) VALUES(?,?,?,?,12,7)',
                   ('老设备', OLD_LINK, OLD_SECRET, hashlib.sha224(OLD_SECRET.encode()).hexdigest()))
    db.close()


class Panel:
    def __init__(self):
        self.web, self.proxy = unused_port(), unused_port()
        while self.web == self.proxy:
            self.proxy = unused_port()
        self.origin = 'https://panel.example.org:' + str(self.web)
        self.cookie = ''

    def config(self, extra=''):
        Path('.env').write_text(f'''DOMAIN=panel.example.org
WEB_PORT={self.web}
PROXY_PORT={self.proxy}
ADMIN_PATH={PREFIX[1:]}
ADMIN_USERNAME={AUTH['username']}
ADMIN_PASSWORD="{AUTH['password']}"
TLS_CERT=cert.pem
TLS_KEY=key.pem
WORKER_THREADS=4
UDP_TIMEOUT=2
TRAFFIC_FLUSH_INTERVAL=1
{extra}
''')

    def raw(self, path, body=None, status=200, **headers):
        conn = http.client.HTTPSConnection(LO, self.web, context=CTX, timeout=5)
        try:
            h = {'Origin':self.origin, 'Cookie':self.cookie, 'Content-Type':'application/json', **headers}
            conn.request('POST' if body is not None else 'GET',path,json.dumps(body) if body is not None else None,h)
            resp = conn.getresponse()
            result = resp.read().decode()
            assert resp.status == status, (path.split('?')[0],resp.status,status,result[:120])
            if resp.getheader('Set-Cookie'):
                cookie = resp.getheader('Set-Cookie')
                assert 'HttpOnly' in cookie and 'Secure' in cookie
                self.cookie = cookie.split(';')[0]
            return result
        finally:
            conn.close()

    def raw_bytes(self, path, body=None, status=200, **headers):
        conn = http.client.HTTPSConnection(LO, self.web, context=CTX, timeout=10)
        try:
            h = {'Origin':self.origin, 'Cookie':self.cookie, 'Content-Type':'application/octet-stream', **headers}
            conn.request('POST' if body is not None else 'GET', path, body, h)
            resp = conn.getresponse()
            data = resp.read()
            assert resp.status == status, (path.split('?')[0], resp.status, status, data[:120])
            return data
        finally:
            conn.close()

    def api(self, route, *args, **kw):
        return json.loads(self.raw(PREFIX+'/api/'+route,*args,**kw))

    def me(self):
        return self.api('me')

    @contextlib.contextmanager
    def serve(self):
        p = subprocess.Popen([TEST])
        try:
            for _ in range(100):
                assert p.poll() is None, 'test server exited early'
                try:
                    self.raw('/',status=404)
                    break
                except (ConnectionError, OSError):
                    time.sleep(.05)
            else:
                raise RuntimeError('server did not start')
            yield
        finally:
            p.terminate()
            try:
                p.wait(8)
            except subprocess.TimeoutExpired:
                p.kill();p.wait();raise
            assert p.returncode == 0, p.returncode

    def tunnel(self, key, port, udp=False, initial=b''):
        sock = CTX.wrap_socket(socket.create_connection((LO,self.proxy),timeout=4),server_hostname='localhost')
        address = b'\x01\0\0\0\0' if udp else b'\x03\x0bexample.org'
        auth = hashlib.sha224(key.encode()).hexdigest().encode()+b'\r\n'
        sock.sendall(auth[:22])
        sock.sendall(auth[22:]+bytes([3 if udp else 1])+address+struct.pack('!H',port)+b'\r\n'+initial)
        return sock


def read_n(sock,n):
    data = bytearray()
    while len(data)<n:
        chunk=sock.recv(n-len(data))
        assert chunk, 'unexpected EOF'
        data.extend(chunk)
    return bytes(data)


def closed(sock):
    try:
        assert not sock.recv(1), 'revoked connection still active'
    except (ConnectionResetError,ssl.SSLEOFError):
        pass


def exercise(panel,tcp_port,udp_port):
    duplicate=subprocess.run([TEST],timeout=5,stderr=subprocess.PIPE)
    assert duplicate.returncode!=0 and '数据目录'.encode() in duplicate.stderr
    panel.raw('/api/login',AUTH,404)
    for path in ('/style.css','/app.js',PREFIX+'other','/api/me'):
        panel.raw(path,status=404)
    html=panel.raw(PREFIX)
    assert html==panel.raw(PREFIX+'/') and PREFIX+'/app.js' in html and '子峰代理' in html and '{{' not in html
    panel.raw(PREFIX+'/app.js');panel.raw(PREFIX+'/style.css')
    panel.api('me',status=401);panel.api('logs',status=401)
    panel.api('speedtest/ping',status=401)
    panel.raw_bytes(PREFIX+'/api/speedtest/download?mb=1',status=401)
    panel.raw_bytes(PREFIX+'/api/speedtest/upload',b'abc',status=401)
    panel.api('login',AUTH,403,Origin='https://foreign.example.org')
    panel.api('login',{'password':AUTH['password']},401)
    panel.api('login',AUTH)
    before=panel.me()
    server=before['server']
    assert server['runtime']=='C++20' and server['platform'].startswith('Linux ')
    assert server['version'] and server['uptimeSeconds']>=server['serviceSeconds']>=0
    assert 0<=server['memoryUsed']<=server['memoryTotal'] and server['rss']>0
    deadline=time.monotonic()+5
    while server['cpuPercent'] is None and time.monotonic()<deadline:
        time.sleep(.25)
        server=panel.me()['server']
    assert 0<=server['cpuPercent']<=100 and 0<=server['processCpuPercent']<=100
    assert server['serviceSeconds']>=2
    assert before['up']==12 and before['down']==7 and before['devices'][0]['udpUp']==0
    assert before['devices'][0]['url']==panel.origin+'/sub/'+OLD_LINK
    assert OLD_SECRET in panel.raw('/sub/'+OLD_LINK)
    panel.api('devices',{'name':'  '},400)
    panel.api('devices',{'name':'手机'})
    panel.api('devices',{'name':'手机'},409)
    phone=panel.me()['devices'][0]
    assert phone['name']=='手机' and 'secret' not in phone
    path=urllib.parse.urlsplit(phone['url']).path
    yaml=panel.raw(path)
    secret=re.search(r'password: "([^"]+)"',yaml).group(1)
    assert 'udp: true' in yaml and 'server: panel.example.org' in yaml and f'port: {panel.proxy}' in yaml
    assert 'skip-cert-verify: false' in yaml
    rocket=base64.b64decode(panel.raw(path,**{'User-Agent':'Shadowrocket'})).decode()
    assert rocket.startswith(f'trojan://{secret}@panel.example.org:{panel.proxy}?')

    def change(action,**args):
        return panel.api('device',{'id':phone['id'],'action':action,**args})

    def roundtrip(n):
        payload=bytes([n])*65537
        with panel.tunnel(OLD_SECRET,tcp_port,initial=payload[:64]) as sock:
            sock.sendall(payload[64:])
            assert read_n(sock,len(payload))==payload
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(roundtrip, range(12)))
    with panel.tunnel(secret,tcp_port,initial=b'hello') as tcp, panel.tunnel(secret,0,udp=True) as udp:
        assert read_n(tcp,5)==b'hello'
        frame=b'\x03\x0bexample.org'+struct.pack('!HH',udp_port,4)+b'\r\nping'
        response=b'\x01'+socket.inet_aton(LO)+struct.pack('!HH',udp_port,4)+b'\r\nping'
        udp.sendall(frame[:6]);udp.sendall(frame[6:]+frame)
        assert read_n(udp,len(response)*2)==response*2
        view=panel.me();item,other=view['devices']
        assert item['udpUp']==item['udpDown']==8 and item['online']==2 and item['udpOnline']==1,item
        assert item['up']==13 and item['down']==13 and other['up']==12+12*65537
        change('udp',enabled=False);closed(udp)
        assert 'udp: false' in panel.raw(path)
        tcp.sendall(b'yes');assert read_n(tcp,3)==b'yes'
        with panel.tunnel(secret,0,udp=True,initial=frame) as denied:closed(denied)
        change('udp',enabled=True)
        change('rename',name='新手机')
        assert panel.me()['devices'][0]['name']=='新手机'
        change('toggle');closed(tcp);panel.raw(path,status=404)
        change('toggle')
    with panel.tunnel(secret,tcp_port,initial=b'a') as sock:
        assert read_n(sock,1)==b'a'
        change('rotate');closed(sock)
    with panel.tunnel(secret,tcp_port,initial=b'b') as denied:closed(denied)
    panel.raw(path,status=404)
    link=panel.me()['devices'][0]['url']
    assert link!=phone['url']
    logs=panel.api('logs')['entries']
    assert logs and all(s not in json.dumps(logs) for s in [secret,OLD_SECRET,AUTH['password'],PREFIX,path])
    assert panel.api('logs?type=proxy&ip=127.0.0.1')['entries']
    assert not panel.api('logs?to=1')['entries']
    panel.api('logs?from=5&to=1',status=400)
    panel.api('logs/clear',{},400);panel.api('logs/clear',{'confirm':True})
    assert any('清空' in e['event'] for e in panel.api('logs')['entries'])
    assert panel.api('speedtest/ping')['ok'] is True
    blob = panel.raw_bytes(PREFIX+'/api/speedtest/download?mb=1')
    assert len(blob) == 1048576 and len(set(blob[:256])) > 32
    panel.raw_bytes(PREFIX+'/api/speedtest/download?mb=0',status=400)
    panel.raw_bytes(PREFIX+'/api/speedtest/download?mb=65',status=400)
    up_resp = json.loads(panel.raw_bytes(PREFIX+'/api/speedtest/upload', b'x'*262144).decode())
    assert up_resp == {'ok': True, 'bytes': 262144}
    panel.raw_bytes(PREFIX+'/api/speedtest/upload', b'x'*1024, status=403, Origin='https://foreign.example.org')
    panel.api('devices', {'name': 'a'*5000}, status=413)
    panel.api('logout',{});panel.api('me',status=401)
    for _ in range(10):
        panel.api('login',{'username':'operator','password':'bad password'},401)
    panel.api('login',AUTH,429)
    return link


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp,contextlib.chdir(tmp):
        provision()
        panel=Panel();panel.config('UDP_ENABLED=invalid')
        assert subprocess.run([PROD,'--check']).returncode!=0
        panel.config();subprocess.run([PROD,'--check'],check=True)
        with echo(socketserver.ThreadingTCPServer,Echo) as tcp,echo(socketserver.UDPServer,Udp) as udp,panel.serve():
            link=exercise(panel,tcp,udp)
        panel.config('UDP_ENABLED=false')
        with echo(socketserver.ThreadingTCPServer,Echo) as tcp,panel.serve():
            panel.api('login',AUTH)
            item=panel.me()['devices'][0]
            assert item['url']==link and item['udpDown']==8 and item['up']==17,item
            assert 'udp: false' in panel.raw(urllib.parse.urlsplit(link).path)
            active=panel.tunnel(OLD_SECRET,tcp,initial=b'last')
            assert read_n(active,4)==b'last'
        closed(active);active.close()
        with sqlite3.connect('data/panel.db') as db:
            assert db.execute('SELECT up FROM devices WHERE id=1').fetchone()[0]==12+12*65537+4
        db.close()
        # Check a fresh install as well as the above in-place upgrade.
        Path('data').rename('saved-data')
        panel.config('LOG_ENABLED=false')
        with panel.serve():
            panel.api('me',status=401)
            panel.api('login',AUTH)
            assert panel.me()['devices']==[]
            assert panel.api('logs')['enabled'] is False
            panel.api('devices',{'name':'first'})
            assert panel.me()['devices'][0]['udpEnabled'] is True
        print('HTTPS, migration, subscriptions, TCP, UDP, controls, logs, restart: OK')
