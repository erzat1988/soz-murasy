"""Сөз мұрасы: static site + reader accounts + admin API. Python stdlib only."""
import base64, gzip, hashlib, hmac, json, mimetypes, os, re, secrets, sqlite3, subprocess, threading, time
import works as W
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'public')
DB_PATH = os.environ.get('DB_PATH', '/data/app.db')
ADMIN_EMAILS = {e.strip().lower() for e in os.environ.get('ADMIN_EMAIL', '').split(',') if e.strip()}
PORT = int(os.environ.get('PORT', '10000'))
SESSION_DAYS = 60
EMAIL_RE = re.compile(r'^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$')
EVENT_TYPES = {'login', 'register', 'logout', 'author', 'work', 'quiz', 'page', 'suggest'}
OCR_SEM = threading.Semaphore(1)
OCR_LANGS = os.environ.get('OCR_LANGS', 'kaz+rus')

_local = threading.local()

def db():
    c = getattr(_local, 'c', None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=15)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('PRAGMA foreign_keys=ON')
        _local.c = c
    return c

def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or '.', exist_ok=True)
    c = db()
    c.executescript('''
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, pw TEXT NOT NULL,
      created INTEGER NOT NULL, last_seen INTEGER, blocked INTEGER DEFAULT 0, admin INTEGER DEFAULT 0,
      nick TEXT DEFAULT '', scores TEXT DEFAULT '{}', pts INTEGER DEFAULT 0, n INTEGER DEFAULT 0, consent INTEGER);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created INTEGER NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL, ref TEXT DEFAULT '', meta TEXT DEFAULT '', at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS ev_uid ON events(uid, at);
    CREATE INDEX IF NOT EXISTS ev_at ON events(at);
    ''')
    c.commit()
    W.init(c, ROOT)

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32).hex()
    return f'{salt}${h}'

def check_pw(pw, stored):
    try:
        salt, _ = stored.split('$', 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_pw(pw, salt), stored)

_rl = {}
_rl_lock = threading.Lock()
def rate_ok(key, limit, window):
    now = time.time()
    with _rl_lock:
        q = [t for t in _rl.get(key, []) if now - t < window]
        ok = len(q) < limit
        if ok:
            q.append(now)
        _rl[key] = q
        if len(_rl) > 20000:
            _rl.clear()
    return ok

_gz = {}
def now(): return int(time.time())

def user_public(u):
    return {'id': u['id'], 'name': u['name'], 'email': u['email'], 'admin': bool(u['admin']),
            'nick': u['nick'] or '', 's': json.loads(u['scores'] or '{}')}

class H(BaseHTTPRequestHandler):
    server_version = 'soz'
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *a):
        if os.environ.get('QUIET'): return
        super().log_message(fmt, *a)

    # ---------- helpers ----------
    def ip(self):
        return (self.headers.get('X-Forwarded-For') or self.client_address[0]).split(',')[0].strip()

    def send(self, code, body=b'', ctype='application/json; charset=utf-8', headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'same-origin')
        for k, v in (headers or {}).items():
            if isinstance(v, list):
                for x in v: self.send_header(k, x)
            else:
                self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def err(self, code, msg):
        self.send(code, {'error': msg})

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > (12_000_000 if self.path.startswith('/api/ocr') else 2_000_000):
            return None
        try:
            return json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return None

    def cookie_token(self):
        for part in (self.headers.get('Cookie') or '').split(';'):
            k, _, v = part.strip().partition('=')
            if k == 'sid': return v
        return None

    def current_user(self):
        t = self.cookie_token()
        if not t: return None
        c = db()
        u = c.execute('SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=? AND s.expires>?', (t, now())).fetchone()
        if not u or u['blocked']: return None
        if not u['last_seen'] or now() - u['last_seen'] > 60:
            c.execute('UPDATE users SET last_seen=? WHERE id=?', (now(), u['id'])); c.commit()
        return u

    def secure(self):
        return self.headers.get('X-Forwarded-Proto', '') == 'https'

    def set_session(self, uid):
        t = secrets.token_urlsafe(32)
        c = db()
        c.execute('INSERT INTO sessions VALUES(?,?,?,?)', (t, uid, now(), now() + SESSION_DAYS * 86400))
        c.execute('DELETE FROM sessions WHERE expires<?', (now(),))
        c.commit()
        return f'sid={t}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_DAYS*86400}' + ('; Secure' if self.secure() else '')

    def log_event(self, uid, typ, ref='', meta=''):
        c = db()
        c.execute('INSERT INTO events(uid,type,ref,meta,at) VALUES(?,?,?,?,?)', (uid, typ, str(ref)[:120], str(meta)[:200], now()))
        c.commit()

    # ---------- routing ----------
    def do_HEAD(self): self.do_GET()

    def do_GET(self):
        p = urlparse(self.path)
        path = p.path
        if path == '/healthz': return self.send(200, 'ok', 'text/plain')
        if path.startswith('/api/'): return self.api_get(path, parse_qs(p.query))
        if path == '/admin' or path == '/admin/': path = '/admin.html'
        return self.static(path)

    def do_POST(self):
        p = urlparse(self.path).path
        if not p.startswith('/api/'): return self.err(404, 'not found')
        # CSRF guard: same-origin JSON requests only
        if 'application/json' not in (self.headers.get('Content-Type') or '') or self.headers.get('X-Req') != '1':
            return self.err(400, 'bad request')
        b = self.body()
        if b is None or not isinstance(b, dict): return self.err(400, 'bad json')
        return self.api_post(p, b)

    # ---------- static ----------
    def dynamic(self, body):
        etag = f'"w{W.version()}-{len(body)}"'
        if self.headers.get('If-None-Match') == etag:
            self.send_response(304); self.send_header('ETag', etag); self.send_header('Content-Length', '0'); self.end_headers(); return
        hdr = {'Cache-Control': 'no-cache', 'ETag': etag}
        if 'gzip' in (self.headers.get('Accept-Encoding') or ''):
            key = ('dyn', etag)
            data = _gz.get(key)
            if data is None:
                data = gzip.compress(body, 6); _gz[key] = data
            hdr['Content-Encoding'] = 'gzip'; hdr['Vary'] = 'Accept-Encoding'
            body = data
        self.send(200, body, 'application/json; charset=utf-8', hdr)

    def static(self, path):
        if path == '/': path = '/index.html'
        if path == '/data/index.json':
            return self.dynamic(W.index_json(db(), ROOT))
        m = re.match(r'^/data/t-([a-z0-9]+)\.json$', path)
        if m:
            if m.group(1) not in W.author_ids(ROOT): return self.send(404, 'Табылмады', 'text/plain; charset=utf-8')
            return self.dynamic(W.texts_json(db(), m.group(1)))
        full = os.path.realpath(os.path.join(ROOT, path.lstrip('/')))
        if not full.startswith(ROOT + os.sep) or not os.path.isfile(full):
            return self.send(404, 'Табылмады', 'text/plain; charset=utf-8')
        ctype = mimetypes.guess_type(full)[0] or 'application/octet-stream'
        if ctype.startswith('text/') or ctype in ('application/json', 'application/javascript'):
            ctype += '; charset=utf-8'
        st = os.stat(full)
        etag = f'"{int(st.st_mtime)}-{st.st_size}"'
        cache = 'no-cache' if full.endswith('.html') else 'public, max-age=3600'
        hdr = {'Cache-Control': cache, 'ETag': etag}
        if self.headers.get('If-None-Match') == etag:
            self.send_response(304); self.send_header('ETag', etag); self.send_header('Content-Length', '0'); self.end_headers(); return
        zip_ok = 'gzip' in (self.headers.get('Accept-Encoding') or '') and (ctype.startswith('text/') or 'json' in ctype)
        if zip_ok:
            key = (full, etag)
            data = _gz.get(key)
            if data is None:
                with open(full, 'rb') as f: data = gzip.compress(f.read(), 6)
                _gz[key] = data
            hdr['Content-Encoding'] = 'gzip'; hdr['Vary'] = 'Accept-Encoding'
        else:
            with open(full, 'rb') as f: data = f.read()
        self.send(200, data, ctype, hdr)

    # ---------- API ----------
    def api_get(self, path, q):
        u = self.current_user()
        if path == '/api/me':
            return self.send(200, {'user': user_public(u) if u else None})
        if path == '/api/board':
            rows = db().execute("SELECT id,nick,pts,n FROM users WHERE nick!='' AND pts>0 AND blocked=0 ORDER BY pts DESC LIMIT 100").fetchall()
            return self.send(200, [{'id': r['id'], 'name': r['nick'], 'pts': r['pts'], 'n': r['n']} for r in rows])
        if path.startswith('/api/admin/'):
            if not u or not u['admin']: return self.err(403, 'forbidden')
            return self.admin_get(path, q)
        return self.err(404, 'not found')

    def api_post(self, path, b):
        c = db()
        if path == '/api/register':
            name = str(b.get('name', '')).strip()[:60]
            email = str(b.get('email', '')).strip().lower()[:254]
            pw = str(b.get('password', ''))
            if not rate_ok('reg:' + self.ip(), 10, 3600): return self.err(429, 'Тым көп әрекет. Біраздан кейін қайталаңыз.')
            if len(name) < 2: return self.err(400, 'Атыңызды жазыңыз')
            if not EMAIL_RE.match(email): return self.err(400, 'Электрондық пошта дұрыс емес')
            if len(pw) < 8 or len(pw) > 200: return self.err(400, 'Құпия сөз кемінде 8 таңба болсын')
            if not b.get('consent'): return self.err(400, 'Келісім белгісін қойыңыз')
            if c.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone(): return self.err(409, 'Бұл поштамен тіркелген аккаунт бар')
            admin = 1 if email in ADMIN_EMAILS else 0
            cur = c.execute('INSERT INTO users(name,email,pw,created,last_seen,admin,consent) VALUES(?,?,?,?,?,?,?)',
                            (name, email, hash_pw(pw), now(), now(), admin, now()))
            c.commit()
            uid = cur.lastrowid
            self.log_event(uid, 'register')
            u = c.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
            return self.send(200, {'user': user_public(u)}, headers={'Set-Cookie': self.set_session(uid)})
        if path == '/api/login':
            email = str(b.get('email', '')).strip().lower()[:254]
            pw = str(b.get('password', ''))
            if not rate_ok('login:' + self.ip(), 20, 900) or not rate_ok('login:' + email, 8, 900):
                return self.err(429, 'Тым көп әрекет. 15 минуттан кейін қайталаңыз.')
            u = c.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
            if not u or not check_pw(pw, u['pw']): return self.err(401, 'Пошта немесе құпия сөз қате')
            if u['blocked']: return self.err(403, 'Аккаунтыңыз бұғатталған')
            if email in ADMIN_EMAILS and not u['admin']:
                c.execute('UPDATE users SET admin=1 WHERE id=?', (u['id'],)); c.commit()
            c.execute('UPDATE users SET last_seen=? WHERE id=?', (now(), u['id'])); c.commit()
            self.log_event(u['id'], 'login')
            u = c.execute('SELECT * FROM users WHERE id=?', (u['id'],)).fetchone()
            return self.send(200, {'user': user_public(u)}, headers={'Set-Cookie': self.set_session(u['id'])})
        if path == '/api/logout':
            t = self.cookie_token()
            u = self.current_user()
            if u: self.log_event(u['id'], 'logout')
            if t: c.execute('DELETE FROM sessions WHERE token=?', (t,)); c.commit()
            return self.send(200, {'ok': True}, headers={'Set-Cookie': 'sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax'})

        u = self.current_user()
        if not u: return self.err(401, 'Кіріңіз')
        if path == '/api/event':
            typ = str(b.get('type', ''))
            if typ not in EVENT_TYPES or typ in ('login', 'register', 'logout'): return self.err(400, 'bad type')
            if not rate_ok('ev:%d' % u['id'], 120, 60): return self.send(200, {'ok': False})
            self.log_event(u['id'], typ, b.get('ref', ''), b.get('meta', ''))
            return self.send(200, {'ok': True})
        if path == '/api/progress':
            s = b.get('s', {})
            if not isinstance(s, dict): return self.err(400, 'bad')
            old = json.loads(u['scores'] or '{}')
            for k, v in list(s.items())[:2000]:
                if isinstance(k, str) and len(k) < 80 and isinstance(v, int) and 0 <= v <= 3:
                    old[k] = max(old.get(k, 0), v)
            nick = str(b.get('nick', u['nick'] or '')).strip()[:24]
            pts = sum(old.values()) * 10
            c.execute('UPDATE users SET scores=?,pts=?,n=?,nick=? WHERE id=?', (json.dumps(old), pts, len(old), nick, u['id']))
            c.commit()
            return self.send(200, {'ok': True, 's': old, 'nick': nick})
        if path == '/api/ocr':
            lim = 300 if u['admin'] else 40
            if not rate_ok('ocr:%d' % u['id'], lim, 3600): return self.err(429, 'Бір сағатта тым көп фото жібердіңіз. Біраздан кейін қайталаңыз.')
            try:
                img = base64.b64decode(str(b.get('image', '')).split(',')[-1], validate=True)
            except Exception:
                return self.err(400, 'Фото оқылмады')
            if len(img) < 1000 or not (img[:3] == b'\xff\xd8\xff' or img[:8] == b'\x89PNG\r\n\x1a\n'):
                return self.err(400, 'Тек JPEG немесе PNG фото қабылданады')
            # The image stays in memory only: it is piped to tesseract and never written to disk or stored.
            if not OCR_SEM.acquire(timeout=60): return self.err(503, 'Сервер бос емес, қайталап көріңіз')
            try:
                r = subprocess.run(['tesseract', 'stdin', 'stdout', '-l', OCR_LANGS], input=img, capture_output=True, timeout=120)
            except Exception:
                return self.err(500, 'Мәтін танылмады')
            finally:
                OCR_SEM.release()
                del img
            text = W.clean_text(r.stdout.decode('utf-8', 'replace'))
            if not text: return self.err(422, 'Фотодан мәтін табылмады. Анығырақ түсіріп көріңіз.')
            return self.send(200, {'text': text})
        if path == '/api/suggest':
            kind = b.get('kind')
            if kind not in ('new', 'fix'): return self.err(400, 'bad kind')
            if not rate_ok('sug:%d' % u['id'], 30, 86400): return self.err(429, 'Бүгінге ұсыныс жеткілікті. Ертең жалғастырыңыз.')
            a = str(b.get('a', ''))
            wid = None
            if kind == 'fix':
                row = c.execute('SELECT id,a FROM works WHERE id=?', (str(b.get('work_id', '')),)).fetchone()
                if not row: return self.err(404, 'Шығарма табылмады')
                wid, a = row['id'], row['a']
            if a not in W.author_ids(ROOT): return self.err(400, 'Авторды таңдаңыз')
            if not W.author_open(a): return self.err(400, 'Бұл автордың шығармалары әлі авторлық құқықпен қорғалған')
            text = W.clean_text(b.get('text'))
            if len(text) < 20: return self.err(400, 'Мәтін тым қысқа')
            t = str(b.get('t', '')).strip()[:200]
            g = str(b.get('g', '')).strip()
            if kind == 'new' and (not t or g not in W.GENRES): return self.err(400, 'Атауы мен жанрын толтырыңыз')
            c.execute('INSERT INTO suggestions(uid,kind,a,work_id,t,g,text,comment,created) VALUES(?,?,?,?,?,?,?,?,?)',
                      (u['id'], kind, a, wid, t, g if g in W.GENRES else '', text, str(b.get('comment', '')).strip()[:1000], now()))
            c.commit()
            self.log_event(u['id'], 'suggest', wid or a, kind)
            return self.send(200, {'ok': True})
        if path.startswith('/api/admin/'):
            if not u['admin']: return self.err(403, 'forbidden')
            return self.admin_post(path, b, u)
        return self.err(404, 'not found')

    # ---------- admin ----------
    def admin_get(self, path, q):
        c = db()
        t = now(); day = 86400
        if path == '/api/admin/stats':
            one = lambda sql, *a: c.execute(sql, a).fetchone()[0]
            daily = c.execute("SELECT (at/86400)*86400 d, COUNT(DISTINCT uid) u, COUNT(*) e FROM events WHERE at>? GROUP BY d ORDER BY d", (t - 30 * day,)).fetchall()
            regs = c.execute("SELECT (created/86400)*86400 d, COUNT(*) n FROM users WHERE created>? GROUP BY d", (t - 30 * day,)).fetchall()
            top_w = c.execute("SELECT ref, COUNT(*) n, COUNT(DISTINCT uid) u FROM events WHERE type='work' AND at>? GROUP BY ref ORDER BY n DESC LIMIT 15", (t - 30 * day,)).fetchall()
            top_a = c.execute("SELECT ref, COUNT(*) n FROM events WHERE type='author' AND at>? GROUP BY ref ORDER BY n DESC LIMIT 10", (t - 30 * day,)).fetchall()
            return self.send(200, {
                'users': one('SELECT COUNT(*) FROM users'),
                'new7': one('SELECT COUNT(*) FROM users WHERE created>?', t - 7 * day),
                'active1': one('SELECT COUNT(*) FROM users WHERE last_seen>?', t - day),
                'active7': one('SELECT COUNT(*) FROM users WHERE last_seen>?', t - 7 * day),
                'opens7': one("SELECT COUNT(*) FROM events WHERE type='work' AND at>?", t - 7 * day),
                'quizzes7': one("SELECT COUNT(*) FROM events WHERE type='quiz' AND at>?", t - 7 * day),
                'daily': [dict(r) for r in daily], 'regs': [dict(r) for r in regs],
                'top_works': [dict(r) for r in top_w], 'top_authors': [dict(r) for r in top_a]})
        if path == '/api/admin/users':
            rows = c.execute('''SELECT u.id,u.name,u.email,u.created,u.last_seen,u.blocked,u.admin,u.nick,u.pts,u.n,
                (SELECT COUNT(*) FROM events e WHERE e.uid=u.id AND e.type='work') opens
                FROM users u ORDER BY COALESCE(u.last_seen,u.created) DESC LIMIT 5000''').fetchall()
            return self.send(200, [dict(r) for r in rows])
        m = re.match(r'^/api/admin/user/(\d+)$', path)
        if m:
            uid = int(m.group(1))
            u = c.execute('SELECT id,name,email,created,last_seen,blocked,admin,nick,pts,n,scores FROM users WHERE id=?', (uid,)).fetchone()
            if not u: return self.err(404, 'not found')
            ev = c.execute('SELECT type,ref,meta,at FROM events WHERE uid=? ORDER BY at DESC LIMIT 500', (uid,)).fetchall()
            d = dict(u); d['scores'] = json.loads(d['scores'] or '{}')
            return self.send(200, {'user': d, 'events': [dict(r) for r in ev]})
        if path == '/api/admin/works':
            rows = c.execute('SELECT id,a,t,g,length(text) len,updated,by_uid FROM works ORDER BY updated DESC').fetchall()
            return self.send(200, {'works': [dict(r) for r in rows], 'genres': W.GENRES})
        m = re.match(r'^/api/admin/work/([a-z0-9-]+)$', path)
        if m:
            r = c.execute('SELECT * FROM works WHERE id=?', (m.group(1),)).fetchone()
            if not r: return self.err(404, 'not found')
            d = dict(r); d['notes'] = json.loads(d['notes'] or '[]'); d['quiz'] = json.loads(d['quiz'] or '[]')
            return self.send(200, d)
        if path == '/api/admin/suggestions':
            st = (q.get('status') or ['pending'])[0]
            rows = c.execute('''SELECT s.*, u.name uname, u.email uemail, w.t wt FROM suggestions s LEFT JOIN users u ON u.id=s.uid
                LEFT JOIN works w ON w.id=s.work_id WHERE s.status=? ORDER BY s.created DESC LIMIT 300''', (st,)).fetchall()
            return self.send(200, [dict(r) for r in rows])
        if path == '/api/admin/counts':
            return self.send(200, {'pending': c.execute("SELECT COUNT(*) FROM suggestions WHERE status='pending'").fetchone()[0]})
        if path == '/api/admin/events':
            ev = c.execute('SELECT e.type,e.ref,e.meta,e.at,u.id uid,u.name FROM events e JOIN users u ON u.id=e.uid ORDER BY e.at DESC LIMIT 300').fetchall()
            return self.send(200, [dict(r) for r in ev])
        return self.err(404, 'not found')

    def admin_post(self, path, b, me):
        c = db()
        if path == '/api/admin/work':
            wid, e = W.save_work(c, ROOT, b, me['id'])
            if e: return self.err(400, e)
            return self.send(200, {'ok': True, 'id': wid})
        m = re.match(r'^/api/admin/work/([a-z0-9-]+)/delete$', path)
        if m:
            c.execute('DELETE FROM works WHERE id=?', (m.group(1),)); c.commit(); W.bump()
            return self.send(200, {'ok': True})
        m = re.match(r'^/api/admin/suggestion/(\d+)/(approve|reject)$', path)
        if m:
            sid, act = int(m.group(1)), m.group(2)
            s_ = c.execute("SELECT * FROM suggestions WHERE id=? AND status='pending'", (sid,)).fetchone()
            if not s_: return self.err(404, 'Ұсыныс табылмады немесе қаралып қойған')
            result = ''
            if act == 'approve':
                d = dict(b.get('work') or {})
                if s_['kind'] == 'fix': d['id'] = s_['work_id']
                else: d.pop('id', None)
                if not d.get('sn'): d['sn'] = 'Оқырман ұсынған'
                wid, e = W.save_work(c, ROOT, d, s_['uid'])
                if e: return self.err(400, e)
                result = wid
            c.execute('UPDATE suggestions SET status=?,decided=?,decided_by=?,result=? WHERE id=?',
                      ('approved' if act == 'approve' else 'rejected', now(), me['id'], result, sid))
            c.commit()
            return self.send(200, {'ok': True, 'id': result})
        m = re.match(r'^/api/admin/user/(\d+)/(block|unblock|delete)$', path)
        if not m: return self.err(404, 'not found')
        uid, act = int(m.group(1)), m.group(2)
        if uid == me['id']: return self.err(400, 'Өз аккаунтыңызға бұл әрекетті жасай алмайсыз')
        if act == 'block':
            c.execute('UPDATE users SET blocked=1 WHERE id=?', (uid,)); c.execute('DELETE FROM sessions WHERE uid=?', (uid,))
        elif act == 'unblock':
            c.execute('UPDATE users SET blocked=0 WHERE id=?', (uid,))
        else:
            c.execute('DELETE FROM users WHERE id=?', (uid,))
        c.commit()
        return self.send(200, {'ok': True})

if __name__ == '__main__':
    init_db()
    srv = ThreadingHTTPServer(('0.0.0.0', PORT), H)
    srv.daemon_threads = True
    print(f'listening on {PORT}', flush=True)
    srv.serve_forever()
