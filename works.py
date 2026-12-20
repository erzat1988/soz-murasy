"""Works storage, data files and quiz generation for Сөз мұрасы."""
import json, os, random, re, threading, time
from datetime import date

WORD = re.compile(r"[А-Яа-яЁёӘәҒғҚқҢңӨөҰұҮүҺһІіIi-]+")
STOP = set("және мен бен пен деп деген дейді болып болды бірақ тағы сондай осындай сенің менің оның біздің сіздің олардың мұның өзінің неге қалай қашан кімге неше екен емес шығар бәрі барлық әрбір ешкім ешбір".split())
PROSE = ('Әңгіме', 'Ертегі', 'Қара сөз', 'Роман', 'Мақала', 'Повесть')
GENRES = ['Өлең', 'Поэма', 'Дастан', 'Толғау', 'Айтыс', 'Батырлар жыры', 'Қара сөз', 'Мысал', 'Әңгіме', 'Повесть', 'Роман', 'Ертегі', 'Аңыз', 'Мақал-мәтел', 'Мақала', 'Пьеса', 'Басқа']
# Authors whose works enter the public domain on a later date (life + 70 years).
FREE_FROM = {'spandiyar': date(2027, 1, 1)}

_lock = threading.Lock()
_cache = {}
_ver = [int(time.time())]

def init(c, root):
    c.executescript('''
    CREATE TABLE IF NOT EXISTS works(
      id TEXT PRIMARY KEY, a TEXT NOT NULL, t TEXT NOT NULL, g TEXT NOT NULL, o INTEGER,
      text TEXT NOT NULL, notes TEXT DEFAULT '[]', src TEXT DEFAULT '', sn TEXT DEFAULT '', sd TEXT DEFAULT '',
      quiz TEXT DEFAULT '[]', created INTEGER, updated INTEGER, by_uid INTEGER);
    CREATE INDEX IF NOT EXISTS works_a ON works(a);
    CREATE TABLE IF NOT EXISTS suggestions(
      id INTEGER PRIMARY KEY, uid INTEGER REFERENCES users(id) ON DELETE SET NULL, kind TEXT NOT NULL,
      a TEXT NOT NULL, work_id TEXT, t TEXT DEFAULT '', g TEXT DEFAULT '', text TEXT NOT NULL, comment TEXT DEFAULT '',
      status TEXT DEFAULT 'pending', created INTEGER NOT NULL, decided INTEGER, decided_by INTEGER, result TEXT);
    CREATE INDEX IF NOT EXISTS sug_status ON suggestions(status, created);
    ''')
    c.commit()
    if c.execute('SELECT COUNT(*) FROM works').fetchone()[0] == 0:
        seed(c, root)

def meta(root):
    if 'meta' not in _cache:
        with open(os.path.join(root, 'data', 'index.json'), encoding='utf-8') as f:
            ix = json.load(f)
        _cache['meta'] = {'eras': ix['eras'], 'authors': [{k: v for k, v in a.items() if k != 'c'} for a in ix['authors']]}
    return _cache['meta']

def author_ids(root):
    return {a['id'] for a in meta(root)['authors']}

def author_open(aid):
    d = FREE_FROM.get(aid)
    return d is None or date.today() >= d

def seed(c, root):
    with open(os.path.join(root, 'data', 'index.json'), encoding='utf-8') as f:
        ix = json.load(f)
    texts = {}
    for a in {w['a'] for w in ix['works']}:
        with open(os.path.join(root, 'data', f't-{a}.json'), encoding='utf-8') as f:
            texts.update(json.load(f))
    now = int(time.time())
    for w in ix['works']:
        t = texts[w['id']]
        c.execute('INSERT INTO works(id,a,t,g,o,text,notes,src,sn,quiz,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
                  (w['id'], w['a'], w['t'], w['g'], w.get('o'), t['text'], json.dumps(t.get('notes', []), ensure_ascii=False),
                   t.get('src', ''), t.get('sn', ''), json.dumps(t.get('quiz', []), ensure_ascii=False), now, now))
    c.commit()

def bump():
    with _lock:
        _ver[0] += 1
        for k in [k for k in _cache if k != 'meta']:
            del _cache[k]

def version():
    return _ver[0]

def _sort_key(order):
    def k(r):
        return (order.get(r['a'], 999), r['o'] if r['o'] is not None else 10**9)
    return k

def index_json(c, root):
    key = 'index'
    if key in _cache:
        return _cache[key]
    m = meta(root)
    rows = c.execute('SELECT id,a,t,g,o,quiz FROM works').fetchall()
    counts = {}
    works = []
    for r in rows:
        counts[r['a']] = counts.get(r['a'], 0) + 1
        w = {'id': r['id'], 'a': r['a'], 't': r['t'], 'g': r['g'], 'q': len(json.loads(r['quiz'] or '[]'))}
        if r['o'] is not None:
            w['o'] = r['o']
        works.append(w)
    authors = [dict(a, c=counts.get(a['id'], 0)) for a in m['authors']]
    body = json.dumps({'eras': m['eras'], 'authors': authors, 'works': works}, ensure_ascii=False, separators=(',', ':')).encode()
    _cache[key] = body
    return body

def texts_json(c, aid):
    key = 't:' + aid
    if key in _cache:
        return _cache[key]
    out = {}
    for r in c.execute('SELECT * FROM works WHERE a=?', (aid,)).fetchall():
        d = {'text': r['text'], 'notes': json.loads(r['notes'] or '[]'), 'src': r['src'] or '', 'quiz': json.loads(r['quiz'] or '[]')}
        if r['sn']: d['sn'] = r['sn']
        if r['sd']: d['sd'] = r['sd']
        out[r['id']] = d
    body = json.dumps(out, ensure_ascii=False, separators=(',', ':')).encode()
    _cache[key] = body
    return body

def make_quiz(c, wid, a, g, text):
    if g in PROSE:
        parts = re.split(r'(?<=[.!?])\s+', text)
    else:
        parts = text.split('\n')
    ls = [p.strip() for p in parts if 25 <= len(p.strip()) <= 160 and not re.search(r'\[\d+\]', p)]
    if not ls:
        return []
    pool = set()
    for (tx,) in c.execute('SELECT text FROM works WHERE a=?', (a,)).fetchall():
        for t in WORD.findall(tx):
            if len(t) >= 5 and t.lower() not in STOP and '-' not in t: pool.add(t.lower())
    for t in WORD.findall(text):
        if len(t) >= 5 and t.lower() not in STOP and '-' not in t: pool.add(t.lower())
    if len(pool) < 60:
        for (tx,) in c.execute('SELECT text FROM works ORDER BY random() LIMIT 40').fetchall():
            for t in WORD.findall(tx):
                if len(t) >= 5 and t.lower() not in STOP and '-' not in t: pool.add(t.lower())
    r = random.Random(wid)
    r.shuffle(ls)
    qs, used = [], set()
    src_all = sorted(pool)
    for l in ls:
        cands = [m for m in WORD.finditer(l) if len(m.group()) >= 5 and m.group().lower() not in STOP and '-' not in m.group() and m.start() > 0]
        if not cands: continue
        m = r.choice(cands); ans = m.group().lower()
        if ans in used: continue
        src = [x for x in src_all if x != ans]
        near = [x for x in src if abs(len(x) - len(ans)) <= 2 and x[-2:] == ans[-2:]] or [x for x in src if abs(len(x) - len(ans)) <= 2]
        if len(near) < 3: continue
        opts = r.sample(near, 3) + [ans]; r.shuffle(opts)
        qs.append({'q': l[:m.start()] + '_____' + l[m.end():], 'o': opts, 'c': opts.index(ans)}); used.add(ans)
        if len(qs) == 3: break
    return qs

def clean_text(s):
    s = str(s or '').replace('\r\n', '\n').replace('\r', '\n')
    s = re.sub(r'[ \t]+\n', '\n', s)
    s = re.sub(r'\n{3,}', '\n\n', s)
    return s.strip()[:400000]

def new_id(c, a):
    n = c.execute("SELECT COUNT(*) FROM works WHERE a=?", (a,)).fetchone()[0]
    while True:
        wid = f'{a}-u{n}'
        if not c.execute('SELECT 1 FROM works WHERE id=?', (wid,)).fetchone():
            return wid
        n += 1

def save_work(c, root, d, uid):
    """Create or update a work from a dict. Returns (work_id, error)."""
    a = str(d.get('a', ''))
    if a not in author_ids(root): return None, 'Автор тізімде жоқ'
    if not author_open(a): return None, 'Бұл автордың шығармалары әлі авторлық құқықпен қорғалған'
    t = str(d.get('t', '')).strip()[:200]
    g = str(d.get('g', '')).strip()
    text = clean_text(d.get('text'))
    if len(t) < 1: return None, 'Шығарманың атауын жазыңыз'
    if g not in GENRES: return None, 'Жанрды таңдаңыз'
    if len(text) < 20: return None, 'Мәтін тым қысқа'
    notes = d.get('notes', [])
    if isinstance(notes, str):
        notes = [x.strip() for x in notes.split('\n') if x.strip()]
    notes = [str(x)[:1000] for x in notes][:300]
    src = str(d.get('src', '')).strip()[:500]
    if src and not re.match(r'^https?://', src): src = ''
    sn = str(d.get('sn', '')).strip()[:100]
    sd = str(d.get('sd', '')).strip()[:300]
    now = int(time.time())
    wid = d.get('id')
    if wid:
        old = c.execute('SELECT * FROM works WHERE id=?', (wid,)).fetchone()
        if not old: return None, 'Шығарма табылмады'
        quiz = make_quiz(c, wid, a, g, text) if (text != old['text'] or g != old['g']) else json.loads(old['quiz'] or '[]')
        c.execute('UPDATE works SET a=?,t=?,g=?,text=?,notes=?,src=?,sn=?,sd=?,quiz=?,updated=? WHERE id=?',
                  (a, t, g, text, json.dumps(notes, ensure_ascii=False), src, sn, sd, json.dumps(quiz, ensure_ascii=False), now, wid))
    else:
        wid = new_id(c, a)
        if not sn and not src: sn = 'Сайт әкімшісі қосқан'
        quiz = make_quiz(c, wid, a, g, text)
        c.execute('INSERT INTO works(id,a,t,g,text,notes,src,sn,sd,quiz,created,updated,by_uid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                  (wid, a, t, g, text, json.dumps(notes, ensure_ascii=False), src, sn, sd, json.dumps(quiz, ensure_ascii=False), now, now, uid))
    c.commit()
    bump()
    return wid, None
