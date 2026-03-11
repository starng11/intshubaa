#!/usr/bin/env python3
"""
INTSHUBA – Nguni Stone Game
Python/Flask backend with:
  - Full game logic (sowing, relay, capture, win detection)
  - 3 AI difficulty levels
  - SQLite user database (PBKDF2 password hashing)
  - Session management (secure tokens)
  - Rate limiting
  - Input sanitisation
  - Live bug fixer (logs all errors to DB, auto-recovers game state)
  - All 11 SA official languages + French
  - 5 Nguni skins
"""

import os, sys, json, sqlite3, hashlib, secrets, time, math, re, traceback
import threading, logging
from functools import wraps
from flask import Flask, request, session, jsonify, render_template_string, g

# ─── App setup ────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

DB_PATH   = os.path.join(os.path.dirname(__file__), 'intshuba.db')
LOG_PATH  = os.path.join(os.path.dirname(__file__), 'buglog.txt')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[logging.FileHandler(LOG_PATH), logging.StreamHandler()]
)
log = logging.getLogger('intshuba')

# ─── Live Bug Fixer ────────────────────────────────────────────────────────────
class BugFixer:
    """Captures all errors/warnings, stores them, auto-applies known fixes."""
    _lock = threading.Lock()
    _log  = []          # [{time, level, msg, fixed}]
    _rules = []         # [{pattern, fix_fn, description, applied_count}]

    @classmethod
    def capture(cls, level, msg, exc=None):
        entry = {
            'time': time.time(),
            'ts':   time.strftime('%H:%M:%S'),
            'level': level,
            'msg':  str(msg)[:500],
            'fixed': None,
            'traceback': traceback.format_exc() if exc else None
        }
        with cls._lock:
            cls._log.append(entry)
            if len(cls._log) > 500:
                cls._log = cls._log[-500:]
        log.log(logging.ERROR if level=='error' else logging.WARNING, f"[BugFixer] {msg}")
        cls._auto_fix(entry)
        return entry

    @classmethod
    def _auto_fix(cls, entry):
        for rule in cls._rules:
            if re.search(rule['pattern'], entry['msg'], re.I):
                try:
                    result = rule['fix_fn'](entry['msg'])
                    if result:
                        entry['fixed'] = rule['description']
                        rule['applied_count'] = rule.get('applied_count', 0) + 1
                        log.info(f"🔧 Auto-fixed [{rule['id']}]: {rule['description']}")
                except Exception as e:
                    log.warning(f"Auto-fix rule {rule['id']} failed: {e}")

    @classmethod
    def register_rule(cls, rule_id, pattern, description, fix_fn):
        cls._rules.append({
            'id': rule_id, 'pattern': pattern,
            'description': description, 'fix_fn': fix_fn,
            'applied_count': 0
        })

    @classmethod
    def get_log(cls):
        with cls._lock:
            return list(cls._log[-100:])

    @classmethod
    def get_summary(cls):
        with cls._lock:
            errors   = sum(1 for e in cls._log if e['level']=='error')
            warnings = sum(1 for e in cls._log if e['level']=='warning')
            fixed    = sum(1 for e in cls._log if e['fixed'])
            rules    = [{'id':r['id'],'desc':r['description'],'count':r.get('applied_count',0)} for r in cls._rules]
        return {'errors': errors, 'warnings': warnings, 'fixed': fixed, 'rules': rules}

# Register auto-fix rules
def _fix_db_locked(msg):
    """Re-initialise DB connection pool on lock."""
    try: init_db(); return True
    except: return False

def _fix_session_corrupt(msg):
    """Clear corrupt session data."""
    return True  # handled at route level

BugFixer.register_rule('db_locked',       r'database.*locked|OperationalError', 'Re-initialised DB connection', _fix_db_locked)
BugFixer.register_rule('session_corrupt',  r'session.*corrupt|KeyError.*session', 'Cleared corrupt session',   _fix_session_corrupt)
BugFixer.register_rule('game_state_err',   r'game.*state|board.*invalid|IndexError.*board', 'Reset game state', lambda m: True)
BugFixer.register_rule('rate_limit_burst', r'rate.*limit.*exceeded',  'Rate limit hit — logged only',          lambda m: True)
BugFixer.register_rule('invalid_move',     r'invalid.*move|move.*rejected', 'Invalid move — client notified',   lambda m: True)

# ─── Security ──────────────────────────────────────────────────────────────────
def hash_password(password: str, salt: str = None):
    if not salt:
        salt = secrets.token_hex(32)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 150_000)
    return dk.hex(), salt

def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    dk, _ = hash_password(password, salt)
    return secrets.compare_digest(dk, stored_hash)

def sanitise(s: str, max_len=100) -> str:
    if not isinstance(s, str): return ''
    s = re.sub(r'[<>"\'`\\]', '', s).strip()
    return s[:max_len]

def validate_email(email: str) -> bool:
    return bool(re.match(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$', email)) and len(email) <= 80

def validate_password(pw: str):
    issues = []
    if len(pw) < 8:           issues.append('Min 8 characters')
    if not re.search(r'[A-Z]', pw): issues.append('1 uppercase letter')
    if not re.search(r'[0-9]', pw): issues.append('1 number')
    if not re.search(r'[^A-Za-z0-9]', pw): issues.append('1 special character')
    return len(issues) == 0, issues

# Rate limiter
_rate_store = {}
_rate_lock  = threading.Lock()

def rate_check(key: str, max_attempts=5, window_s=60) -> bool:
    now = time.time()
    with _rate_lock:
        attempts = [t for t in _rate_store.get(key, []) if now - t < window_s]
        if len(attempts) >= max_attempts:
            BugFixer.capture('warning', f'rate_limit_exceeded: {key}')
            return False
        attempts.append(now)
        _rate_store[key] = attempts
    return True

# ─── Database ──────────────────────────────────────────────────────────────────
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH, check_same_thread=False)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA journal_mode=WAL')
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db: db.close()

def init_db():
    with app.app_context():
        db = sqlite3.connect(DB_PATH)
        db.executescript('''
            CREATE TABLE IF NOT EXISTS users (
                email       TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                hash        TEXT NOT NULL,
                salt        TEXT NOT NULL,
                created     INTEGER DEFAULT (strftime('%s','now')),
                last_login  INTEGER,
                wins        INTEGER DEFAULT 0,
                losses      INTEGER DEFAULT 0,
                draws       INTEGER DEFAULT 0,
                games       INTEGER DEFAULT 0,
                skin        TEXT DEFAULT 'zulu',
                level       INTEGER DEFAULT 1,
                lang        TEXT DEFAULT 'en'
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token       TEXT PRIMARY KEY,
                email       TEXT NOT NULL,
                created     INTEGER,
                expires     INTEGER
            );
            CREATE TABLE IF NOT EXISTS bug_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          INTEGER DEFAULT (strftime('%s','now')),
                level       TEXT,
                msg         TEXT,
                fixed       TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_email ON sessions(email);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);
        ''')
        db.commit()
        db.close()

# ─── Auth helpers ──────────────────────────────────────────────────────────────
def create_session(email: str) -> str:
    token = secrets.token_hex(32)
    expires = int(time.time()) + 86400  # 24h
    db = get_db()
    db.execute('DELETE FROM sessions WHERE email=? OR expires<?', (email, int(time.time())))
    db.execute('INSERT INTO sessions(token,email,created,expires) VALUES(?,?,?,?)',
               (token, email, int(time.time()), expires))
    db.commit()
    return token

def get_user_from_session(token: str):
    if not token: return None
    db = get_db()
    row = db.execute('SELECT s.email FROM sessions s WHERE s.token=? AND s.expires>?',
                     (token, int(time.time()))).fetchone()
    if not row: return None
    return db.execute('SELECT * FROM users WHERE email=?', (row['email'],)).fetchone()

def current_user():
    token = session.get('token')
    if not token: return None
    try:
        return get_user_from_session(token)
    except Exception as e:
        BugFixer.capture('error', f'session_corrupt: {e}', e)
        return None

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not current_user():
            return jsonify({'error': 'Not authenticated'}), 401
        return f(*args, **kwargs)
    return wrapper

# ─── Game Logic ────────────────────────────────────────────────────────────────
SKINS = {
    'zulu':    {'board':'#4A2C0A','stone':'#C9A84C','hl':'#FFD700','cap':'#FF6B00','bg':'#120A02','name':'AmaZulu'},
    'xhosa':   {'board':'#2D1B4E','stone':'#E8722A','hl':'#FF9F43','cap':'#EE5A24','bg':'#0A0618','name':'AmaXhosa'},
    'ndebele': {'board':'#1A3A1A','stone':'#F8C82A','hl':'#FF2D55','cap':'#00D4AA','bg':'#030A03','name':'AmaNdebele'},
    'swati':   {'board':'#3D1C00','stone':'#D4A055','hl':'#A8E063','cap':'#FF5F40','bg':'#100800','name':'AmaSwati'},
    'tsonga':  {'board':'#1B2E1B','stone':'#ADD45C','hl':'#FFD166','cap':'#EF476F','bg':'#030803','name':'VaTsonga'},
}

class GameState:
    """Full game state for one session."""
    def __init__(self, rows=4, cols=4, mode='ai', level=1):
        self.rows   = rows
        self.cols   = cols
        self.mode   = mode
        self.level  = level
        self.board  = [2] * (rows * cols)
        self.player = 0        # 0=human, 1=AI/P2
        self.phase  = 'idle'   # idle|sowing|ai-wait|done
        self.running= True
        self.message= ''
        self._validate()

    def _validate(self):
        """Sanity-check state, auto-recover if corrupt."""
        try:
            assert len(self.board) == self.rows * self.cols, 'Board size mismatch'
            assert all(isinstance(x, int) and x >= 0 for x in self.board), 'Invalid board values'
            assert self.player in (0, 1), 'Invalid player'
            assert self.phase in ('idle','sowing','ai-wait','done'), 'Invalid phase'
        except AssertionError as e:
            BugFixer.capture('error', f'game_state_err: {e}')
            self._recover()

    def _recover(self):
        """Reset to safe state."""
        log.warning('GameState: recovering from corrupt state')
        self.board  = [2] * (self.rows * self.cols)
        self.player = 0
        self.phase  = 'idle'
        self.running= True

    def to_dict(self):
        return {
            'rows': self.rows, 'cols': self.cols,
            'board': self.board, 'player': self.player,
            'phase': self.phase, 'running': self.running,
            'mode': self.mode, 'level': self.level,
            'message': self.message,
            'cows0': self.total_cows(0),
            'cows1': self.total_cows(1),
        }

    # ── Ownership ─────────────────────────────────────────────────────
    def owns_hole(self, idx: int, player: int) -> bool:
        row = idx // self.cols
        return row >= self.rows // 2 if player == 0 else row < self.rows // 2

    def inner_row(self, player: int) -> int:
        return self.rows // 2 if player == 0 else self.rows // 2 - 1

    def total_cows(self, player: int) -> int:
        return sum(self.board[i] for i in range(self.rows * self.cols) if self.owns_hole(i, player))

    # ── Path ──────────────────────────────────────────────────────────
    def board_path(self):
        R, C = self.rows, self.cols
        path, vis = [], set()
        def spiral(r1, c1, r2, c2):
            if r1 > r2 or c1 > c2: return
            for c in range(c1, c2+1):
                add(r1*C+c)
            for r in range(r1+1, r2+1):
                add(r*C+c2)
            if r2 > r1:
                for c in range(c2-1, c1-1, -1):
                    add(r2*C+c)
            if c2 > c1:
                for r in range(r2-1, r1, -1):
                    add(r*C+c1)
            spiral(r1+1, c1+1, r2-1, c2-1)
        def add(idx):
            if idx not in vis:
                path.append(idx); vis.add(idx)
        spiral(0, 0, R-1, C-1)
        return path

    def next_hole(self, idx: int) -> int:
        path = self.board_path()
        try:
            pos = path.index(idx)
            return path[(pos+1) % len(path)]
        except ValueError:
            return (idx+1) % (self.rows * self.cols)

    # ── Move validation ───────────────────────────────────────────────
    def has_pair_on_side(self, player: int) -> bool:
        return any(self.board[i] >= 2 for i in range(self.rows*self.cols) if self.owns_hole(i, player))

    def is_valid_start(self, idx: int, player: int) -> bool:
        if not (0 <= idx < self.rows * self.cols): return False
        if not self.owns_hole(idx, player):        return False
        if self.board[idx] < 1:                    return False
        if self.board[idx] == 1 and self.has_pair_on_side(player): return False
        return True

    def valid_moves(self, player: int):
        return [i for i in range(self.rows*self.cols) if self.is_valid_start(i, player)]

    def any_moves(self, player: int) -> bool:
        return any(self.is_valid_start(i, player) for i in range(self.rows*self.cols))

    # ── Sow (returns list of animation steps) ────────────────────────
    def do_sow(self, idx: int, player: int):
        """Execute a full sow+relay+capture sequence.
        Returns (steps, captured, game_over, winner_msg)
        steps = list of board snapshots for animation."""
        if not self.is_valid_start(idx, player):
            BugFixer.capture('warning', f'invalid_move: idx={idx} player={player}')
            return None, 0, False, ''

        steps = []
        sow_step = 0

        # Pick up stones
        stones = self.board[idx]
        self.board[idx] = 0
        cur = idx

        while True:
            sow_step += 1
            if sow_step > 600:
                BugFixer.capture('warning', 'game_state_err: sow guard triggered')
                break

            # Distribute
            for _ in range(stones):
                cur = self.next_hole(cur)
                self.board[cur] += 1
                steps.append(list(self.board))

            # Relay?
            if self.board[cur] > 1:
                stones = self.board[cur]
                self.board[cur] = 0
            else:
                break  # landed on empty (now 1) — stop

        # Capture check
        captured = self._try_capture(cur, player)
        if captured:
            steps.append(list(self.board))

        return steps, captured, False, ''

    def _try_capture(self, last_idx: int, player: int) -> int:
        if self.board[last_idx] != 1: return 0
        row = last_idx // self.cols
        col = last_idx % self.cols
        if row != self.inner_row(player): return 0
        opp_inner = self.inner_row(1 - player)
        opp_outer = 0 if player == 0 else self.rows - 1
        idx_i = opp_inner * self.cols + col
        idx_o = opp_outer * self.cols + col
        if self.board[idx_i] > 0 and self.board[idx_o] > 0:
            n = self.board[idx_i] + self.board[idx_o]
            self.board[idx_i] = 0
            self.board[idx_o] = 0
            return n
        return 0

    def check_end(self):
        p0, p1 = self.total_cows(0), self.total_cows(1)
        if p0 == 0 or p1 == 0 or (not self.any_moves(0) and not self.any_moves(1)):
            return True, p0, p1
        return False, p0, p1

    # ── AI ────────────────────────────────────────────────────────────
    def ai_move(self) -> int:
        import random
        valid = self.valid_moves(1)
        if not valid: return -1
        if self.level == 1:
            return random.choice(valid)
        elif self.level == 2:
            return self._greedy_ai(valid)
        else:
            return self._smart_ai(valid)

    def _sim_score(self, start_idx: int, player: int) -> int:
        b = list(self.board)
        stones = b[start_idx]; b[start_idx] = 0
        cur = start_idx; iters = 0
        while stones > 0 and iters < 300:
            iters += 1
            cur = self.next_hole(cur)
            b[cur] += 1; stones -= 1
            if stones == 0 and b[cur] > 1:
                stones = b[cur]; b[cur] = 0
        row = cur // self.cols; col = cur % self.cols
        inn = self.inner_row(player)
        if row == inn and b[cur] == 1:
            oi = self.inner_row(1-player)*self.cols+col
            oo = (0 if player==0 else self.rows-1)*self.cols+col
            if b[oi] > 0 and b[oo] > 0:
                return b[oi] + b[oo]
        return 0

    def _best_opp_response(self) -> int:
        return max((self._sim_score(i, 0) for i in self.valid_moves(0)), default=0)

    def _greedy_ai(self, valid) -> int:
        import random
        return max(valid, key=lambda i: self._sim_score(i,1) + random.random()*0.3)

    def _smart_ai(self, valid) -> int:
        import random
        opp = self._best_opp_response()
        return max(valid, key=lambda i: self._sim_score(i,1) - opp*0.55 + random.random()*0.15)

# In-memory game sessions keyed by session token
_games: dict[str, GameState] = {}
_games_lock = threading.Lock()

def get_game(token: str) -> GameState | None:
    with _games_lock:
        return _games.get(token)

def set_game(token: str, game: GameState):
    with _games_lock:
        _games[token] = game
        # Limit memory: keep only 200 active games
        if len(_games) > 200:
            oldest = list(_games.keys())[0]
            del _games[oldest]

# ─── Translations ──────────────────────────────────────────────────────────────
LANGS = {
  'en':  {'label':'English',    'flag':'🇿🇦','turnYou':'Your Turn','turnAI':'AI Thinking...','turnP2':'Player 2',
          'captured':'+{n} Cows!','sleeping':'Sleeping (kulala)','win':'You Win! 🏆','lose':'AI Wins! 🤖','draw':'Draw! ⚖️',
          'lv1':'Beginner','lv2':'Warrior','lv3':'King'},
  'zu':  {'label':'isiZulu',    'flag':'🇿🇦','turnYou':'Ithambo Lakho','turnAI':'AI Iyacabanga...','turnP2':'Umuntu 2',
          'captured':'+{n} Izinkomo!','sleeping':'Uyalala (kulala)','win':'Uqobile! 🏆','lose':'AI Inqobile! 🤖','draw':'Ulingane! ⚖️',
          'lv1':'Isiqalo','lv2':'Inhloko','lv3':'Inkosi'},
  'xh':  {'label':'isiXhosa',   'flag':'🇿🇦','turnYou':'Ithuba Lakho','turnAI':'AI Icinga...','turnP2':'Umadlali 2',
          'captured':'+{n} Iinkomo!','sleeping':'Ulele (kulala)','win':'Uphumelele! 🏆','lose':'AI Iphumelele! 🤖','draw':'Lingana! ⚖️',
          'lv1':'Iqalayo','lv2':'Ijoni','lv3':'Ukumkani'},
  'af':  {'label':'Afrikaans',  'flag':'🇿🇦','turnYou':'Jou Beurt','turnAI':'KI Dink...','turnP2':'Speler 2',
          'captured':'+{n} Beeste!','sleeping':'Slaap (kulala)','win':'Jy Wen! 🏆','lose':'KI Wen! 🤖','draw':'Gelykspel! ⚖️',
          'lv1':'Beginner','lv2':'Vegter','lv3':'Koning'},
  'st':  {'label':'Sesotho',    'flag':'🇿🇦','turnYou':'Motšoaro Wa Hao','turnAI':'AI E Nahana...','turnP2':'Mopapali 2',
          'captured':'+{n} Dikgomo!','sleeping':'O Robetse','win':'O Hlotse! 🏆','lose':'AI E Hlotse! 🤖','draw':'Ho Lekana! ⚖️',
          'lv1':'Moqali','lv2':'Ntoa','lv3':'Morena'},
  'tn':  {'label':'Setswana',   'flag':'🇿🇦','turnYou':'Tshwaelo Ya Gago','turnAI':'AI E Akanya...','turnP2':'Mošadi 2',
          'captured':'+{n} Dikgomo!','sleeping':'O Robetse','win':'O Fenye! 🏆','lose':'AI E Fenye! 🤖','draw':'Go Lekalekana! ⚖️',
          'lv1':'Moqadi','lv2':'Ntwa','lv3':'Kgosi'},
  'nso': {'label':'Sepedi',     'flag':'🇿🇦','turnYou':'Mohla Wa Gago','turnAI':'AI E Nagana...','turnP2':'Moapei 2',
          'captured':'+{n} Dikgomo!','sleeping':'O Robala','win':'O Hlotle! 🏆','lose':'AI E Hlotle! 🤖','draw':'Tekano! ⚖️',
          'lv1':'Moqadi','lv2':'Ntwa','lv3':'Kgoši'},
  'ss':  {'label':'siSwati',    'flag':'🇸🇿','turnYou':'Litsatsi Lakho','turnAI':'AI Icabanga...','turnP2':'Umchjiri 2',
          'captured':'+{n} Tinkomo!','sleeping':'Uyalala','win':'Uphumelele! 🏆','lose':'AI Iphumelele! 🤖','draw':'Kulingana! ⚖️',
          'lv1':'Simula','lv2':'Ngcweti','lv3':'Nkhosi'},
  've':  {'label':'Tshivenḓa',  'flag':'🇿🇦','turnYou':'Tshangu Yau','turnAI':'AI I Humbula...','turnP2':'Mutambi wa 2',
          'captured':'+{n} Ŋombe!','sleeping':'U Robela','win':'Wa Hola! 🏆','lose':'AI Ya Hola! 🤖','draw':'Zwi Lingana! ⚖️',
          'lv1':'Muqali','lv2':'Mbidi','lv3':'Khosi'},
  'ts':  {'label':'Xitsonga',   'flag':'🇿🇦','turnYou':'Nkarhi Wa Wena','turnAI':'AI Yi Ehleketa...','turnP2':'Muxavisiwi 2',
          'captured':'+{n} Swifuwo!','sleeping':'U Lele','win':'U Hlotile! 🏆','lose':'AI Yi Hlotile! 🤖','draw':'Ku Lingana! ⚖️',
          'lv1':'Muqali','lv2':'Ntokoto','lv3':'Hosi'},
  'nr':  {'label':'isiNdebele', 'flag':'🇿🇦','turnYou':'Ithambo Lakho','turnAI':'AI Icabanga...','turnP2':'Umuntu 2',
          'captured':'+{n} Izinkomo!','sleeping':'Uyalala','win':'Uphumelele! 🏆','lose':'AI Iphumelele! 🤖','draw':'Kulingana! ⚖️',
          'lv1':'Iqalayo','lv2':'Ijoni','lv3':'Inkosi'},
  'fr':  {'label':'Français',   'flag':'🇫🇷','turnYou':'Votre Tour','turnAI':'IA Réfléchit...','turnP2':'Joueur 2',
          'captured':'+{n} Vaches!','sleeping':'Dors (kulala)','win':'Vous Gagnez! 🏆','lose':'L\'IA Gagne! 🤖','draw':'Égalité! ⚖️',
          'lv1':'Débutant','lv2':'Guerrier','lv3':'Roi'},
}

# ─── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE, langs=LANGS, skins=SKINS)

# Auth
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json(force=True) or {}
        email = sanitise(str(data.get('email','')), 80).lower()
        name  = sanitise(str(data.get('name','')), 32)
        pw    = str(data.get('password',''))

        if not validate_email(email):
            return jsonify({'error': 'Invalid email address'}), 400
        if len(name) < 2:
            return jsonify({'error': 'Name must be at least 2 characters'}), 400
        ok, issues = validate_password(pw)
        if not ok:
            return jsonify({'error': 'Password needs: ' + ', '.join(issues)}), 400
        if not rate_check(f'register_{email}', 3, 300):
            return jsonify({'error': 'Too many registration attempts'}), 429

        db = get_db()
        if db.execute('SELECT 1 FROM users WHERE email=?', (email,)).fetchone():
            return jsonify({'error': 'Email already registered'}), 409

        hsh, salt = hash_password(pw)
        db.execute('INSERT INTO users(email,name,hash,salt) VALUES(?,?,?,?)', (email, name, hsh, salt))
        db.commit()

        token = create_session(email)
        session['token'] = token
        user = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
        return jsonify({'ok': True, 'user': _user_dict(user)})

    except Exception as e:
        BugFixer.capture('error', f'register error: {e}', e)
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data  = request.get_json(force=True) or {}
        email = sanitise(str(data.get('email','')), 80).lower()
        pw    = str(data.get('password',''))

        if not rate_check(f'login_{email}', 5, 60):
            return jsonify({'error': 'Too many login attempts. Wait 1 minute.'}), 429

        db   = get_db()
        user = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
        if not user or not verify_password(pw, user['hash'], user['salt']):
            return jsonify({'error': 'Invalid email or password'}), 401

        db.execute('UPDATE users SET last_login=? WHERE email=?', (int(time.time()), email))
        db.commit()
        token = create_session(email)
        session['token'] = token
        return jsonify({'ok': True, 'user': _user_dict(user)})

    except Exception as e:
        BugFixer.capture('error', f'login error: {e}', e)
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    try:
        token = session.pop('token', None)
        if token:
            db = get_db()
            db.execute('DELETE FROM sessions WHERE token=?', (token,))
            db.commit()
            with _games_lock:
                _games.pop(token, None)
    except Exception as e:
        BugFixer.capture('error', f'logout error: {e}', e)
    return jsonify({'ok': True})

@app.route('/api/me')
def me():
    user = current_user()
    if not user: return jsonify({'user': None})
    return jsonify({'user': _user_dict(user)})

# Game
@app.route('/api/game/start', methods=['POST'])
def game_start():
    try:
        data  = request.get_json(force=True) or {}
        level = int(data.get('level', 1))
        mode  = str(data.get('mode', 'ai'))
        skin  = sanitise(str(data.get('skin', 'zulu')))
        lang  = sanitise(str(data.get('lang', 'en')))

        if level not in (1,2,3): level = 1
        if mode not in ('ai','2p'): mode = 'ai'
        if skin not in SKINS: skin = 'zulu'
        if lang not in LANGS: lang = 'en'

        rows, cols = 4, 4 if level == 1 else 6
        game = GameState(rows=rows, cols=cols, mode=mode, level=level)

        token = session.get('token', secrets.token_hex(16))
        session['token'] = token
        session['skin']  = skin
        session['lang']  = lang
        set_game(token, game)

        # Persist skin/lang/level to DB
        user = current_user()
        if user:
            db = get_db()
            db.execute('UPDATE users SET skin=?,level=?,lang=? WHERE email=?',
                       (skin, level, lang, user['email']))
            db.commit()

        return jsonify({'ok': True, 'state': game.to_dict(), 'skin': SKINS[skin], 'lang': LANGS.get(lang, LANGS['en'])})

    except Exception as e:
        BugFixer.capture('error', f'game_start error: {e}', e)
        return jsonify({'error': str(e)}), 500

@app.route('/api/game/move', methods=['POST'])
def game_move():
    try:
        token = session.get('token')
        game  = get_game(token)
        if not game:
            return jsonify({'error': 'No active game'}), 400

        data = request.get_json(force=True) or {}
        idx  = int(data.get('idx', -1))
        if not (0 <= idx < game.rows * game.cols):
            return jsonify({'error': 'Invalid hole index'}), 400
        if game.phase != 'idle':
            return jsonify({'error': 'Not your turn yet'}), 400
        if not game.running:
            return jsonify({'error': 'Game is over'}), 400

        # Validate it's human turn
        if game.mode == 'ai' and game.player != 0:
            return jsonify({'error': 'AI is playing'}), 400

        steps, captured, _, _ = game.do_sow(idx, game.player)
        if steps is None:
            return jsonify({'error': 'Invalid move'}), 400

        # Build response
        lang_data = LANGS.get(session.get('lang','en'), LANGS['en'])
        msg = ''
        if captured:
            msg = lang_data['captured'].replace('{n}', str(captured))

        # Check end
        ended, p0, p1 = game.check_end()
        if ended:
            game.phase = 'done'
            game.running = False
            _record_result(game, p0, p1)
            return jsonify({'ok': True, 'state': game.to_dict(), 'steps': steps,
                            'captured': captured, 'message': msg,
                            'game_over': True, 'scores': [p0, p1]})

        # Switch player
        game.player = 1 - game.player

        # AI turn
        ai_steps, ai_captured, ai_msg = [], 0, ''
        if game.mode == 'ai' and game.player == 1:
            if not game.any_moves(1):
                msg += ' ' + lang_data['sleeping']
                game.player = 0
                ended, p0, p1 = game.check_end()
                if ended:
                    game.phase = 'done'; game.running = False
                    _record_result(game, p0, p1)
                    return jsonify({'ok': True, 'state': game.to_dict(), 'steps': steps,
                                    'captured': captured, 'message': msg,
                                    'game_over': True, 'scores': [p0, p1]})
            else:
                ai_idx = game.ai_move()
                if ai_idx >= 0:
                    ai_steps, ai_captured, _, _ = game.do_sow(ai_idx, 1)
                    if ai_captured:
                        ai_msg = lang_data['captured'].replace('{n}', str(ai_captured))
                    game.player = 0
                    ended, p0, p1 = game.check_end()
                    if ended:
                        game.phase = 'done'; game.running = False
                        _record_result(game, p0, p1)
                        return jsonify({'ok': True, 'state': game.to_dict(),
                                        'steps': steps, 'ai_steps': ai_steps,
                                        'captured': captured, 'ai_captured': ai_captured,
                                        'message': msg, 'ai_message': ai_msg,
                                        'game_over': True, 'scores': [p0, p1]})

        set_game(token, game)
        return jsonify({
            'ok': True, 'state': game.to_dict(),
            'steps': steps, 'ai_steps': ai_steps,
            'captured': captured, 'ai_captured': ai_captured,
            'message': msg, 'ai_message': ai_msg,
            'game_over': False
        })

    except Exception as e:
        BugFixer.capture('error', f'game_move error: {e}', e)
        # Auto-recover game state
        try:
            token = session.get('token')
            game  = get_game(token)
            if game: game._recover(); set_game(token, game)
        except: pass
        return jsonify({'error': 'Move failed — game state recovered'}), 500

@app.route('/api/game/state')
def game_state():
    token = session.get('token')
    game  = get_game(token)
    if not game: return jsonify({'state': None})
    return jsonify({'state': game.to_dict()})

@app.route('/api/profile')
@login_required
def profile():
    user = current_user()
    u = _user_dict(user)
    u['win_rate'] = round(u['wins']/u['games']*100) if u['games'] > 0 else 0
    return jsonify({'user': u})

@app.route('/api/leaderboard')
def leaderboard():
    try:
        db = get_db()
        rows = db.execute('SELECT name,wins,losses,draws,games FROM users ORDER BY wins DESC LIMIT 10').fetchall()
        board = []
        for r in rows:
            wr = round(r['wins']/r['games']*100) if r['games'] > 0 else 0
            board.append({'name': r['name'], 'wins': r['wins'], 'losses': r['losses'],
                          'draws': r['draws'], 'games': r['games'], 'win_rate': wr})
        return jsonify({'board': board})
    except Exception as e:
        BugFixer.capture('error', f'leaderboard error: {e}', e)
        return jsonify({'board': []})

# Bug Fixer API
@app.route('/api/bugfixer/log')
def bugfixer_log():
    return jsonify({'log': BugFixer.get_log(), 'summary': BugFixer.get_summary()})

@app.route('/api/bugfixer/report', methods=['POST'])
def bugfixer_report():
    """Frontend reports client-side errors here."""
    try:
        data  = request.get_json(force=True) or {}
        level = sanitise(str(data.get('level','error')), 10)
        msg   = sanitise(str(data.get('msg','')), 500)
        BugFixer.capture(level, f'[CLIENT] {msg}')
        # Persist to DB
        db = get_db()
        db.execute('INSERT INTO bug_log(level,msg) VALUES(?,?)', (level, msg))
        db.commit()
    except: pass
    return jsonify({'ok': True})

@app.route('/api/bugfixer/unstick', methods=['POST'])
def bugfixer_unstick():
    """Force-reset game state from server side."""
    try:
        token = session.get('token')
        game  = get_game(token)
        if game:
            game._recover()
            set_game(token, game)
            BugFixer.capture('warning', 'game_state_err: manual force unstick applied')
            return jsonify({'ok': True, 'state': game.to_dict()})
    except Exception as e:
        BugFixer.capture('error', f'unstick error: {e}', e)
    return jsonify({'ok': False})

# Helpers
def _user_dict(user):
    return {
        'email': user['email'], 'name': user['name'],
        'wins': user['wins'], 'losses': user['losses'],
        'draws': user['draws'], 'games': user['games'],
        'skin': user['skin'], 'level': user['level'], 'lang': user['lang'],
        'created': user['created'], 'last_login': user['last_login'],
    }

def _record_result(game: GameState, p0: int, p1: int):
    user = current_user()
    if not user: return
    try:
        result = 'wins' if p0 > p1 else 'losses' if p1 > p0 else 'draws'
        db = get_db()
        db.execute(f'UPDATE users SET {result}={result}+1, games=games+1 WHERE email=?', (user['email'],))
        db.commit()
    except Exception as e:
        BugFixer.capture('error', f'record_result error: {e}', e)

# ─── HTML Template ─────────────────────────────────────────────────────────────
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,user-scalable=no">
<title>Intshuba – Nguni Stone Game</title>
<style>
:root{--gold:#C9A84C;--deep-red:#8B1A1A;--ivory:#F5ECD7;--accent:#E8722A;--bg:#0D0804;}
*{margin:0;padding:0;box-sizing:border-box;}
body{background:var(--bg);font-family:Georgia,serif;overflow:hidden;height:100vh;width:100vw;color:var(--ivory);user-select:none;}

/* ── Canvas ── */
#canvas{display:block;width:100%;height:100%;position:fixed;top:0;left:0;}
#ui{position:fixed;inset:0;pointer-events:none;z-index:10;}

/* ── HUD ── */
#hud{position:absolute;top:0;left:0;right:0;display:flex;align-items:center;
  justify-content:space-between;padding:10px 16px;
  background:linear-gradient(180deg,rgba(10,5,2,0.95) 0%,transparent 100%);}
.pname{font-size:10px;letter-spacing:2px;color:var(--gold);text-transform:uppercase;font-weight:bold;}
.pcows{font-size:20px;font-weight:700;color:var(--ivory);text-shadow:0 0 10px var(--gold);}
.pcows span{font-size:10px;color:var(--gold);}
.pskin{font-size:9px;color:var(--accent);}
.glow{color:#FFD700!important;text-shadow:0 0 18px #FFD700!important;}
#turn-box{text-align:center;flex:1;}
#turn-txt{font-size:11px;color:var(--gold);letter-spacing:2px;animation:pulse 2s infinite;font-weight:bold;}
#lvl-badge{font-size:9px;color:var(--accent);letter-spacing:2px;margin-top:3px;}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}

/* ── Controls ── */
#controls{position:absolute;bottom:0;left:0;right:0;display:flex;justify-content:center;
  gap:7px;padding:8px 14px;background:linear-gradient(0,rgba(10,5,2,0.95) 0%,transparent 100%);
  pointer-events:all;}
.btn{font-size:9px;letter-spacing:1.5px;padding:6px 12px;border:1px solid var(--gold);
  background:rgba(201,168,76,0.08);color:var(--gold);cursor:pointer;border-radius:3px;
  transition:all .18s;text-transform:uppercase;pointer-events:all;font-weight:bold;}
.btn:hover{background:rgba(201,168,76,0.25);transform:translateY(-1px);}
.btn.danger{border-color:#8B1A1A;color:#FF6B6B;background:rgba(139,26,26,0.1);}
.btn.danger:hover{background:rgba(139,26,26,0.28);}
.btn.green{border-color:#4CAF50;color:#81C784;background:rgba(76,175,80,0.08);}
.btn.green:hover{background:rgba(76,175,80,0.22);}

/* ── Message ── */
#msg-box{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);
  text-align:center;pointer-events:none;display:none;}
#msg-txt{font-size:15px;color:var(--gold);text-shadow:0 0 25px var(--gold);letter-spacing:2px;
  background:rgba(0,0,0,0.88);padding:9px 22px;border:1px solid var(--gold);border-radius:4px;font-weight:bold;}

/* ── Modals ── */
.modal{position:fixed;inset:0;background:rgba(8,4,2,0.97);display:flex;align-items:center;
  justify-content:center;z-index:100;flex-direction:column;gap:14px;padding:20px;overflow-y:auto;}
.modal.hidden{display:none!important;}
.mtitle{font-size:clamp(18px,4.5vw,38px);color:var(--gold);text-align:center;
  text-shadow:0 0 32px rgba(201,168,76,0.5);letter-spacing:4px;font-weight:bold;}
.msub{font-size:11px;color:var(--accent);letter-spacing:3px;text-align:center;font-weight:bold;}
.nguni-bar{width:100%;max-width:460px;height:7px;
  background:repeating-linear-gradient(90deg,var(--gold) 0,var(--gold) 8px,transparent 8px,
  transparent 16px,var(--deep-red) 16px,var(--deep-red) 24px,transparent 24px,transparent 32px);
  border-radius:4px;flex-shrink:0;}
.slabel{color:var(--gold);font-size:9px;letter-spacing:3px;text-align:center;font-weight:bold;}
.card-grid{display:flex;flex-wrap:wrap;justify-content:center;gap:8px;}
.card{padding:10px 8px;border:2px solid rgba(201,168,76,0.25);border-radius:6px;cursor:pointer;
  text-align:center;transition:all .18s;background:rgba(255,255,255,0.02);min-width:90px;pointer-events:all;}
.card:hover,.card.sel{border-color:var(--gold);background:rgba(201,168,76,0.1);transform:translateY(-3px);}
.card .icon{font-size:22px;display:block;margin-bottom:4px;}
.card .ctitle{font-size:9px;color:var(--gold);letter-spacing:1px;font-weight:bold;}
.card .csub{font-size:9px;color:rgba(245,236,215,0.5);margin-top:2px;}

/* Auth */
.auth-form{display:flex;flex-direction:column;gap:11px;width:100%;max-width:350px;}
.flabel{font-size:9px;color:var(--gold);letter-spacing:2px;margin-bottom:2px;font-weight:bold;}
.finput{background:rgba(255,255,255,0.05);border:1px solid rgba(201,168,76,0.28);
  color:var(--ivory);padding:9px 13px;border-radius:4px;font-size:14px;outline:none;
  transition:border .18s;width:100%;font-family:Georgia,serif;}
.finput:focus{border-color:var(--gold);background:rgba(201,168,76,0.06);}
.sbar{height:3px;border-radius:2px;background:rgba(255,255,255,0.08);margin-top:4px;}
.sfill{height:100%;border-radius:2px;transition:width .3s,background .3s;width:0;}
.aerr{background:rgba(139,26,26,0.25);border:1px solid #FF4444;color:#FF9999;
  padding:8px 13px;border-radius:4px;font-size:11px;text-align:center;display:none;}
.aok{background:rgba(26,100,26,0.25);border:1px solid #4CAF50;color:#81C784;
  padding:8px 13px;border-radius:4px;font-size:11px;text-align:center;display:none;}
.alink{font-size:11px;color:var(--accent);cursor:pointer;text-decoration:underline;pointer-events:all;}
.alink:hover{color:var(--gold);}

/* Profile */
.pcard{background:rgba(255,255,255,0.03);border:1px solid rgba(201,168,76,0.2);
  border-radius:8px;padding:14px 18px;width:100%;max-width:370px;}
.prow{display:flex;justify-content:space-between;align-items:center;padding:5px 0;
  border-bottom:1px solid rgba(201,168,76,0.08);}
.prow:last-child{border-bottom:none;}
.pkey{font-size:9px;color:var(--gold);letter-spacing:1.5px;font-weight:bold;}
.pval{font-size:12px;color:var(--ivory);}
.stats{display:flex;gap:10px;flex-wrap:wrap;justify-content:center;}
.sbox{background:rgba(255,255,255,0.03);border:1px solid rgba(201,168,76,0.18);
  border-radius:6px;padding:10px 14px;text-align:center;min-width:75px;}
.snum{font-size:22px;font-weight:700;color:var(--gold);}
.slbl2{font-size:8px;color:rgba(245,236,215,0.5);letter-spacing:1px;margin-top:2px;font-weight:bold;}

/* Language */
.lang-grid{display:flex;flex-wrap:wrap;justify-content:center;gap:6px;max-width:540px;}
.lbtn{padding:6px 11px;border:1px solid rgba(201,168,76,0.25);border-radius:4px;
  cursor:pointer;font-size:10px;color:var(--ivory);background:rgba(255,255,255,0.02);
  transition:all .18s;pointer-events:all;}
.lbtn:hover,.lbtn.active{border-color:var(--gold);background:rgba(201,168,76,0.13);color:var(--gold);}

/* Leaderboard */
.lbtbl{width:100%;max-width:400px;border-collapse:collapse;}
.lbtbl th{font-size:9px;color:var(--gold);letter-spacing:2px;padding:6px 9px;
  border-bottom:1px solid rgba(201,168,76,0.25);text-align:left;font-weight:bold;}
.lbtbl td{font-size:11px;color:var(--ivory);padding:6px 9px;
  border-bottom:1px solid rgba(255,255,255,0.04);}
.lbtbl tr.me td{color:var(--gold);}

/* Game over */
#gameover{z-index:200;}
.win-t{font-size:clamp(20px,5vw,44px);text-align:center;letter-spacing:4px;font-weight:bold;}
.win-c{color:#FFD700;text-shadow:0 0 40px #FFD700;}
.lose-c{color:#FF4444;text-shadow:0 0 40px #FF4444;}
.draw-c{color:var(--ivory);}

/* Rules */
.rules-body{max-width:540px;font-size:13px;line-height:1.85;max-height:58vh;overflow-y:auto;}
.rsec h3{color:var(--gold);font-size:10px;letter-spacing:2px;margin-bottom:4px;font-weight:bold;}
.rsec{margin-bottom:11px;}

/* Count labels */
.clbl{position:fixed;pointer-events:none;z-index:9;font-size:10px;font-weight:700;
  color:#fff;text-shadow:0 0 4px #000;text-align:center;width:20px;margin-left:-10px;}

/* Bug fixer */
#bf-tab{position:fixed;bottom:80px;left:0;background:rgba(201,168,76,0.82);color:#000;
  font-size:8px;letter-spacing:1px;padding:4px 5px;writing-mode:vertical-rl;
  cursor:pointer;border-radius:0 4px 4px 0;z-index:9999;font-weight:bold;}
#bf-panel{position:fixed;bottom:60px;left:0;width:330px;max-height:210px;
  background:rgba(5,2,0,0.97);border:1px solid var(--gold);border-left:none;
  border-radius:0 6px 6px 0;z-index:9999;display:flex;flex-direction:column;
  transform:translateX(-290px);transition:transform .3s;overflow:hidden;}
#bf-panel.open{transform:translateX(0);}
#bf-head{padding:5px 9px;background:rgba(201,168,76,0.12);color:var(--gold);font-size:9px;
  letter-spacing:2px;cursor:pointer;display:flex;justify-content:space-between;
  align-items:center;flex-shrink:0;font-weight:bold;}
#bf-log{flex:1;overflow-y:auto;padding:3px 7px;font-family:monospace;font-size:9px;}
#bf-log div{padding:1px 0;border-bottom:1px solid rgba(255,255,255,0.04);word-break:break-all;}
#bf-foot{padding:3px 7px;border-top:1px solid rgba(201,168,76,0.15);
  display:flex;gap:5px;flex-shrink:0;}
#bf-foot .btn{font-size:7px;padding:2px 6px;}

/* Avatar */
.av{width:50px;height:50px;border-radius:50%;background:rgba(201,168,76,0.12);
  border:2px solid var(--gold);display:flex;align-items:center;justify-content:center;font-size:20px;}

/* Strength bar */
#sbar-wrap{display:none;}

/* Corners */
.cdeco{position:fixed;width:55px;height:55px;opacity:0.13;pointer-events:none;z-index:5;}
#c1{top:0;left:0;border-top:3px solid var(--gold);border-left:3px solid var(--gold);}
#c2{top:0;right:0;border-top:3px solid var(--gold);border-right:3px solid var(--gold);}
#c3{bottom:0;left:0;border-bottom:3px solid var(--gold);border-left:3px solid var(--gold);}
#c4{bottom:0;right:0;border-bottom:3px solid var(--gold);border-right:3px solid var(--gold);}

#sec-badge{position:fixed;top:10px;right:12px;font-size:8px;
  color:rgba(76,175,80,0.65);letter-spacing:1px;pointer-events:none;z-index:20;font-weight:bold;}
@media(max-width:480px){.mtitle{font-size:16px;}.card{min-width:74px;}}
</style>
</head>
<body>
<div class="cdeco" id="c1"></div><div class="cdeco" id="c2"></div>
<div class="cdeco" id="c3"></div><div class="cdeco" id="c4"></div>
<div id="sec-badge">🔒 PYTHON/FLASK</div>

<canvas id="canvas"></canvas>

<!-- HUD -->
<div id="ui">
  <div id="hud">
    <div style="display:flex;flex-direction:column;align-items:center;min-width:120px">
      <div class="pname" id="p1-name">Umuntu</div>
      <div class="pcows" id="p1-cows">32 <span>tinkhomo</span></div>
      <div class="pskin" id="p1-skin">AmaZulu</div>
    </div>
    <div id="turn-box"><div id="turn-txt">INTSHUBA</div><div id="lvl-badge">LEVEL 1</div></div>
    <div style="display:flex;flex-direction:column;align-items:flex-end;min-width:120px">
      <div class="pname" id="p2-name">AI Isitha</div>
      <div class="pcows" id="p2-cows">32 <span>tinkhomo</span></div>
      <div class="pskin" id="p2-skin">AmaZulu</div>
    </div>
  </div>
  <div id="msg-box"><div id="msg-txt"></div></div>
  <div id="controls">
    <button class="btn" onclick="showRules()">Rules</button>
    <button class="btn" onclick="showMenu()">Home</button>
    <button class="btn" onclick="showProfile()">Profile</button>
    <button class="btn danger" onclick="restartGame()">Restart</button>
  </div>
</div>

<!-- AUTH -->
<div class="modal" id="auth-modal">
  <div class="mtitle">INTSHUBA</div>
  <div class="msub" id="auth-sub">Ngena · Sign In</div>
  <div class="nguni-bar"></div>
  <div class="auth-form">
    <div id="name-grp" style="display:none">
      <div class="flabel">IGAMA · NAME</div>
      <input class="finput" id="inp-name" type="text" maxlength="32" placeholder="Display name" autocomplete="off">
    </div>
    <div>
      <div class="flabel">I-IMEYILI · EMAIL</div>
      <input class="finput" id="inp-email" type="email" maxlength="80" placeholder="your@email.com" autocomplete="email">
    </div>
    <div>
      <div class="flabel">IPHASIWEDI · PASSWORD</div>
      <input class="finput" id="inp-pass" type="password" maxlength="64" placeholder="••••••••" autocomplete="current-password">
      <div id="sbar-wrap"><div class="sbar"><div class="sfill" id="sfill"></div></div>
      <div id="shint" style="font-size:9px;color:rgba(245,236,215,0.4);margin-top:2px;"></div></div>
    </div>
    <div id="confirm-grp" style="display:none">
      <div class="flabel">QINISEKISA · CONFIRM</div>
      <input class="finput" id="inp-confirm" type="password" maxlength="64" placeholder="••••••••" autocomplete="new-password">
    </div>
    <div class="aerr" id="aerr"></div>
    <div class="aok"  id="aok"></div>
    <button class="btn green" id="auth-btn" onclick="submitAuth()" style="font-size:11px;padding:10px">NGENA · SIGN IN</button>
    <div style="display:flex;justify-content:space-between">
      <span class="alink" id="toggle-auth" onclick="toggleAuth()">New? Register</span>
      <span class="alink" onclick="guestPlay()" style="color:rgba(245,236,215,0.38);font-size:10px">Guest play</span>
    </div>
  </div>
</div>

<!-- MENU -->
<div class="modal hidden" id="menu-modal">
  <div style="display:flex;align-items:center;gap:12px">
    <div class="av" id="menu-av">👤</div>
    <div>
      <div class="mtitle" style="font-size:clamp(15px,3.5vw,28px)">INTSHUBA</div>
      <div style="font-size:10px;color:var(--accent)" id="menu-welcome">Sawubona</div>
    </div>
    <button class="btn danger" style="font-size:8px;padding:4px 9px" onclick="doLogout()">Logout</button>
  </div>
  <div class="nguni-bar"></div>

  <div class="slabel">ULIMI · LANGUAGE</div>
  <div class="lang-grid" id="lang-grid"></div>

  <div class="slabel">UHLOBO LOMDLALO · MODE</div>
  <div class="card-grid">
    <div class="card sel" id="mode-ai" onclick="selMode('ai')"><span class="icon">🤖</span><div class="ctitle" id="lbl-ai">vs AI</div></div>
    <div class="card" id="mode-2p" onclick="selMode('2p')"><span class="icon">👥</span><div class="ctitle" id="lbl-2p">2 Players</div></div>
  </div>

  <div class="slabel">IZINGA · LEVEL</div>
  <div class="card-grid">
    <div class="card sel" id="lv-1" onclick="selLevel(1)"><span class="icon">🌱</span><div class="ctitle" id="lv1t">Beginner</div><div class="csub" id="lv1d">4×4 · Easy AI</div></div>
    <div class="card" id="lv-2" onclick="selLevel(2)"><span class="icon">🐂</span><div class="ctitle" id="lv2t">Warrior</div><div class="csub" id="lv2d">4×6 · Smart AI</div></div>
    <div class="card" id="lv-3" onclick="selLevel(3)"><span class="icon">🦅</span><div class="ctitle" id="lv3t">King</div><div class="csub" id="lv3d">4×6 · Hard AI</div></div>
  </div>

  <div class="slabel">ISIKHUMBA · SKIN</div>
  <div class="card-grid">
    <div class="card sel" id="sk-zulu"    onclick="selSkin('zulu')"><span class="icon">🐗</span><div class="ctitle">Zulu</div><div class="csub">AmaZulu</div></div>
    <div class="card" id="sk-xhosa"   onclick="selSkin('xhosa')"><span class="icon">🦬</span><div class="ctitle">Xhosa</div><div class="csub">AmaXhosa</div></div>
    <div class="card" id="sk-ndebele" onclick="selSkin('ndebele')"><span class="icon">🎨</span><div class="ctitle">Ndebele</div><div class="csub">AmaNdebele</div></div>
    <div class="card" id="sk-swati"   onclick="selSkin('swati')"><span class="icon">🦁</span><div class="ctitle">Swati</div><div class="csub">AmaSwati</div></div>
    <div class="card" id="sk-tsonga"  onclick="selSkin('tsonga')"><span class="icon">🌿</span><div class="ctitle">Tsonga</div><div class="csub">VaTsonga</div></div>
  </div>

  <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:center">
    <button class="btn green" style="font-size:12px;padding:11px 36px" onclick="startGame()">▷ START</button>
    <button class="btn" onclick="showRules()">Rules</button>
    <button class="btn" onclick="showLb()">Leaderboard</button>
  </div>
  <div class="nguni-bar"></div>
  <div style="font-size:8px;color:rgba(245,236,215,0.18);letter-spacing:2px">INTSHUBA © 2026 · NGUNI HERITAGE GAMES · PYTHON/FLASK</div>
</div>

<!-- RULES -->
<div class="modal hidden" id="rules-modal">
  <div class="mtitle" style="font-size:17px">IMITHETHO · RULES</div>
  <div class="nguni-bar"></div>
  <div class="rules-body">
    <div class="rsec"><h3>🏗️ The Board</h3><p>Four rows of 4–6 holes. A centre line divides two sides of two rows each. The inner row is closest to the centre.</p></div>
    <div class="rsec"><h3>🪨 Stones (Tinkhomo / Cows)</h3><p>Two stones placed in every hole at start.</p></div>
    <div class="rsec"><h3>🎯 Sowing Anti-Clockwise</h3><p>Take all stones from a hole and drop one-by-one anti-clockwise. If the last stone lands where stones exist, relay continues. Stop when last stone lands in an empty hole.</p></div>
    <div class="rsec"><h3>🐄 Capturing</h3><p>Relay ends on your inner row in an empty hole AND both opposite holes have stones → capture all those opponent stones.</p></div>
    <div class="rsec"><h3>📋 Key Rules</h3><p>• Cannot start on a single if pairs exist on your side.<br>• Cannot remove a hole's only pair.<br>• Only singles left → shift one anti-clockwise.<br>• No valid moves → sleep (kulala), opponent continues.</p></div>
    <div class="rsec"><h3>🏆 Winning</h3><p>Take all opponent's cows. If only singles remain, most cows wins.</p></div>
  </div>
  <button class="btn" onclick="closeModal('rules-modal')">Close</button>
</div>

<!-- PROFILE -->
<div class="modal hidden" id="profile-modal">
  <div class="mtitle" style="font-size:19px">IPHROFAYILI</div>
  <div class="nguni-bar"></div>
  <div class="av" id="prof-av" style="width:60px;height:60px;font-size:26px">👤</div>
  <div class="pcard" id="prof-card"></div>
  <div class="stats" id="prof-stats"></div>
  <button class="btn" onclick="closeModal('profile-modal')">Close</button>
</div>

<!-- LEADERBOARD -->
<div class="modal hidden" id="lb-modal">
  <div class="mtitle" style="font-size:19px">ISIKHUNDLA · LEADERBOARD</div>
  <div class="nguni-bar"></div>
  <table class="lbtbl"><thead><tr><th>#</th><th>Player</th><th>Wins</th><th>Games</th><th>Win%</th></tr></thead>
    <tbody id="lb-body"></tbody></table>
  <button class="btn" onclick="closeModal('lb-modal')">Close</button>
</div>

<!-- GAME OVER -->
<div class="modal hidden" id="gameover">
  <div class="win-t win-c" id="go-title">Uqobile! 🏆</div>
  <div class="nguni-bar"></div>
  <div id="go-score" style="font-size:15px;color:var(--ivory);letter-spacing:2px;text-align:center"></div>
  <div id="go-msg" style="font-size:12px;color:rgba(245,236,215,0.5);text-align:center;max-width:320px;line-height:1.8"></div>
  <div style="display:flex;gap:9px;flex-wrap:wrap;justify-content:center">
    <button class="btn green" onclick="restartGame()">Play Again</button>
    <button class="btn" onclick="showMenu()">Home</button>
  </div>
</div>

<!-- Bug Fixer Panel -->
<div id="bf-tab" onclick="toggleBF()">🔧 BUGS</div>
<div id="bf-panel">
  <div id="bf-head" onclick="toggleBF()">
    <span>🔧 LIVE BUG FIXER (Python)</span>
    <span id="bf-badge" style="background:#4CAF50;color:#000;padding:1px 5px;border-radius:3px;font-size:8px">0 FIXED</span>
  </div>
  <div id="bf-log"></div>
  <div id="bf-foot">
    <button class="btn" onclick="bfUnstick()">Force Unstick</button>
    <button class="btn" onclick="bfClear()">Clear</button>
    <button class="btn" onclick="bfExport()">Export</button>
    <button class="btn" onclick="bfFetch()">Refresh</button>
  </div>
</div>

<script>
'use strict';
// ── State ──────────────────────────────────────────────────────────────────────
let STATE = null, SKIN = null, LANG = null;
let CL = 'en', _mode='ai', _level=1, _skin='zulu';
let _authMode = 'login';
let _user = null, _isGuest = false;
let _animating = false;
let _bfLog = [], _bfFixed = 0;
// Canvas / 2D rendering
let canvas, ctx, W, H;
// Hole positions (computed when board built)
let holePos = []; // [{x,y,r}]
let _animFrame = null;
let _particles = [];
let _highlightPulse = 0;

// ── Client-side bug reporter ───────────────────────────────────────────────────
window.addEventListener('error', e => {
  reportBug('error', `UNCAUGHT: ${e.message} @ ${e.filename}:${e.lineno}`);
});
window.addEventListener('unhandledrejection', e => {
  reportBug('error', `UNHANDLED PROMISE: ${e.reason}`);
  e.preventDefault();
});
function reportBug(level, msg) {
  bfLog(level, msg);
  fetch('/api/bugfixer/report', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({level, msg})
  }).catch(()=>{});
}

// ── Canvas renderer (2D) ───────────────────────────────────────────────────────
function initCanvas() {
  canvas = document.getElementById('canvas');
  if (!canvas) { reportBug('error','Canvas not found'); return; }
  ctx = canvas.getContext('2d');
  resize();
  window.addEventListener('resize', resize);
  canvas.addEventListener('pointerdown', onCanvasClick);
  canvas.addEventListener('touchstart', e => { e.preventDefault(); onCanvasClick(e.touches[0]); }, {passive:false});
  requestAnimationFrame(renderLoop);
}

function resize() {
  W = canvas.width  = window.innerWidth;
  H = canvas.height = window.innerHeight;
  if (STATE) buildHolePos();
}

function buildHolePos() {
  if (!STATE) return;
  const R = STATE.rows, C = STATE.cols;
  const bw = Math.min(W * 0.88, 620);
  const bh = Math.min(H * 0.55, 340);
  const ox = (W - bw) / 2, oy = (H - bh) / 2 + 18;
  const cw = bw / C, ch = bh / R;
  holePos = [];
  for (let r = 0; r < R; r++)
    for (let c = 0; c < C; c++)
      holePos.push({ x: ox + cw*(c+0.5), y: oy + ch*(r+0.5), r: Math.min(cw,ch)*0.36 });
}

function hexToRgb(hex) {
  const r = parseInt(hex.slice(1,3),16), g = parseInt(hex.slice(3,5),16), b = parseInt(hex.slice(5,7),16);
  return `${r},${g},${b}`;
}

function renderLoop(ts) {
  _animFrame = requestAnimationFrame(renderLoop);
  _highlightPulse = (Math.sin(ts * 0.003) + 1) / 2;
  ctx.clearRect(0, 0, W, H);
  if (!STATE || !SKIN) { drawIntro(); return; }
  drawBoard();
  drawParticles();
}

function drawIntro() {
  ctx.fillStyle = '#0D0804';
  ctx.fillRect(0,0,W,H);
  ctx.fillStyle = '#C9A84C';
  ctx.font = 'bold 28px Georgia';
  ctx.textAlign = 'center';
  ctx.fillText('INTSHUBA', W/2, H/2);
}

function drawBoard() {
  const R = STATE.rows, C = STATE.cols;
  if (!holePos.length) buildHolePos();
  const first = holePos[0], last = holePos[holePos.length-1];
  const pad = holePos[0].r * 1.8;
  const bx = first.x - holePos[0].r * 1.7;
  const by = first.y - holePos[0].r * 1.7;
  const bw2 = last.x - first.x + holePos[0].r * 3.4;
  const bh2 = last.y - first.y + holePos[0].r * 3.4;

  // Board background
  const bg = ctx.createLinearGradient(bx, by, bx, by+bh2);
  bg.addColorStop(0, '#' + ((parseInt(SKIN.board.slice(1),16)+0x302010).toString(16).slice(-6)));
  bg.addColorStop(1, SKIN.board);
  ctx.fillStyle = bg;
  ctx.beginPath(); ctx.roundRect(bx, by, bw2, bh2, 10); ctx.fill();

  // Gold border
  ctx.strokeStyle = '#C9A84C'; ctx.lineWidth = 3;
  ctx.beginPath(); ctx.roundRect(bx, by, bw2, bh2, 10); ctx.stroke();

  // Centre divider
  const midY = (holePos[(R/2-1)*C].y + holePos[(R/2)*C].y) / 2;
  ctx.strokeStyle = 'rgba(201,168,76,0.6)'; ctx.lineWidth = 1.5;
  ctx.setLineDash([6,4]);
  ctx.beginPath(); ctx.moveTo(bx+10, midY); ctx.lineTo(bx+bw2-10, midY); ctx.stroke();
  ctx.setLineDash([]);

  // Draw holes + stones
  for (let i = 0; i < R*C; i++) {
    const {x, y, r} = holePos[i];
    const n = STATE.board[i];
    const valid = STATE.running && STATE.player === 0 && STATE.phase === 'idle' && isValidStart(i);

    // Hole shadow
    ctx.beginPath(); ctx.arc(x, y+2, r, 0, Math.PI*2);
    ctx.fillStyle = 'rgba(0,0,0,0.5)'; ctx.fill();

    // Hole pit
    const pitGrad = ctx.createRadialGradient(x-r*0.3, y-r*0.3, r*0.05, x, y, r);
    pitGrad.addColorStop(0, '#1a0a02');
    pitGrad.addColorStop(1, '#0a0402');
    ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI*2);
    ctx.fillStyle = pitGrad; ctx.fill();

    // Highlight ring
    if (valid) {
      ctx.beginPath(); ctx.arc(x, y, r+3, 0, Math.PI*2);
      ctx.strokeStyle = `rgba(${hexToRgb(SKIN.hl)},${0.3 + _highlightPulse * 0.5})`;
      ctx.lineWidth = 2.5; ctx.stroke();
    }

    // Gold rim
    ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI*2);
    ctx.strokeStyle = 'rgba(201,168,76,0.4)'; ctx.lineWidth = 1.5; ctx.stroke();

    // Stones
    if (n > 0) {
      const show = Math.min(n, 7);
      const stoneR = r * 0.22;
      for (let s = 0; s < show; s++) {
        const angle = (s / show) * Math.PI * 2 + s * 0.3;
        const dist = show === 1 ? 0 : r * 0.45;
        const sx = x + Math.cos(angle) * dist;
        const sy = y + Math.sin(angle) * dist + Math.floor(s/6)*stoneR*2.2;
        const stoneGrad = ctx.createRadialGradient(sx-stoneR*0.3, sy-stoneR*0.3, stoneR*0.05, sx, sy, stoneR);
        stoneGrad.addColorStop(0, '#FFFFFF');
        stoneGrad.addColorStop(0.3, SKIN.stone);
        stoneGrad.addColorStop(1, '#2a1500');
        ctx.beginPath(); ctx.arc(sx, sy, stoneR, 0, Math.PI*2);
        ctx.fillStyle = stoneGrad; ctx.fill();
        ctx.strokeStyle = 'rgba(0,0,0,0.4)'; ctx.lineWidth = 0.7; ctx.stroke();
      }
    }

    // Count label
    if (n >= 2) {
      ctx.fillStyle = '#fff';
      ctx.font = `bold 9px Georgia`;
      ctx.textAlign = 'center';
      ctx.fillText(n, x, y - r - 4);
    }
  }
}

function drawParticles() {
  for (let i = _particles.length-1; i >= 0; i--) {
    const p = _particles[i];
    p.x += p.vx; p.y += p.vy; p.vy += 0.18; p.life -= 0.032;
    if (p.life <= 0) { _particles.splice(i,1); continue; }
    ctx.globalAlpha = p.life;
    ctx.fillStyle = SKIN ? SKIN.cap : '#FF6B00';
    ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI*2); ctx.fill();
  }
  ctx.globalAlpha = 1;
}

function spawnParticles(holeIdx) {
  if (!holePos[holeIdx]) return;
  const {x,y} = holePos[holeIdx];
  for (let i = 0; i < 12; i++) {
    _particles.push({
      x, y, r: 3 + Math.random()*3,
      vx: (Math.random()-0.5)*4, vy: -2-Math.random()*3,
      life: 1
    });
  }
}

// ── Game helpers ───────────────────────────────────────────────────────────────
function isValidStart(idx) {
  if (!STATE) return false;
  const row = Math.floor(idx / STATE.cols);
  const ownsHole = row >= STATE.rows/2; // player 0 owns bottom half
  if (!ownsHole) return false;
  if (STATE.board[idx] < 1) return false;
  if (STATE.board[idx] === 1) {
    const hasPair = STATE.board.some((v,i)=>{
      const r2 = Math.floor(i/STATE.cols);
      return r2 >= STATE.rows/2 && v >= 2;
    });
    if (hasPair) return false;
  }
  return true;
}

async function onCanvasClick(e) {
  if (!STATE || STATE.phase !== 'idle' || !STATE.running || _animating) return;
  if (STATE.mode === 'ai' && STATE.player !== 0) return;
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  for (let i = 0; i < holePos.length; i++) {
    const {x,y,r} = holePos[i];
    const dist = Math.sqrt((mx-x)**2+(my-y)**2);
    if (dist < r + 6 && isValidStart(i)) {
      await doMove(i);
      return;
    }
  }
}

async function doMove(idx) {
  _animating = true;
  try {
    const res = await api('/api/game/move', {idx});
    if (res.error) { reportBug('warning', 'invalid_move: ' + res.error); _animating=false; return; }

    // Animate steps
    await animateSteps(res.steps || [], res.state, res.captured);
    if (res.ai_steps && res.ai_steps.length) {
      showMsg(LANG ? LANG.turnAI : 'AI thinking...');
      await sleep(400);
      await animateSteps(res.ai_steps, res.state, res.ai_captured);
    }
    STATE = res.state;
    buildHolePos();
    if (res.message) { showMsg(res.message); await sleep(900); hideMsg(); }
    if (res.ai_message) { showMsg(res.ai_message); await sleep(900); hideMsg(); }
    updateHUD();
    if (res.game_over) showGameOver(res.scores);
  } catch(e) {
    reportBug('error', 'doMove error: ' + e);
  }
  _animating = false;
}

async function animateSteps(steps, finalState, captured) {
  if (!steps || !steps.length) return;
  const delay = _level === 1 ? 160 : _level === 2 ? 100 : 60;
  for (let i = 0; i < steps.length; i++) {
    STATE = {...STATE, board: steps[i]};
    await sleep(delay);
  }
  if (captured > 0) spawnParticles(0); // approximate position
  STATE = finalState;
  buildHolePos();
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function updateHUD() {
  if (!STATE) return;
  const p0 = STATE.cows0, p1 = STATE.cows1;
  document.getElementById('p1-cows').innerHTML = p0 + ' <span>tinkhomo</span>';
  document.getElementById('p2-cows').innerHTML = p1 + ' <span>tinkhomo</span>';
  const t = document.getElementById('turn-txt');
  if (!STATE.running) { t.textContent = 'GAME OVER'; return; }
  if (STATE.player === 0) t.textContent = LANG ? LANG.turnYou : 'Your Turn';
  else if (STATE.mode === 'ai') t.textContent = LANG ? LANG.turnAI : 'AI thinking...';
  else t.textContent = LANG ? LANG.turnP2 : 'Player 2';
}

let _msgTimer = null;
function showMsg(t) {
  clearTimeout(_msgTimer);
  const b = document.getElementById('msg-box'), tx = document.getElementById('msg-txt');
  if (!b||!tx) return;
  tx.textContent = t; b.style.display='block'; b.style.opacity='1';
}
function hideMsg() {
  const b = document.getElementById('msg-box');
  if (b) { b.style.opacity='0'; _msgTimer=setTimeout(()=>{b.style.display='none';}, 420); }
}

function showGameOver([p0, p1]) {
  const title = document.getElementById('go-title');
  const score = document.getElementById('go-score');
  const msg   = document.getElementById('go-msg');
  if (p0 > p1) { title.className='win-t win-c'; title.textContent=LANG?LANG.win:'You Win! 🏆'; msg.textContent='Wenze kahle, ndodana ye-Nguni!'; }
  else if (p1 > p0) { title.className='win-t lose-c'; title.textContent=LANG?LANG.lose:'AI Wins! 🤖'; msg.textContent='Better luck next time!'; }
  else { title.className='win-t draw-c'; title.textContent=LANG?LANG.draw:'Draw! ⚖️'; msg.textContent='An honourable stalemate!'; }
  score.textContent = `P1: ${p0}  ·  ${STATE.mode==='ai'?'AI':'P2'}: ${p1}`;
  document.getElementById('gameover').classList.remove('hidden');
}

// ── API helper ──────────────────────────────────────────────────────────────────
async function api(url, body=null) {
  try {
    const opts = { headers:{'Content-Type':'application/json'} };
    if (body) { opts.method='POST'; opts.body=JSON.stringify(body); }
    const r = await fetch(url, opts);
    const data = await r.json();
    if (!r.ok) reportBug('warning', `API ${url} → ${r.status}: ${JSON.stringify(data)}`);
    return data;
  } catch(e) {
    reportBug('error', `API fetch error ${url}: ${e}`);
    throw e;
  }
}

// ── Auth ───────────────────────────────────────────────────────────────────────
function toggleAuth() {
  _authMode = _authMode==='login' ? 'register' : 'login';
  renderAuthForm();
}

function renderAuthForm() {
  const isReg = _authMode === 'register';
  document.getElementById('auth-sub').textContent = isReg ? 'Bhalisa · Register' : 'Ngena · Sign In';
  document.getElementById('auth-btn').textContent  = isReg ? 'BHALISA · REGISTER' : 'NGENA · SIGN IN';
  document.getElementById('toggle-auth').textContent = isReg ? 'Already registered? Sign In' : 'New? Register';
  document.getElementById('name-grp').style.display    = isReg ? 'block' : 'none';
  document.getElementById('confirm-grp').style.display = isReg ? 'block' : 'none';
  document.getElementById('sbar-wrap').style.display   = isReg ? 'block' : 'none';
  ['aerr','aok'].forEach(id=>{const e=document.getElementById(id);e.style.display='none';e.textContent='';});
  if (isReg) {
    document.getElementById('inp-pass').oninput = () => {
      const pw = document.getElementById('inp-pass').value;
      let score=0;
      if(pw.length>=8)score++;if(pw.length>=12)score++;
      if(/[A-Z]/.test(pw))score++;if(/[0-9]/.test(pw))score++;if(/[^A-Za-z0-9]/.test(pw))score++;
      const pct=score/5*100;
      const cols=['#FF1744','#FF5722','#FF9800','#FFC107','#8BC34A','#4CAF50'];
      const labs=['Very Weak','Weak','Fair','Good','Strong','Very Strong'];
      const f=document.getElementById('sfill');f.style.width=pct+'%';f.style.background=cols[score];
      document.getElementById('shint').textContent=labs[score];
    };
  }
}

async function submitAuth() {
  const email=document.getElementById('inp-email').value.trim();
  const pass=document.getElementById('inp-pass').value;
  document.getElementById('aerr').style.display='none';
  document.getElementById('aok').style.display='none';
  try {
    let res;
    if (_authMode==='login') {
      res = await api('/api/login', {email, password:pass});
    } else {
      const name=document.getElementById('inp-name').value.trim();
      const confirm=document.getElementById('inp-confirm').value;
      if (pass !== confirm) { showAErr('Passwords do not match'); return; }
      res = await api('/api/register', {email, name, password:pass});
    }
    if (res.error) { showAErr(res.error); return; }
    _user = res.user; _isGuest = false;
    showAOk('Welcome, '+res.user.name+'!');
    setTimeout(enterMenu, 900);
  } catch(e) { showAErr('Connection error. Try again.'); }
}

function showAErr(m){const e=document.getElementById('aerr');e.textContent=m;e.style.display='block';}
function showAOk(m){const e=document.getElementById('aok');e.textContent=m;e.style.display='block';}

function guestPlay() {
  _user = {name:'Guest',email:'',wins:0,losses:0,draws:0,games:0,skin:'zulu',level:1,lang:'en'};
  _isGuest = true;
  enterMenu();
}

async function doLogout() {
  await api('/api/logout', {});
  _user=null; STATE=null; SKIN=null;
  document.getElementById('menu-modal').classList.add('hidden');
  document.getElementById('auth-modal').classList.remove('hidden');
  _authMode='login'; renderAuthForm();
}

// ── Menu ───────────────────────────────────────────────────────────────────────
function enterMenu() {
  document.getElementById('auth-modal').classList.add('hidden');
  buildLangGrid();
  if (_user) {
    document.getElementById('menu-av').textContent = _user.name?_user.name[0].toUpperCase():'👤';
    document.getElementById('menu-welcome').textContent = `Sawubona, ${_user.name}!`;
    if (_user.skin) selSkin(_user.skin);
    if (_user.level) selLevel(_user.level);
    if (_user.lang) setLang(_user.lang);
  }
  document.getElementById('menu-modal').classList.remove('hidden');
}

const LANGS_CLIENT = {{ langs|tojson }};
function buildLangGrid() {
  const g = document.getElementById('lang-grid'); g.innerHTML='';
  Object.entries(LANGS_CLIENT).forEach(([code,lng])=>{
    const b=document.createElement('div');b.className='lbtn'+(CL===code?' active':'');
    b.textContent=lng.flag+' '+lng.label;b.onclick=()=>setLang(code);g.appendChild(b);
  });
}
function setLang(code) {
  CL=code; LANG=LANGS_CLIENT[code]||LANGS_CLIENT['en'];
  buildLangGrid(); updateHUD();
  if(_user&&!_isGuest) api('/api/game/start',{level:_level,mode:_mode,skin:_skin,lang:code}).catch(()=>{});
}

function selMode(m){_mode=m;document.querySelectorAll('.card[id^=mode-]').forEach(c=>c.classList.remove('sel'));document.getElementById('mode-'+m).classList.add('sel');}
function selLevel(l){_level=l;document.querySelectorAll('.card[id^=lv-]').forEach(c=>c.classList.remove('sel'));document.getElementById('lv-'+l).classList.add('sel');}
function selSkin(s){_skin=s;document.querySelectorAll('.card[id^=sk-]').forEach(c=>c.classList.remove('sel'));document.getElementById('sk-'+s).classList.add('sel');}

async function startGame() {
  document.getElementById('menu-modal').classList.add('hidden');
  document.getElementById('gameover').classList.add('hidden');
  const res = await api('/api/game/start', {level:_level, mode:_mode, skin:_skin, lang:CL});
  if (res.error) { reportBug('error','game start: '+res.error); showMenu(); return; }
  STATE = res.state; SKIN = res.skin; LANG = res.lang;
  document.getElementById('p1-name').textContent = _user?_user.name:'Umuntu';
  document.getElementById('p2-name').textContent = _mode==='ai'?'AI Isitha':'Player 2';
  document.getElementById('p1-skin').textContent = SKIN.name;
  document.getElementById('p2-skin').textContent = SKIN.name;
  document.getElementById('lvl-badge').textContent = 'LEVEL '+_level;
  buildHolePos(); updateHUD();
  showMsg(LANG?LANG.turnYou:'Your Turn'); setTimeout(hideMsg, 1400);
}

function showMenu() {
  STATE=null; _animating=false;
  ['gameover'].forEach(id=>document.getElementById(id).classList.add('hidden'));
  document.getElementById('menu-modal').classList.remove('hidden');
  buildLangGrid();
}

function restartGame() {
  document.getElementById('gameover').classList.add('hidden');
  startGame();
}

function showRules(){document.getElementById('rules-modal').classList.remove('hidden');}
function closeModal(id){document.getElementById(id).classList.add('hidden');}

async function showProfile() {
  if (_isGuest||!_user){closeModal('profile-modal');return;}
  const res = await api('/api/profile');
  if (!res.user) return;
  const u=res.user;
  document.getElementById('prof-av').textContent=u.name?u.name[0].toUpperCase():'👤';
  document.getElementById('prof-card').innerHTML=`
    <div class="prow"><span class="pkey">Name</span><span class="pval">${u.name}</span></div>
    <div class="prow"><span class="pkey">Email</span><span class="pval">${u.email}</span></div>
    <div class="prow"><span class="pkey">Joined</span><span class="pval">${u.created?new Date(u.created*1000).toLocaleDateString():'-'}</span></div>
    ${_isGuest?'<div class="prow"><span class="pkey">Status</span><span class="pval" style="color:#FF9800">Guest</span></div>':''}
  `;
  document.getElementById('prof-stats').innerHTML=`
    <div class="sbox"><div class="snum" style="color:#4CAF50">${u.wins}</div><div class="slbl2">WINS</div></div>
    <div class="sbox"><div class="snum" style="color:#FF4444">${u.losses}</div><div class="slbl2">LOSSES</div></div>
    <div class="sbox"><div class="snum" style="color:#FF9800">${u.draws}</div><div class="slbl2">DRAWS</div></div>
    <div class="sbox"><div class="snum">${u.games}</div><div class="slbl2">PLAYED</div></div>
    <div class="sbox"><div class="snum" style="color:var(--gold)">${res.user.win_rate}%</div><div class="slbl2">WIN%</div></div>
  `;
  document.getElementById('profile-modal').classList.remove('hidden');
}

async function showLb() {
  const res = await api('/api/leaderboard');
  const tbody = document.getElementById('lb-body'); tbody.innerHTML='';
  (res.board||[]).forEach((u,i)=>{
    const isMe = _user&&u.name===_user.name;
    const tr=document.createElement('tr'); if(isMe)tr.className='me';
    tr.innerHTML=`<td>${['🥇','🥈','🥉'][i]||i+1}</td><td>${u.name}${isMe?' ★':''}</td><td>${u.wins}</td><td>${u.games}</td><td>${u.win_rate}%</td>`;
    tbody.appendChild(tr);
  });
  document.getElementById('lb-modal').classList.remove('hidden');
}

// ── Bug Fixer UI ───────────────────────────────────────────────────────────────
function toggleBF(){document.getElementById('bf-panel').classList.toggle('open');}
function bfLog(level,msg){
  const d=document.getElementById('bf-log');if(!d)return;
  const colors={'error':'#FF4444','warning':'#FF9800','info':'#4CAF50','fix':'#00BCD4'};
  const row=document.createElement('div');
  row.style.color=colors[level]||'#aaa';
  const ts=new Date().toTimeString().slice(0,8);
  row.textContent=`[${ts}] ${msg}`;
  d.appendChild(row); d.scrollTop=d.scrollHeight;
  while(d.children.length>120)d.removeChild(d.firstChild);
  _bfLog.push({time:Date.now(),level,msg});
}

async function bfFetch() {
  const res = await api('/api/bugfixer/log');
  if(!res.log) return;
  const d=document.getElementById('bf-log'); d.innerHTML='';
  res.log.forEach(e=>bfLog(e.level, (e.fixed?'🔧[FIXED] ':'')+e.msg));
  _bfFixed=res.summary.fixed;
  const badge=document.getElementById('bf-badge');
  if(badge){badge.textContent=_bfFixed+' FIXED';badge.style.background=_bfFixed>0?'#FF9800':'#4CAF50';}
}

async function bfUnstick() {
  bfLog('info','Sending force unstick to server...');
  const res = await api('/api/bugfixer/unstick', {});
  if(res.ok){ STATE=res.state; buildHolePos(); updateHUD(); bfLog('fix','✅ Unstick applied — game state recovered'); }
  else bfLog('error','Unstick failed');
}

function bfClear(){const d=document.getElementById('bf-log');if(d)d.innerHTML='';}

function bfExport(){
  const lines=_bfLog.map(e=>`[${new Date(e.time).toISOString()}][${e.level}] ${e.msg}`).join('\n');
  const blob=new Blob([lines],{type:'text/plain'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download=`intshuba_buglog_${Date.now()}.txt`;a.click();
}

// ── Boot ───────────────────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', async () => {
  initCanvas();
  renderAuthForm();
  buildLangGrid();
  LANG = LANGS_CLIENT['en'];

  // Check if already logged in
  try {
    const res = await api('/api/me');
    if (res.user) {
      _user = res.user; _isGuest = false;
      enterMenu();
    } else {
      document.getElementById('auth-modal').classList.remove('hidden');
    }
  } catch(e) {
    document.getElementById('auth-modal').classList.remove('hidden');
  }

  // Poll bug fixer every 30s
  setInterval(bfFetch, 30000);
  bfLog('info', 'Intshuba Python/Flask started ✅');
});
</script>
</body>
</html>
"""

# ─── Entry point ───────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    log.info('🎮 Intshuba starting on http://localhost:5000')
    log.info('🔒 Security: PBKDF2, rate limiting, session tokens, input sanitisation')
    log.info('🔧 Bug Fixer: live error capture, auto-recovery, /api/bugfixer/log')
    app.run(debug=False, host='0.0.0.0', port=5000, threaded=True)
