"""ҰБТ информатика: сынып сервері.

Тек Python стандартты кітапханасы қолданылады (Python 3.9+).
Іске қосу:  python server.py            (порт 8000)
            python server.py --port 8080
            python server.py --password ЖАҢА_ҚҰПИЯ_СӨЗ   (мұғалім құпия сөзін ауыстыру)
"""
import argparse
import csv
import hashlib
import hmac
import io
import json
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
DATA = BASE / "data"
DB_PATH = DATA / "ubt.db"
CFG_PATH = DATA / "config.json"

TOPIC_NAMES = {
    "info": "Ақпарат", "numsys": "Санау жүйелері", "logic": "Логика", "coding": "Кодтау",
    "hardware": "Компьютер", "algo": "Алгоритм", "python": "Python", "sheets": "Кестелер",
    "db": "Деректер қоры", "net": "Желілер", "web": "HTML", "security": "Қауіпсіздік",
}
TOPICS = list(TOPIC_NAMES)
MAX_BODY = 512 * 1024
MAX_STATE = 400 * 1024
TEACHER_TTL = 12 * 3600
VERSION = "1.0"

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    except Exception:
        pass


# ---------------- баптаулар ----------------
def load_config(new_password=None):
    DATA.mkdir(exist_ok=True)
    cfg = {}
    if CFG_PATH.exists():
        try:
            cfg = json.loads(CFG_PATH.read_text("utf-8"))
        except Exception:
            cfg = {}
    if new_password:
        cfg["teacher_password"] = new_password
    if not cfg.get("teacher_password"):
        cfg["teacher_password"] = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(8))
    CFG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), "utf-8")
    return cfg


# ---------------- дерекқор ----------------
DB_LOCK = threading.Lock()
CONN = None


def db_init():
    global CONN
    DATA.mkdir(exist_ok=True)
    CONN = sqlite3.connect(DB_PATH, check_same_thread=False)
    CONN.row_factory = sqlite3.Row
    CONN.executescript(
        """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=NORMAL;
        CREATE TABLE IF NOT EXISTS students (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            skey     TEXT NOT NULL UNIQUE,
            name     TEXT NOT NULL,
            cls      TEXT NOT NULL,
            salt     TEXT NOT NULL,
            pin_hash TEXT NOT NULL,
            summary  TEXT NOT NULL DEFAULT '{}',
            state    TEXT,
            created  INTEGER NOT NULL,
            updated  INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS tokens (
            token      TEXT PRIMARY KEY,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            created    INTEGER NOT NULL
        );
        """
    )
    CONN.execute("PRAGMA foreign_keys=ON")
    CONN.commit()


def q(sql, args=(), one=False, write=False):
    with DB_LOCK:
        cur = CONN.execute(sql, args)
        if write:
            CONN.commit()
            return cur
        rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


# ---------------- тексеру көмекшілері ----------------
def num(x, mx=1_000_000):
    try:
        v = round(float(x))
    except (TypeError, ValueError):
        return 0
    if v != v:  # NaN
        return 0
    return max(0, min(int(v), mx))


def norm_name(s):
    return re.sub(r"\s+", " ", str(s or "")).strip()[:40]


def norm_cls(s):
    return re.sub(r"\s+", "", str(s or "")).upper()[:12]


def skey(name, cls):
    return name.casefold() + "|" + cls.casefold()


def clean_summary(d):
    d = d if isinstance(d, dict) else {}
    topics = {}
    t = d.get("topics")
    if isinstance(t, dict):
        for k in TOPICS:
            v = t.get(k)
            if isinstance(v, list) and len(v) >= 2:
                a = num(v[0])
                topics[k] = [a, min(num(v[1]), a)]
    # шешілген/дұрыс сандары тақырыптардан есептеледі, сонда олар өзара сәйкес болады
    solved = sum(v[0] for v in topics.values())
    hist = d.get("hist") if isinstance(d.get("hist"), list) else []
    return {
        "solved": solved,
        "correct": sum(v[1] for v in topics.values()),
        "exams": num(d.get("exams"), 1000),
        "best": None if d.get("best") is None else num(d.get("best"), 50),
        "last": None if d.get("last") is None else num(d.get("last"), 50),
        "hist": [num(x, 50) for x in hist[-10:]],
        "topics": topics,
    }


def hash_pin(pin, salt):
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), 120_000).hex()


def valid_pin(pin):
    return isinstance(pin, str) and re.fullmatch(r"\d{4,6}", pin) is not None


# ---------------- қатені шектеу (PIN/құпия сөзді тізбектеп теруден) ----------------
FAILS = {}
FAILS_LOCK = threading.Lock()


def too_many(ip):
    now = time.time()
    with FAILS_LOCK:
        lst = [t for t in FAILS.get(ip, []) if now - t < 600]
        FAILS[ip] = lst
        return len(lst) >= 12


def add_fail(ip):
    with FAILS_LOCK:
        FAILS.setdefault(ip, []).append(time.time())


TEACHERS = {}  # token -> expiry
TEACH_LOCK = threading.Lock()


def row_public(r, full=False):
    s = json.loads(r["summary"] or "{}")
    out = {
        "id": r["id"],
        "name": r["name"],
        "cls": r["cls"],
        "solved": s.get("solved", 0),
        "correct": s.get("correct", 0),
        "exams": s.get("exams", 0),
        "best": s.get("best"),
        "last": s.get("last"),
        "at": r["updated"],
    }
    if full:
        out["topics"] = s.get("topics", {})
        out["hist"] = s.get("hist", [])
    return out


class ApiError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status
        self.msg = msg


# ---------------- HTTP ----------------
CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "UBT/" + VERSION
    protocol_version = "HTTP/1.1"

    # --- жауап жіберу ---
    def send(self, status, body, ctype, extra=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def json(self, obj, status=200):
        self.send(status, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def log_message(self, fmt, *args):
        if "/api/sync" in (self.path or "") or "/api/board" in (self.path or ""):
            return  # жиі сұраулармен журналды толтырмау
        sys.stdout.write("%s  %s\n" % (self.address_string(), fmt % args))

    # --- сұрау бөліктері ---
    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.close_connection = True
            raise ApiError(400, "Content-Length қате.")
        if n > MAX_BODY:
            self.close_connection = True
            if n <= 4 * MAX_BODY:
                self.rfile.read(n)  # жауап клиентке жетуі үшін денені оқып тастаймыз
            raise ApiError(413, "Деректер тым үлкен.")
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise ApiError(400, "JSON қате.")

    def bearer(self):
        h = self.headers.get("Authorization", "")
        return h[7:].strip() if h.startswith("Bearer ") else ""

    def student(self, required=True):
        tok = self.bearer()
        r = q("SELECT s.* FROM tokens t JOIN students s ON s.id=t.student_id WHERE t.token=?", (tok,), one=True) if tok else None
        if not r and required:
            raise ApiError(401, "Қайта кіру керек.")
        return r

    def is_teacher(self):
        tok = self.bearer()
        if not tok:
            return False
        with TEACH_LOCK:
            exp = TEACHERS.get(tok)
            if exp and exp > time.time():
                return True
            TEACHERS.pop(tok, None)
        return False

    def teacher(self):
        if not self.is_teacher():
            raise ApiError(401, "Мұғалім ретінде қайта кіріңіз.")

    def ip(self):
        return self.client_address[0]

    # --- маршруттар ---
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                f = STATIC / "index.html"
                return self.send(200, f.read_bytes(), "text/html; charset=utf-8", {"Content-Security-Policy": CSP})
            if path == "/api/ping":
                return self.json({"ok": True, "version": VERSION})
            if path == "/api/board":
                if not self.is_teacher():
                    self.student()
                rows = q("SELECT * FROM students WHERE updated>0 ORDER BY id")
                return self.json({"rows": [row_public(r) for r in rows]})
            if path == "/api/teacher/rows":
                self.teacher()
                rows = q("SELECT * FROM students ORDER BY cls, name")
                return self.json({"rows": [row_public(r, True) for r in rows]})
            if path == "/api/teacher/export.csv":
                self.teacher()
                return self.export_csv()
            raise ApiError(404, "Табылмады.")
        except ApiError as e:
            self.json({"error": e.msg}, e.status)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                self.close_connection = True  # оқылмаған дене келесі сұрауды бұзбауы үшін
                raise ApiError(415, "JSON күтілді.")
            b = self.body()
            handler = {
                "/api/login": self.api_login,
                "/api/logout": self.api_logout,
                "/api/sync": self.api_sync,
                "/api/teacher/login": self.api_teacher_login,
                "/api/teacher/logout": self.api_teacher_logout,
                "/api/teacher/delete": self.api_teacher_delete,
                "/api/teacher/pin": self.api_teacher_pin,
            }.get(path)
            if not handler:
                raise ApiError(404, "Табылмады.")
            self.json(handler(b))
        except ApiError as e:
            self.json({"error": e.msg}, e.status)

    # --- оқушы ---
    def api_login(self, b):
        if too_many(self.ip()):
            raise ApiError(429, "Тым көп қате әрекет. 10 минуттан кейін қайталап көр.")
        name, cls, pin = norm_name(b.get("name")), norm_cls(b.get("cls")), b.get("pin")
        if len(name) < 2:
            raise ApiError(400, "Аты-жөніңді жаз.")
        if not cls:
            raise ApiError(400, "Сыныбыңды жаз.")
        if not valid_pin(pin):
            raise ApiError(400, "PIN 4–6 саннан тұруы керек.")
        k = skey(name, cls)
        r = q("SELECT * FROM students WHERE skey=?", (k,), one=True)
        created = False
        if r:
            if not hmac.compare_digest(hash_pin(pin, r["salt"]), r["pin_hash"]):
                add_fail(self.ip())
                raise ApiError(403, "PIN сәйкес емес. Ұмытсаң, мұғалімнен жаңа PIN сұра.")
        else:
            salt = secrets.token_hex(16)
            try:
                q("INSERT INTO students(skey,name,cls,salt,pin_hash,created) VALUES(?,?,?,?,?,?)",
                  (k, name, cls, salt, hash_pin(pin, salt), int(time.time() * 1000)), write=True)
            except sqlite3.IntegrityError:
                raise ApiError(409, "Бұл атпен жаңа ғана тіркелді. Қайта кіріп көр.")
            r = q("SELECT * FROM students WHERE skey=?", (k,), one=True)
            created = True
        tok = secrets.token_urlsafe(32)
        q("INSERT INTO tokens(token,student_id,created) VALUES(?,?,?)", (tok, r["id"], int(time.time())), write=True)
        state = None
        if r["state"]:
            try:
                state = json.loads(r["state"])
            except ValueError:
                state = None
        return {"token": tok, "id": r["id"], "name": r["name"], "cls": r["cls"], "created": created, "state": state}

    def api_logout(self, b):
        tok = self.bearer()
        if tok:
            q("DELETE FROM tokens WHERE token=?", (tok,), write=True)
        return {"ok": True}

    def api_sync(self, b):
        r = self.student()
        summary = clean_summary(b.get("summary"))
        state = b.get("state")
        state_txt = None
        if isinstance(state, dict):
            state_txt = json.dumps(state, ensure_ascii=False, separators=(",", ":"))
            if len(state_txt.encode()) > MAX_STATE:
                state_txt = None  # тым үлкен болса, тек қорытынды сақталады
        now = int(time.time() * 1000)
        if state_txt is None:
            q("UPDATE students SET summary=?, updated=? WHERE id=?", (json.dumps(summary), now, r["id"]), write=True)
        else:
            q("UPDATE students SET summary=?, state=?, updated=? WHERE id=?", (json.dumps(summary), state_txt, now, r["id"]), write=True)
        return {"ok": True, "at": now}

    # --- мұғалім ---
    def api_teacher_login(self, b):
        if too_many(self.ip()):
            raise ApiError(429, "Тым көп қате әрекет. 10 минуттан кейін қайталаңыз.")
        pw = str(b.get("password") or "")
        if not hmac.compare_digest(pw.encode(), CFG["teacher_password"].encode()):
            add_fail(self.ip())
            raise ApiError(403, "Құпия сөз қате.")
        tok = secrets.token_urlsafe(32)
        with TEACH_LOCK:
            TEACHERS[tok] = time.time() + TEACHER_TTL
        return {"token": tok}

    def api_teacher_logout(self, b):
        with TEACH_LOCK:
            TEACHERS.pop(self.bearer(), None)
        return {"ok": True}

    def api_teacher_delete(self, b):
        self.teacher()
        sid = num(b.get("id"), 10**12)
        q("DELETE FROM tokens WHERE student_id=?", (sid,), write=True)
        q("DELETE FROM students WHERE id=?", (sid,), write=True)
        return {"ok": True}

    def api_teacher_pin(self, b):
        self.teacher()
        sid, pin = num(b.get("id"), 10**12), b.get("pin")
        if not valid_pin(pin):
            raise ApiError(400, "PIN 4–6 саннан тұруы керек.")
        salt = secrets.token_hex(16)
        cur = q("UPDATE students SET salt=?, pin_hash=? WHERE id=?", (salt, hash_pin(pin, salt), sid), write=True)
        if cur.rowcount == 0:
            raise ApiError(404, "Оқушы табылмады.")
        q("DELETE FROM tokens WHERE student_id=?", (sid,), write=True)
        return {"ok": True}

    def export_csv(self):
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["Аты-жөні", "Сынып", "Ең жақсы сынақ", "Соңғы сынақ", "Сынақ саны", "Шешілген", "Дұрыс", "Дәлдік %"] + [TOPIC_NAMES[t] + " %" for t in TOPICS])
        for r in q("SELECT * FROM students ORDER BY cls, name"):
            p = row_public(r, True)
            acc = round(p["correct"] * 100 / p["solved"]) if p["solved"] else ""
            topic_cells = []
            for t in TOPICS:
                a, c = (p["topics"].get(t) or [0, 0])[:2]
                topic_cells.append(round(c * 100 / a) if a else "")
            # Excel формуласы ретінде орындалмауы үшін
            safe = lambda s: "'" + s if s[:1] in "=+-@\t\r" else s
            w.writerow([safe(p["name"]), safe(p["cls"]), p["best"] if p["best"] is not None else "", p["last"] if p["last"] is not None else "",
                        p["exams"], p["solved"], p["correct"], acc] + topic_cells)
        data = "\ufeff" + buf.getvalue()  # BOM: Excel кириллицаны дұрыс оқуы үшін
        self.send(200, data, "text/csv; charset=utf-8", {"Content-Disposition": 'attachment; filename="ubt-synyp.csv"'})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # әдепкі мәні 5: сабақ басында бір мезгілде көп қосылу қабылданбай қалатын


def lan_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # пакет жіберілмейді, тек маршрут таңдалады
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127."))


def main():
    global CFG
    ap = argparse.ArgumentParser(description="ҰБТ информатика сынып сервері")
    ap.add_argument("--host", default="0.0.0.0", help="тыңдайтын адрес (әдепкі: барлық желі)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--password", help="мұғалімнің жаңа құпия сөзі")
    a = ap.parse_args()
    CFG = load_config(a.password)
    db_init()
    srv = Server((a.host, a.port), Handler)
    n = q("SELECT COUNT(*) AS n FROM students", one=True)["n"]
    print("=" * 56)
    print(" ҰБТ информатика — сынып сервері іске қосылды")
    print("=" * 56)
    print(f" Осы компьютерде:   http://localhost:{a.port}")
    for ip in lan_ips():
        print(f" Оқушыларға:        http://{ip}:{a.port}")
    print(f" Мұғалім құпия сөзі: {CFG['teacher_password']}")
    print(f" Тіркелген оқушылар: {n}   (дерекқор: {DB_PATH})")
    print(" Тоқтату: Ctrl+C")
    print("=" * 56)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nСервер тоқтатылды.")
    finally:
        srv.server_close()


CFG = {}

if __name__ == "__main__":
    main()
