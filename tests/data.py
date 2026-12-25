"""Pulls the plug, takes backups, restores them and updates the app. No saved row may ever be lost."""
import glob, http.client, json, os, signal, stat, subprocess, sys, tempfile, threading, time
K, PORT = sys.argv[1], 8097
started = []; W = tempfile.mkdtemp(); os.chmod(W, 0o755); n = 0
APP = '''app "d"
rate 100000 per minute
timeout 10 seconds
auth User { signup() session 1 day login_attempts 500 per 1 minute password_min 12 }
enum Role { member, admin }
table User { email: Email unique password: Password role: Role = Role.member allow read if id is caller }
table Item { owner: User = caller n: Int(0..1_000_000) unique note: Secret<Text(1..99)> %s allow read if owner is caller allow create if owner is caller allow delete if owner is caller }
post /items (n: Int(0..1_000_000), note: Secret<Text(1..99)>) -> Item { return insert Item { n, note } }
get /items (after: Int(-1..1_000_000)) -> [Item] { return all Item where .n > after order by n limit 1000 }
post /check/:n (n: Int(0..1_000_000), note: Text(1..99)) at most 100000 per 1 minute { let i = find Item where .n is n else fail 404 require matches(i.note, note) else fail 403 }
get /admin { require caller.role is Role.admin else fail 403 }
'''
def ok(name, c, more=""):
    global n
    if not c: print("FAILED:", name, more); [os.kill(q.pid, 9) for q in started if q.poll() is None]; sys.exit(1)
    n += 1; print("  held ", name)
def build(name, src):
    open(f"{W}/{name}.kv", "w").write(src); r = subprocess.run([K, "build", "--quick", f"{W}/{name}.kv", "-o", f"{W}/{name}"], capture_output=True, text=True, cwd=W)
    if r.returncode: print("FAILED to build", r.stdout, r.stderr); sys.exit(1)
def env(data): return {"PATH": "/nowhere", "DATA_DIR": f"{W}/{data}", "BIND": f"127.0.0.1:{PORT}"}
def run(name, data, *a): r = subprocess.run([f"{W}/{name}", *a], env=env(data), capture_output=True, text=True, timeout=120); return r.returncode, r.stdout + r.stderr
def req(m, p, b=None, t=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10); h = {"content-type": "application/json", **({"authorization": "Bearer " + t} if t else {})}
    c.request(m, "/api" + p, json.dumps(b) if b is not None else None, h); r = c.getresponse(); return r.status, json.loads(r.read())
def start(name, data):
    try: req("GET", "/admin"); print("FAILED: something else is using port", PORT); sys.exit(1)
    except OSError: pass
    p = subprocess.Popen([f"{W}/{name}"], env=env(data), stdout=open(f"{W}/log", "ab"), stderr=subprocess.STDOUT, start_new_session=True); started.append(p); s = time.time()
    while time.time() - s < 60:
        if p.poll() is not None: return p
        try: req("GET", "/admin"); return p
        except OSError: time.sleep(.05)
    ok("start " + name, False, open(f"{W}/log").read()[-600:])
def below(p):  # the app's own children: the database
    v = []
    for f in glob.glob("/proc/[0-9]*/stat"):
        try: a = open(f).read().rsplit(")", 1)[1].split()
        except OSError: continue
        if int(a[1]) == p.pid and a[0] != "Z": v.append(int(f.split("/")[2]))
    return v
def listens(pid):
    try: mine = {os.readlink(f) for f in glob.glob(f"/proc/{pid}/fd/*") if os.path.islink(f)}
    except OSError: mine = set()
    return any(l.split()[3] == "0A" and f"socket:[{l.split()[9]}]" in mine for f in ("/proc/net/tcp", "/proc/net/tcp6") if os.path.exists(f) for l in open(f).readlines()[1:])
def everything(t):
    v, a = [], -1
    while True:
        s, r = req("GET", f"/items?after={a}", None, t); assert s == 200, (s, r)
        if not r: return v
        v += [x["n"] for x in r]; a = v[-1]
build("d1", APP % ""); p = start("d1", "data")
login = {"email": "a@ex.com", "password": "correct horse 42"}; req("POST", "/auth/signup", login); t = req("POST", "/auth/login", login)[1]["token"]
ok("data folder is private", all(stat.S_IMODE(os.stat(f).st_mode) & 0o077 == 0 for f in glob.glob(f"{W}/data/*") if os.path.isfile(f)) and stat.S_IMODE(os.stat(f"{W}/data").st_mode) & 0o066 == 0, [(f, oct(os.stat(f).st_mode)) for f in glob.glob(f"{W}/data/*")])
ok("the database has no network port", listens(p.pid) and below(p) != [] and not any(listens(k) for k in below(p)))
r = run("d1", "data"); ok("a second copy on the same data is refused", r[0] != 0, r)
# Writers note what the app said it saved. Then everything is killed at a random moment, again and again.
saved, tried, num = [], 0, 0; lock = threading.Lock()
def writer(stop):
    global num
    while not stop.is_set():
        with lock: num += 1; k = num
        try:
            s, _ = req("POST", "/items", {"n": k, "note": f"secret {k}"}, t)
            if s == 200: saved.append(k)
        except (OSError, http.client.HTTPException, ValueError): return
for round in range(12):
    stop = threading.Event(); w = [threading.Thread(target=writer, args=(stop,)) for _ in range(8)]; [x.start() for x in w]; time.sleep(.25 + round * .07); kids = below(p)
    kind = round % 3
    if kind == 0: os.kill(p.pid, signal.SIGKILL)                                      # only the app
    elif kind == 1: [os.kill(k, signal.SIGKILL) for k in kids]; time.sleep(.1)        # only the database
    else: os.kill(p.pid, signal.SIGKILL); [os.kill(k, signal.SIGKILL) for k in kids]  # both, like a power cut
    stop.set(); [x.join() for x in w]
    try: p.wait(20)
    except subprocess.TimeoutExpired: ok("app stops when its database is gone", False)
    p = start("d1", "data"); ok_now = p.poll() is None
    if not ok_now: ok("starts again after a crash", False, open(f"{W}/log").read()[-600:])
have = set(everything(t)); lost = [k for k in saved if k not in have]
ok(f"12 crashes while writing, {len(saved)} rows saved, none lost", not lost and len(saved) > 100, (len(saved), lost[:5])); ok("still logged in after crashes", req("GET", "/items?after=0", None, t)[0] == 200)
k = saved[-1]; ok("encrypted field still opens", req("POST", f"/check/{k}", {"note": f"secret {k}"}, t)[0] == 200)
raw = subprocess.run(f"grep -rl 'secret {k}' {W}/data | head", shell=True, capture_output=True, text=True).stdout; ok("encrypted field is not readable on disk", raw == "", raw)
r = run("d1", "data", "backup", f"{W}/b.kvb"); ok("backup while running", r[0] == 0, r); ok("backup file is private", stat.S_IMODE(os.stat(f"{W}/b.kvb").st_mode) == 0o600)
r = run("d1", "data", "user", "a@ex.com", "role", "admin"); ok("make someone an admin", r[0] == 0 and req("GET", "/admin", None, t)[0] == 200, r)
r = run("d1", "data", "user", "a@ex.com", "email", "x"); ok("other fields can't be set that way", r[0] != 0, r)
r = run("d1", "data", "restore", f"{W}/b.kvb"); ok("restore never overwrites data", r[0] != 0, r)
p.terminate(); p.wait(30); ok("clean stop leaves no database running", not any(f"{W}/data" in open(f, errors="replace").read() for f in glob.glob("/proc/[0-9]*/cmdline") if os.path.exists(f)))
os.rename(f"{W}/data/db/PG_VERSION", f"{W}/keep"); r = run("d1", "data"); ok("damaged data is reported, never wiped", r[0] != 0 and "damaged" in r[1] and os.path.exists(f"{W}/data/db/base"), r); os.rename(f"{W}/keep", f"{W}/data/db/PG_VERSION")
other = subprocess.Popen(["/bin/sleep", "300"]); old = f"{other.pid}\n{W}/data/db\n1700000000\n5432\n{W}/data/socket\n\n  1540202     32777\nready   \n"
open(f"{W}/data/db/postmaster.pid", "w").write(old); open(f"{W}/data/socket/.s.PGSQL.5432.lock", "w").write(old); p = start("d1", "data"); ok("starts after a power cut, when the old process number is another program's", p.poll() is None and req("GET", "/items?after=0", None, t)[0] == 200); ok("that other program is left alone", other.poll() is None); other.kill(); p.terminate(); p.wait(30)
b = open(f"{W}/b.kvb", "rb").read()
for name, d in (("cut", b[:len(b) // 2]), ("changed", b[:len(b) // 2] + bytes([b[len(b) // 2] ^ 1]) + b[len(b) // 2 + 1:]), ("nonsense", b"hello")):
    open(f"{W}/{name}.kvb", "wb").write(d); r = run("d1", name, "restore", f"{W}/{name}.kvb"); ok(f"{name} backup is refused", r[0] != 0 and "panic" not in r[1], r)
r = run("d1", "copy", "restore", f"{W}/b.kvb"); ok("restore into a new folder", r[0] == 0, r)
p = start("d1", "copy"); t2 = req("POST", "/auth/login", login)[1].get("token"); ok("same people, same rows", t2 and set(everything(t2)) == have); ok("encrypted field opens from the backup", req("POST", f"/check/{k}", {"note": f"secret {k}"}, t2)[0] == 200); p.terminate(); p.wait(30)
# Updating the program
build("d2", APP % "color: Text(1..9) = \"red\""); p = start("d2", "data"); s, r = req("GET", "/items?after=0", None, t); ok("update adds a field and keeps rows", s == 200 and r[0]["color"] == "red" and set(everything(t)) == have, (s, r[:1]))
ok("update made a backup first", len(glob.glob(f"{W}/data/backups/*.kvb")) == 1); p.terminate(); p.wait(30)
build("d3", (APP % "color: Int(1..9) = 1")); r = run("d3", "data"); ok("impossible update is refused", r[0] != 0, r); p = start("d2", "data"); ok("the old app still works after a refused update", set(everything(t)) == have); p.terminate(); p.wait(30)
import shutil; shutil.rmtree(W, ignore_errors=True)
print(f"data: {n}/{n} passed")
