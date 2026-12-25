"""Attacks a running copy of examples/portal.kv over HTTP."""
import http.client, json, subprocess, sys, threading, uuid, os, time
HOST, PORT, DB, LOG = "127.0.0.1", 8099, os.environ["DATABASE_URL"], sys.argv[1]
bad = n = 0
def req(m, p, body=None, tok=None, raw=None, h=None, at="/api"):
    p = at + p
    c = http.client.HTTPConnection(HOST, PORT, timeout=30)
    hd = dict(h or {})
    if tok: hd["Authorization"] = "Bearer " + tok
    if body is not None: raw = json.dumps(body); hd.setdefault("Content-Type", "application/json")
    c.request(m, p, raw, hd); r = c.getresponse(); t = r.read().decode()
    req.h = dict((k.lower(), v) for k, v in r.getheaders())
    try: return r.status, json.loads(t)
    except Exception: return r.status, t
def ok(name, cond, info=""):
    global bad, n
    n += 1
    if not cond: bad += 1
    print(("  held  " if cond else "BROKEN  ") + name + ("" if cond else f"   {info}"))
def sql(q): return subprocess.run(["psql", DB, "-Atc", q], capture_output=True, text=True).stdout.strip()
PW = "correct horse 42"; tag = uuid.uuid4().hex[:6]
def join(x):
    e = f"{x}{tag}@ex.com"; s, u = req("POST", "/auth/signup", {"email": e, "password": PW, "name": x})
    assert s == 200, (s, u); s, t = req("POST", "/auth/login", {"email": e, "password": PW}); assert s == 200, (s, t)
    return u["id"], t["token"], e
(A, ta, ea), (B, tb, eb), (C, tc, ec), (D, td, ed) = [join(x) for x in ("ann", "bob", "cat", "dan")]
sql(f"""update "kv_User" set role='admin' where id='{D}'""")
s, team = req("POST", "/teams", {"name": "Ann co"}, ta); T = team["id"]
s, cteam = req("POST", "/teams", {"name": "Cat co"}, tc); CT = cteam["id"]
s, m = req("POST", f"/teams/{T}/members", {"user": B}, ta); assert s == 200, m
inv = lambda **k: {"team": T, "title": "Site", "quantity": 2, "price": 5000, "pin": "zq9876pin", **k}
s, i = req("POST", "/invoices", inv(), ta); assert s == 200, i; I = i["id"]

print("Normal use still works")
ok("owner reads own invoice", req("GET", f"/invoices/{I}", tok=ta)[0] == 200)
ok("team member reads it too", req("GET", f"/invoices/{I}", tok=tb)[0] == 200)
ok("filters work", len(req("GET", "/invoices?search=Site&status=draft&most=5", tok=ta)[1]) == 1 and req("GET", "/invoices?status=paid", tok=ta)[1] == [])
ok("right pin unlocks", req("POST", f"/invoices/{I}/unlock", {"pin": "zq9876pin"}, ta)[0] == 200)
ok("summary adds up", req("GET", "/summary", tok=ta)[1] == {"invoices": 1, "billed": 0, "note": "small"})

print("A01 Broken access control")
ok("stranger can't read it by id", req("GET", f"/invoices/{I}", tok=tc)[0] == 404)
ok("stranger can't tell it exists", req("GET", f"/invoices/{I}", tok=tc)[1]["error"] == req("GET", f"/invoices/{uuid.uuid4()}", tok=tc)[1]["error"])
ok("stranger's list and totals are empty", req("GET", "/invoices", tok=tc)[1] == [] and req("GET", "/summary", tok=tc)[1]["invoices"] == 0)
ok("stranger can't edit or delete", {req("PATCH", f"/invoices/{I}", {"title": "x"}, tc)[0], req("DELETE", f"/invoices/{I}", tok=tc)[0]} == {404})
ok("member can read but not edit", req("PATCH", f"/invoices/{I}", {"title": "x"}, tb)[0] == 403)
ok("member can read but not delete", req("DELETE", f"/invoices/{I}", tok=tb)[0] == 403)
ok("stranger can't add invoices to the team", req("POST", "/invoices", inv(), tc)[0] == 404)
ok("member can't add invoices", req("POST", "/invoices", inv(), tb)[0] == 403)
ok("stranger can't join the team by adding themselves", req("POST", f"/teams/{T}/members", {"user": C}, tc)[0] == 404)
ok("no login, no data", {req(*x)[0] for x in [("GET", "/invoices"), ("GET", "/me"), ("GET", "/summary"), ("DELETE", f"/invoices/{I}")]} == {401})
ok("made-up tokens fail", {req("GET", "/me", tok=t)[0] for t in ["0" * 64, "x", "' or 1=1--", ta[:-1] + ("0" if ta[-1] != "0" else "1")]} == {401})
ok("user can't make themselves admin", req("POST", f"/users/{B}/role", {"role": "admin"}, tb)[0] == 403)
ok("user can't sneak role into signup", req("POST", "/auth/signup", {"email": f"z{tag}@ex.com", "password": PW, "name": "z", "role": "admin"})[0] == 422)
ok("user can't sneak role into a profile edit", req("PATCH", "/me", {"name": "z", "role": "admin"}, tb)[0] == 422)
ok("user can't sneak owner into a team", req("POST", "/teams", {"name": "z", "owner": A}, tb)[0] == 422)
ok("path id can't be overridden in the body", req("PATCH", f"/invoices/{I}", {"id": str(uuid.uuid4()), "title": "x"}, ta)[0] == 422)
ok("admin can change roles", req("POST", f"/users/{B}/role", {"role": "member"}, td)[0] == 200)
ok("users can't read each other", req("POST", f"/users/{A}/role", {"role": "admin"}, tc)[0] == 404)
ok("HEAD can't be used to skip checks", req("HEAD", f"/invoices/{I}")[0] in (401, 405))
req("POST", "/notices", {"title": "hidden" + tag, "live": False}, td); req("POST", "/notices", {"title": "shown" + tag, "live": True}, td)
nt = json.dumps(req("GET", "/notices")[1])
ok("public list shows only live notices", "shown" + tag in nt and "hidden" + tag not in nt)
ok("normal user can't post notices", req("POST", "/notices", {"title": "x", "live": True}, ta)[0] == 403)

print("A02 Misconfiguration")
req("GET", "/notices")
ok("safe headers on every reply", req.h.get("x-content-type-options") == "nosniff" and req.h.get("cache-control") == "no-store" and "default-src 'none'" in req.h.get("content-security-policy", "") and "access-control-allow-origin" not in req.h and "server" not in req.h)
ok("unknown pages give nothing away", all(req("GET", p, at="")[0] == 404 for p in ["/.env", "/debug", "/metrics", "/admin", "/../../etc/passwd", "/schema.sql"]))
print("A04 Secrets")
row = sql(f"""select password from "kv_User" where id='{A}'"""); enc = sql(f"""select encode(pin,'escape') from "kv_Invoice" where id='{I}'""")
ok("passwords are stored as Argon2id", row.startswith("$argon2id$"))
ok("pin is encrypted in the database", enc and "zq9876pin" not in enc)
ok("pin never appears in a reply", "pin" not in i and "zq9876pin" not in json.dumps(req("GET", "/invoices", tok=ta)[1]))
ok("login tokens are not stored readable", ta not in sql('select encode(token,\'hex\') from "_kv_session"'))
s, j = req("POST", "/invoices", inv(pin="1111"), ta)
sql(f"""update "kv_Invoice" set pin=(select pin from "kv_Invoice" where id='{j['id']}') where id='{I}'""")
s, r = req("POST", f"/invoices/{I}/unlock", {"pin": "1111"}, ta)
ok("a secret pasted from another row is rejected", s == 500 and r["error"] == "Something went wrong", (s, r))
print("A05 Injection")
P = ["' OR 1=1 --", "'; DROP TABLE \"kv_Invoice\"; --", "$1", "\\'; select pg_sleep(5); --", "%' OR '%'='", "<script>alert(1)</script>", "{{7*7}}", "${jndi:ldap://x}", "a\nFAKE LOG"]
from urllib.parse import quote
ok("attack text in a search finds nothing", all(req("GET", "/invoices?search=" + quote(x), tok=ta)[1] == [] for x in P))
got = [req("POST", "/invoices", inv(title=x), ta) for x in P]
ok("attack text is stored as plain text", all(g[0] == 200 and g[1]["title"] == x for g, x in zip(got, P)))
ok("table survived", int(sql('select count(*) from "kv_Invoice"')) >= 10)
ok("control characters refused", req("POST", "/invoices", inv(title="a\u0000b"), ta)[0] == 422 and req("GET", "/invoices?search=a%00b", tok=ta)[0] == 422)
print("A06 Limits and business rules")
ok("negative, zero and huge quantities refused", {req("POST", "/invoices", inv(quantity=q), ta)[0] for q in (-5, 0, 1001, 10**30, 1.5, "2", None)} == {422})
ok("bad list limits refused", {req("GET", f"/invoices?most={q}", tok=ta)[0] for q in (0, -1, 101, "x", "99999999999999999999")} == {422})
ok("paid invoice is locked", req("PATCH", f"/invoices/{j['id']}", {"status": "paid"}, ta)[0] == 200 and req("PATCH", f"/invoices/{j['id']}", {"status": "draft"}, ta)[0] == 403)
ok("oversized body refused", req("POST", "/teams", {"name": "x" * 500000}, ta)[0] in (413, 422))
s, w = req("POST", "/wallet", {}, ta); W = w["id"]; res = []
th = [threading.Thread(target=lambda: res.append(req("POST", f"/wallet/{W}/spend", {"amount": 100}, ta)[0])) for _ in range(40)]
[t.start() for t in th]; [t.join() for t in th]
left = int(sql(f"""select balance from "kv_Wallet" where id='{W}'"""))
ok(f"40 spends at once can't overspend ({res.count(200)} paid, {left} left)", res.count(200) <= 10 and left == 1000 - 100 * res.count(200) and res.count(500) == 0, res)
print("A07 Login")
codes = []
th = [threading.Thread(target=lambda k=k: codes.append(req("POST", "/auth/login", {"email": ec, "password": f"wrong guess {k}"})[0])) for k in range(20)]
[t.start() for t in th]; [t.join() for t in th]
ok(f"20 guesses at once: only {codes.count(401)} were checked", codes.count(401) <= 5 and codes.count(429) >= 15, codes)
def t(e):
    a = time.time(); req("POST", "/auth/login", {"email": e, "password": "wrong password 1"}); return time.time() - a
x, y = min(t(ed) for _ in range(3)), min(t(f"nobody{tag}@ex.com") for _ in range(3))
ok(f"unknown and known emails take similar time ({x*1000:.0f} and {y*1000:.0f} ms)", abs(x - y) < max(x, y) * 0.5)
ok("weak passwords refused", {req("POST", "/auth/signup", {"email": f"q{tag}@ex.com", "password": p, "name": "q"})[0] for p in ("short", "aaaaaaaaaaaaaaaa", f"q{tag}q{tag}")} == {422})
t2 = req("POST", "/auth/login", {"email": eb, "password": PW})[1]["token"]
ok("changing a password ends other sessions", req("POST", "/auth/password", {"current": PW, "password": "a new pass 77"}, tb)[0] == 200 and req("GET", "/me", tok=t2)[0] == 401 and req("GET", "/me", tok=tb)[0] == 200)
ok("logout ends the session", req("POST", "/auth/logout", tok=tb)[0] == 200 and req("GET", "/me", tok=tb)[0] == 401)
sql(f"""update "_kv_session" set expires=now()-interval '1 second' where "user"='{D}'""")
ok("expired sessions stop working", req("GET", "/me", tok=td)[0] == 401)
print("A10 Bad requests")
ok("broken bodies give a clean error", {req("POST", "/teams", tok=ta, raw=b, h={"Content-Type": "application/json"})[0] for b in ("{", "[]", "null", "[" * 5000)} <= {400, 413})
ok("form posts from other sites refused", req("POST", "/teams", tok=ta, raw="name=x", h={"Content-Type": "application/x-www-form-urlencoded"})[0] == 415)
ok("repeated fields refused", req("GET", "/invoices?most=1&most=2", tok=ta)[0] == 422)
ok("a changed secret leaks no details", "changed" not in json.dumps(r))
print("A09 Logs")
time.sleep(.3); log = open(LOG).read()
ok("refused requests and writes are logged", '"event":"refused"' in log and '"event":"create"' in log and '"event":"login"' in log)
ok("no passwords, pins, tokens or emails in the logs", not any(x in log for x in (PW, "zq9876pin", ta, ea, ec, "wrong guess")))
ok("every log line is valid JSON, so nobody can fake one", all(json.loads(l) for l in log.splitlines() if l and not l.startswith("client-portal is")))
s = [req("GET", "/notices")[0] for _ in range(700)]
ok("flooding gets slowed down", 429 in s)
print(f"\n{n - bad} of {n} held"); sys.exit(bad > 0)
