"""Promises: mistakes must be refused, the suggested fix must work, and what is accepted must hold while running."""
import http.client, json, os, random, re, signal, subprocess, sys, tempfile, threading, time, uuid
K, PORT = sys.argv[1], 8096
W = tempfile.mkdtemp(); os.chmod(W, 0o755); n = 0; P = None
SHOP = open(os.path.join(os.path.dirname(__file__), "promises.kv")).read()
def ok(name, c, more=""):
    global n
    if not c: print("FAILED:", name, more); P and P.terminate(); sys.exit(1)
    n += 1
def check(src):
    f = f"{W}/c.kv"; open(f, "w").write(src); r = subprocess.run([K, "check", f, "--json"], capture_output=True, text=True, timeout=60)
    assert r.returncode in (0, 1), r.stderr[-500:]; return json.loads(r.stdout)
def change(a, b): assert SHOP.count(a) == 1, (SHOP.count(a), a); return SHOP.replace(a, b)
T = 'table Wallet {\n'; W1 = '  let w = find Wallet(id) else fail 404\n  '
new = lambda body, head="post /x/:id (id: Id<Wallet>, n: Int(1..50), amount: Money(1..1_000_000)) -> Wallet": SHOP + head + " {\n" + body + "\n}\n"
order = lambda body: SHOP + "post /x/:id (id: Id<Order>, st: Status, amount: Money(0..1_000_000), other: Id<Order>) -> Order {\n  let o = find Order(id) else fail 404\n" + body + "\n}\n"
ok("the shop itself is fine", check(SHOP) == [], check(SHOP))
# name, code, program, does the suggested line fix it?
bad = [
 ("spending without a check", "K901", change('  require amount <= w.balance else fail 409 "Not enough money"\n', ""), True),
 ("check that allows double", "K901", change('require amount <= w.balance', 'require amount <= w.balance * 2'), True),
 ("check the wrong way round", "K901", change('require amount <= w.balance', 'require amount >= w.balance'), True),
 ("check on the wrong value", "K901", change('require amount <= w.balance', 'require amount <= w.top'), True),
 ("interest without a check", "K902", change('  require next <= w.top else fail 409 "Over the limit"\n', ""), True),
 ("only one of two ways is checked", "K901", change('else { require amount <= left else fail 409 "Too much" }', "else { }"), True),
 ("ending without looking at the step before", "K901", change('  require o.status is Status.paid else fail 409 "Not paid"\n', ""), False),
 ("jumping to any step", "K901", change('  require status is Status.shipped or status is Status.cancelled else fail 409 "Not possible"\n', ""), False),
 ("deleting something locked", "K901", change('  require o.status is not Status.shipped else fail 409 "Already shipped"\n', ""), True),
 ("changing something locked", "K901", change('o.status is not Status.shipped and len', 'len'), True),
 ("text that is too short for the promise", "K901", change('len(coupon) > 3 else', 'len(coupon) > 2 else'), True),
 ("starting in the middle", "K901", change("status: Status = Status.draft", "status: Status = Status.paid"), False),
 ("new row that breaks it from the start", "K901", change("top: Money(0..1_000_000) = 1000", "top: Money(0..1_000_000) = 1000\n  promise top >= 2000"), False),
 ("lowering the total under what was refunded", "K901", order("  require o.status is Status.paid else fail 409\n  return update o { total: amount }"), True),
 ("skipping a step", "K901", order("  require o.status is Status.draft else fail 409\n  return update o { status: Status.shipped }"), True),
 ("going back", "K901", order("  require o.status is Status.paid else fail 409\n  return update o { status: Status.draft }"), False),
 ("two spends after one check", "K901", new(W1 + "require amount <= w.balance else fail 409\n  let z = update w { balance: w.balance - amount }\n  return update z { balance: z.balance - amount }"), True),
 ("limit lowered after the check", "K901", new(W1 + "require w.balance + amount <= w.top else fail 409\n  update w { top: w.balance }\n  return update w { balance: w.balance + amount }"), False),
 ("the same row under another name", "K902", new(W1 + "let v = find Wallet(id) else fail 404\n  require w.balance + amount <= w.top else fail 409\n  update v { top: v.balance }\n  return update w { balance: w.balance + amount }"), False),
 ("maybe the same row under another name", "K902", new("  let w = find Wallet(a) else fail 404\n  let v = find Wallet(b) else fail 404\n  require w.balance + amount <= w.top else fail 409\n  update v { top: v.balance }\n  return update w { balance: w.balance + amount }", "post /x (a: Id<Wallet>, b: Id<Wallet>, amount: Money(1..1_000_000)) -> Wallet"), False),
 ("locked in between", "K901", order("  require o.status is Status.paid else fail 409\n  update o { status: Status.shipped }\n  return update o { coupon: none }"), False),
 ("locked in between, under another name", "K902", order("  let q = find Order(other) else fail 404\n  require o.status is Status.paid and q.status is Status.paid else fail 409\n  update q { status: Status.shipped }\n  return update o { coupon: none }"), False),
 ("saved on one side of an if only", "K902", new(W1 + "require w.balance + amount <= w.top else fail 409\n  if n > 3 { update w { top: w.balance } }\n  return update w { balance: w.balance + amount }"), False),
 ("check inside an if that ends", "K901", new(W1 + "if n > 3 { require amount <= w.balance else fail 409 }\n  return update w { balance: w.balance - amount }"), True),
 ("check joined with `or`", "K901", new(W1 + "require amount <= w.balance or n is 7 else fail 409\n  return update w { balance: w.balance - amount }"), True),
 ("multiplying past the check", "K901", new(W1 + "require amount <= w.balance else fail 409\n  return update w { balance: w.balance - amount * 2 }"), True),
 ("dividing doesn't round up", "K901", new(W1 + "require w.balance >= amount / 2 else fail 409\n  return update w { balance: w.balance - (amount - amount / 2) }"), True),
 ("a number times a number", "K902", new(W1 + "return update w { balance: w.balance - amount * n }"), True),
 ("a count that can grow", "K902", new(W1 + "let k = count Wallet where .balance > 5\n  return update w { top: w.top - amount * k }"), True),
 ("a check that only looks right", "K901", new(W1 + 'require count Wallet > 0 and lower("A") is "a" else fail 409\n  return update w { balance: w.balance - amount }'), None),
 ("a missing cap is treated as none", "K901", order("  require o.status is Status.paid and amount <= o.total and amount <= (o.cap else 5_000) * 2 else fail 409\n  return update o { refunded: amount }"), None),
 ("two searches with the same words", "K90", new('  let w = find Wallet(id) else fail 404\n  let v = find Wallet where .top is amount else fail 404\n  require v.balance >= amount else fail 409\n  return update w { balance: w.balance - amount }'), True),
 ("signup that breaks a promise", "K901", change("  nick: Text(3..20) unique\n", "  nick: Text(3..20) unique\n  promise len(nick) <= len(username)\n"), False),
]
fixed = 0
for name, code, src, works in bad:
    d = check(src); ok(name, d and all(x["code"].startswith("K90") for x in d) and any(x["code"].startswith(code) for x in d), d)
    if works:
        for _ in range(4):  # one promise at a time
            if not d: break
            m = re.search(r"before it: `(.*)`$", d[0]["fix"]); ok(name + ": has a fix", m, d)
            l = src.split("\n"); i = d[0]["line"] - 1; at = d[0]["col"] - 1; l[i] = l[i][:at] + m[1] + " " + l[i][at:] if not l[i][:at].strip().startswith("return") else l[i][:l[i].index("return")] + m[1] + "\n" + l[i]; src = "\n".join(l); d = check(src)
        ok(name + ": the suggested fix works", d == [], d); fixed += 1
form = lambda p: change(T, T + "  promise " + p + "\n")
for name, code, src in [("promise about the caller", "K903", form("owner is caller")), ("promise about other rows", "K903", form("count Wallet < 5")), ("promise about the time", "K903", form("created_at < now()")), ("promise that divides", "K903", form("balance / 2 <= top")), ("promise about nothing", "K003", form("money > 5")),
    ("promise that is a number", "K002", form("balance + 1")), ("promise that mixes types", "K002", form("balance is owner")), ("promises that exclude each other", "K903", form("balance > top")), ("steps of a number", "K903", form("balance goes one, two")), ("locked account", "K903", change("table User {", "table User {\n  promise locked once role is Role.admin")),
    ("any case on a number", "K002", change("top: Money(0..1_000_000) = 1000", "top: Money(0..1_000_000) unique any case = 1000"))]:
    d = check(src); ok(name, any(x["code"] == code for x in d), d)
print(f"{len(bad) + 11} broken programs refused, {fixed} suggested fixes tried and all work")

# ---------- running apps ----------
def build(name, src):
    open(f"{W}/{name}.kv", "w").write(src); r = subprocess.run([K, "build", "--quick", f"{W}/{name}.kv", "-o", f"{W}/{name}"], capture_output=True, text=True, cwd=W)
    ok("build " + name, r.returncode == 0, r.stdout + r.stderr)
def start(name, data):
    global P
    P = subprocess.Popen([f"{W}/{name}"], env={"PATH": "/nowhere", "DATA_DIR": f"{W}/{data}", "BIND": f"127.0.0.1:{PORT}"}, stdout=open(f"{W}/log", "wb"), stderr=subprocess.STDOUT); s = time.time()
    while time.time() - s < 60 and P.poll() is None:
        try: req("GET", "/nothing"); return True
        except OSError: time.sleep(.05)
    return False
def stop(): P.terminate(); P.wait(30)
local = threading.local()
def req(m, p, b=None, t=None):
    c = getattr(local, "c", None) or http.client.HTTPConnection("127.0.0.1", PORT, timeout=30); local.c = c
    try: c.request(m, "/api" + p, json.dumps(b) if b is not None else None, {"content-type": "application/json", **({"authorization": "Bearer " + t} if t else {})}); r = c.getresponse(); return r.status, json.loads(r.read())
    except (OSError, http.client.HTTPException): local.c = None; raise OSError
def person(name, **more):
    e = {"email": uuid.uuid4().hex[:8] + "@ex.com", "password": "correct horse 42", **more}; r = req("POST", "/auth/signup", e); return r, req("POST", "/auth/login", {"email": e["email"], "password": e["password"]})[1].get("token")
BROKE = "would break a rule of this app"
def together(jobs):
    out = [None] * len(jobs)
    def go(i): out[i] = jobs[i]()
    t = [threading.Thread(target=go, args=(i,)) for i in range(len(jobs))]; [x.start() for x in t]; [x.join() for x in t]; return out

build("shop", SHOP); ok("shop starts", start("shop", "shop.data"), open(f"{W}/log").read())
(r, t) = person("a", username="Ravi", nick="Ravi"); ok("signup", r[0] == 200, r)
ok("same name in another case is refused", person("b", username="rAVI", nick="Other")[0][0] == 409); ok("plain unique still tells cases apart", person("c", username="Kumar", nick="ravi")[0][0] == 200)
ok("non-English letters too", person("d", username="ÉLODIE", nick="nnn1")[0][0] == 200 and person("e", username="élodie", nick="nnn2")[0][0] == 409)
r = together([lambda i=i: person(str(i), username="".join(random.choice((c.upper(), c)) for c in "priya"), nick=f"p{i}xx")[0][0] for i in range(12)]); ok("12 people pick one name at once, one gets it", r.count(200) == 1, r)
w = req("POST", "/wallets", {}, t)[1]["id"]; ok("fill", req("POST", f"/wallets/{w}/fill", {"amount": 1000}, t)[0] == 200); ok("over the top", req("POST", f"/wallets/{w}/fill", {"amount": 1}, t)[0] == 409)
def spend():
    for _ in range(40):
        s, b = req("POST", f"/wallets/{w}/spend", {"amount": 70}, t)
        if s != 503: return s, b
r = together([spend] * 40); left = req("GET", f"/wallets/{w}", None, t)[1]["balance"]; ok("40 spends at once never go below zero", left == 1000 - 70 * sum(x[0] == 200 for x in r) and left >= 0 and not any(BROKE in str(x) for x in r), (left, r))
w2 = req("POST", "/wallets", {}, t)[1]["id"]; req("POST", f"/wallets/{w2}/fill", {"amount": 900}, t)
def move(i):
    a, b = (w, w2) if i % 2 else (w2, w); return req("POST", "/move", {"a": a, "b": b, "amount": 1 + i * 13 % 400}, t)
r = together([lambda i=i: move(i) for i in range(40)]); b = [req("GET", f"/wallets/{x}", None, t)[1]["balance"] for x in (w, w2)]; ok("moving money both ways at once loses none", sum(b) == left + 900 and min(b) >= 0 and not any(BROKE in str(x) for x in r), (b, left))
o = req("POST", "/orders", {"total": 500, "coupon": None, "cap": 300}, t)[1]["id"]
go = lambda p, b={}: req("POST", f"/orders/{o}/{p}", b, t)[0]
ok("order follows its steps", [go("end", {"status": "shipped"}), go("refund", {"amount": 10, "whole": False}), go("pay"), go("pay"), go("refund", {"amount": 301, "whole": False}), go("refund", {"amount": 300, "whole": False}), go("coupon", {"coupon": "abc"}), go("coupon", {"coupon": "abcd"}), go("end", {"status": "draft"}), go("end", {"status": "shipped"}), go("coupon", {"coupon": "abcde"}), req("DELETE", f"/orders/{o}", None, t)[0]] == [409, 409, 200, 409, 409, 200, 409, 200, 409, 200, 409, 409])
stop()
build("shop2", change("  promise balance <= top\n", "  promise balance <= top\n  promise top is not 1000\n").replace("= 1000", "= 1001").replace(", top: w.top - w.top / 7", "")); ok("a promise old rows break is refused, and says why", not start("shop2", "shop.data") and "already break the new promise `top is not 1000`" in open(f"{W}/log").read(), open(f"{W}/log").read())
ok("nothing changed, the old app still runs", start("shop", "shop.data") and req("GET", f"/wallets/{w}", None, t)[1]["balance"] == b[0]); stop()

# Random programs. The compiler's own suggestions are added until it is satisfied. Then nothing may ever break.
seed = int(os.environ.get("SEED", random.randrange(10**6))); R = random.Random(seed); MANY = int(os.environ.get("MANY", 120))
TOP = '''app "r"
rate 100000 per minute
timeout 10 seconds
auth User { signup() session 1 day login_attempts 500 per 1 minute password_min 12 }
enum S { one, two, three, four }
table User { email: Email unique password: Password allow read if id is caller }
table T {
  owner: User = caller
  a: Int(-50..50) = 0
  b: Int(-50..50) = 10
  c: Int(-9..40)?
  s: S = S.one
  on: Bool = false
  note: Text(0..6) = ""
  promise a <= b
  promise a * 2 + b >= -30
  promise c is none or c <= b + 5
  promise s goes one, two, three
  promise s goes two, four
  promise not on or a > -20
  promise len(note) <= 3 or s is not S.one
  promise locked once on and s is S.four
  allow read if owner is caller
  allow create if owner is caller
  allow update(a, b, c, s, on, note) if owner is caller
  allow delete if owner is caller
}
fn mid(p: Int, q: Int) -> Int { return (p + q) / 2 }
fn most(p: Int, q: Int) -> Int { if p > q { return p } return q }
get /all -> [T] { return all T limit 1000 }
post /new -> T { return insert T {} }
'''
class Gen:
    def __init__(s): s.rows, s.ints, s.k = ["t"], ["x", "y"], 0
    def num(s, d=2):
        q = R.random()
        if d == 0 or q < .5: r = R.choice(s.rows); return R.choice([f"{r}.a", f"{r}.b", f"({r}.c else {R.randint(-3, 9)})", R.choice(s.ints), str(R.randint(-12, 25)), f"len({r}.note)", f"{r}.a", f"{r}.b"])
        if q < .8: return f"({s.num(d-1)} {R.choice('+-')} {s.num(d-1)})"
        if q < .88: return f"({s.num(d-1)} * {R.choice([2, 3, -1, s.num(0)])})"
        if q < .95: return f"({s.num(d-1)} {R.choice('/%')} {R.choice([2, 3, 7])})"
        return f"{R.choice(['mid', 'most'])}({s.num(d-1)}, {s.num(d-1)})"
    def yes(s, d=2):
        q = R.random()
        if d and q < .25: return f"({s.yes(d-1)} {R.choice(['and', 'or'])} {s.yes(d-1)})"
        if d and q < .32: return f"not ({s.yes(d-1)})"
        r = R.choice(s.rows)
        if q < .45: return f"{r}.s is {R.choice(['', 'not '])}{R.choice(['S.one', 'S.two', 'S.three', 'S.four', 'st'])}"
        if q < .52: return f"{r}.on"
        if q < .56: return f"{r}.c is {R.choice(['', 'not '])}none"
        return f"{s.num(1)} {R.choice(['<', '<=', '>', '>=', 'is', 'is not'])} {s.num(1)}"
    def fields(s):
        o = {"a": s.num(), "b": s.num(), "c": R.choice([s.num(), "none", f"{R.choice(s.rows)}.c"]), "s": R.choice(["S.one", "S.two", "S.three", "S.four", "st"]), "on": R.choice(["true", "false", "flag", f"({s.yes(1)})"]), "note": R.choice(["word", '"abc"', '"abcde"', f"{R.choice(s.rows)}.note"])}
        return ", ".join(f"{k}: {o[k]}" for k in R.sample(sorted(o), R.choice([1, 1, 1, 2, 2, 3, 6])))
    def block(s, d, ind="  "):
        o, rows, ints = [], len(s.rows), len(s.ints)
        for _ in range(R.randint(1, 3) if d else R.randint(1, 2)):
            q = R.random(); s.k += 1; v = f"v{s.k}"
            if q < .3: o.append(f"require {s.yes()} else fail 409")
            elif q < .38: o.append(f"let {v} = {s.num()}"); s.ints.append(v)
            elif q < .5: o.append(f"let {v} = find T({R.choice(['id', 'id2'])}) else fail 404"); s.rows.append(v)
            elif q < .55: o.append(f"let {v} = find T where .a < {s.num(1)} else fail 404"); s.rows.append(v)
            elif q < .83: o.append(f"let {v} = update {R.choice(s.rows)} {{ {s.fields()} }}"); s.rows.append(v)
            elif q < .87: o.append(f"let {v} = insert T {{ {s.fields()} }}"); s.rows.append(v)
            elif d: o += [f"if {s.yes()} {{"] + s.block(d - 1, ind + "  ") + ["} else {"] + s.block(d - 1, ind + "  ") + ["}"]
        del s.rows[rows:], s.ints[ints:]
        return o
    def make(s, i):
        b = s.block(2); s.k += 1; b.append(f"let v{s.k} = update t {{ {s.fields()} }}")
        return f"post /r{i} (id: Id<T>, id2: Id<T>, x: Int(-20..20), y: Int(-60..60), st: S, flag: Bool, word: Text(0..6)) {{\nlet t = find T(id) else fail 404\n" + "\n".join(b) + "\n}\n"
good, tried, other, slow = [], 0, 0, 0
while len(good) < MANY and tried < MANY * 40:
    tried += 1; e = Gen().make(len(good)); l = e.split("\n"); was = time.time()
    for _ in range(12):
        d = check(TOP + "\n".join(l)); slow = max(slow, time.time() - was); was = time.time()
        if not d: good.append("\n".join(l)); break
        if not all(x["code"].startswith("K90") for x in d): other += 1; break
        m = re.search(r"before it: `(.*)`$", d[0]["fix"]); i = d[0]["line"] - TOP.count("\n") - 1
        if not m or i < 0: break
        l.insert(i, m[1])
ok(f"enough random programs (seed {seed})", len(good) >= MANY * .9, (len(good), tried, other))
build("rand", TOP + "\n".join(good)); ok("random app starts", start("rand", "rand.data"), open(f"{W}/log").read()); t = person("z")[1]
ids = [req("POST", "/new", {}, t)[1]["id"] for _ in range(8)]
RANK = {"one": 0, "two": 1, "three": 2, "four": 2}; saves = 0; before = {r["id"]: r for r in req("GET", "/all", None, t)[1]}; worked = set()
def fine(r): return r["a"] <= r["b"] and r["a"] * 2 + r["b"] >= -30 and (r["c"] is None or r["c"] <= r["b"] + 5) and (not r["on"] or r["a"] > -20) and (len(r["note"]) <= 3 or r["s"] != "one")
for j in range(int(os.environ.get("CALLS", 60)) * len(good)):
    i = j % len(good); a, b = R.choice(ids), R.choice(ids); a, b = (a, a) if R.random() < .3 else (a, b)
    v = {"id": a, "id2": b, "x": R.choice([-20, 20, 0, R.randint(-20, 20)]), "y": R.choice([-60, 60, 0, R.randint(-20, 30)]), "st": R.choice(list(RANK)), "flag": R.random() < .5, "word": R.choice(["", "abc", "abcd"])}
    s, r = req("POST", f"/r{i}", v, t); ok(f"the database never had to step in (seed {seed})", BROKE not in str(r) and s != 500, (s, r, v, good[i]))
    if s != 200: continue
    saves += 1; worked.add(i); now = {r["id"]: r for r in req("GET", "/all", None, t)[1]}
    for k, r in now.items():
        o = before.get(k); ok(f"promises hold (seed {seed})", fine(r) and (o is None or RANK[o["s"]] <= RANK[r["s"]] and (o["s"] == r["s"] or RANK[o["s"]] < RANK[r["s"]]) and not (o["on"] and o["s"] == "four" and o != r)), (o, r, v, good[i]))
    before = now
    if j % 40 == 0: ids = ids[1:] + [req("POST", "/new", {}, t)[1]["id"]]; before = {r["id"]: r for r in req("GET", "/all", None, t)[1]}
stop()
import shutil; shutil.rmtree(W, ignore_errors=True)
print(f"{len(good)} random programs accepted, {len(worked)} of them saved something, {saves} saves, no promise broken (seed {seed}, slowest check {slow:.2f} s)")
