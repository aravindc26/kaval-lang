"""Attacks the pages of a running examples/portal.kv."""
import base64, json, http.client, re, html, os, subprocess, sys, uuid
from urllib.parse import urlencode
bad = n = 0; DB = os.environ["DATABASE_URL"]; tag = uuid.uuid4().hex[:6]; PW = "correct horse 42"
def ok(name, c, info=""):
    global bad, n; n += 1; bad += not c; print(("  held  " if c else "BROKEN  ") + name + ("" if c else f"   {str(info)[:300]}"))
def sql(q): return subprocess.run(["psql", DB, "-Atc", q], capture_output=True, text=True).stdout.strip()
def raw(m, p, body=None, h=None):
    c = http.client.HTTPConnection("127.0.0.1", 8099, timeout=20); c.request(m, p, body, h or {}); r = c.getresponse(); t = r.read().decode(); raw.h = {k.lower(): v for k, v in r.getheaders()}; return r.status, t
SAME = {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}
def note():
    m = re.search(r"__Host-note=([\w-]+)", raw.h.get("set-cookie", "")); return json.loads(base64.urlsafe_b64decode(m[1] + "==")) if m else {"status": 303, "msg": ""}
def post(p, f, ck=None, h=None):
    s, t = raw("POST", p, urlencode(f), {**SAME, **({"Cookie": ck} if ck else {}), **(h or {})})
    return (note()["status"], note()["msg"]) if s == 303 else (s, t)
def get(p, ck=None): return raw("GET", p, None, {"Cookie": ck} if ck else {})
def join(x):
    e = f"{x}{tag}@ex.com"; s, t = post("/_form/signup", {"email": e, "password": PW, "name": x, "_back": "/login"}); assert s == 303, t
    s, t = post("/_form/login", {"email": e, "password": PW, "_back": "/"}); assert s == 303, t
    join.set = raw.h["set-cookie"]; return join.set.split(";")[0]
def form(page, action, ck):
    t = get(page, ck)[1]; f = [x for x in re.findall(r"<form.*?</form>", t, re.S) if f'action="{action}"' in x][0]
    return {k: html.unescape(v) for k, v in re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', f)}
a = join("ann"); c = join("cat"); acts = dict(re.findall(r'form_route\(r, "(/_form/\d+)", rt::Spec \{ name: "form ([^"]+)"', open(sys.argv[1]).read())); F = {v: k for k, v in acts.items()}
X = '"><script>alert(1)</script><img src=x onerror=alert(2)>\'{{7*7}}'
k = form("/teams", F["post /teams"], a); s, t = post(F["post /teams"], {**k, "name": X}, a); assert s == 303, t
T = sql(f"""select id from "kv_Team" where owner=(select id from "kv_User" where email='ann{tag}@ex.com')""")
k = form("/", F["post /invoices"], a); s, t = post(F["post /invoices"], {**k, "team": T, "title": X, "quantity": "2", "price": "49.50", "pin": "topsecret9"}, a)
ok("creating an invoice through the form works", s == 303 and raw.h["location"] == "/", (s, t))
I = sql(f"""select id from "kv_Invoice" where team='{T}'"""); ok("49.50 is stored as 4950", sql(f"""select price from "kv_Invoice" where id='{I}'""") == "4950")
print("Script injection")
pages = [get(p, a)[1] for p in ("/", "/teams", f"/invoice/{I}")]
ok("attack text shows as text on every page", all("<script" not in p and "<img" not in p and "&lt;script&gt;" in p for p in pages))
ok("also inside form boxes and lists", 'value="&quot;&gt;&lt;script' in pages[2] and "&lt;script&gt;" in re.search(r"<select.*?</select>", pages[0], re.S)[0])
get("/", a); ok("browser is told to run no scripts at all", "default-src 'none'" in raw.h["content-security-policy"] and "script" not in raw.h["content-security-policy"] and "form-action 'self'" in raw.h["content-security-policy"] and raw.h["x-frame-options"] == "DENY")
ok("bad links in the address are refused safely", "<script" not in get("/?status=%3Cscript%3E", a)[1] and "<script" not in get("/%3Cscript%3E", a)[1])
print("Forged forms (CSRF)")
g = form("/teams", F["post /teams"], a); cnt = lambda: sql('select count(*) from "kv_Team"'); before = cnt(); P = F["post /teams"]
ok("form sent from another site refused", post(P, {**g, "name": "x"}, a, {"Sec-Fetch-Site": "cross-site"})[0] == 403 and post(P, {**g, "name": "x"}, a, {"Sec-Fetch-Site": "same-site"})[0] == 403)
ok("old browser: wrong or missing origin refused", raw("POST", P, urlencode({**g, "name": "x"}), {"Content-Type": SAME["Content-Type"], "Cookie": a, "Origin": "https://evil.example"})[0] == 403 and raw("POST", P, urlencode({**g, "name": "x"}), {"Content-Type": SAME["Content-Type"], "Cookie": a})[0] == 403)
ok("missing, wrong or someone else's check code refused", {post(P, {"name": "x", "_check": v}, a)[0] for v in ("", "0" * 64, form("/teams", P, c)["_check"])} == {403})
ok("none of them changed anything", cnt() == before)
ok("login from another site refused", post("/_form/login", {"email": f"ann{tag}@ex.com", "password": PW}, None, {"Sec-Fetch-Site": "cross-site"})[0] == 403)
print("Login cookie")
ok("cookie is hidden from scripts, HTTPS only, this site only", all(x in join.set for x in ("__Host-login=", "HttpOnly", "Secure", "SameSite=Lax", "Path=/")) and "Domain" not in join.set)
ok("cookie does not work on the API", raw("GET", "/api/me", None, {"Cookie": a})[0] == 401)
ok("API token in the address does not work", get("/?token=" + a.split("=")[1])[0] in (303, 422))
s, _ = get("/"); ok("logged-out visitor is sent to login", s == 303 and raw.h["location"] == "/login")
print("Other people's data")
ok("stranger can't open the invoice page", get(f"/invoice/{I}", c)[0] == 404 and "4950" not in get("/", c)[1])
d = form("/teams", P, c); e = F["patch /invoices/:id"]
ok("changing the hidden id gets nowhere", post(e, {**d, "id": I, "title": "stolen", "status": "paid"}, c)[0] == 404 and post(F["delete /invoices/:id"], {**d, "id": I}, c)[0] == 404)
ok("extra hidden fields refused", post(P, {**d, "name": "x", "owner": "1"}, c)[0] == 422)
ok("pin is on no page", all("topsecret9" not in p and "pin" not in p.replace('name="pin"', "").replace("Pin to unlock", "") for p in pages[2:]))
ok("bad amounts refused", {post(F["post /invoices"], {**k, "team": T, "title": "x", "quantity": "1", "price": v}, a)[0] for v in ("-5", "0", "1e9", "1.005", "abc", "", "99999999999999999999")} == {422})
s, t = post(F["post /invoices"], {**k, "team": T, "title": "Typed77", "quantity": "5000", "price": "12.50", "pin": "hushhush1"}, a); ck = raw.h["set-cookie"].split(";")[0]; p1 = get("/", a + "; " + ck)[1]
ok("a refused form keeps what was typed and says why", 'value="Typed77"' in p1 and 'value="12.50"' in p1 and "Quantity must be between" in p1, t); ok("but never keeps secrets", "hushhush1" not in p1 and "hushhush1" not in str(note()))
bad_note = base64.urlsafe_b64encode(json.dumps({"good": False, "status": 1, "msg": X, "form": F["post /invoices"][7:], "v": {"title": X}}).encode()).decode().rstrip("="); p2 = get("/", a + "; __Host-note=" + bad_note)[1]; ok("a tampered message can't run scripts", "<script" not in p2 and "&lt;script" in p2)
for i in range(22): post(F["post /invoices"], {**k, "team": T, "title": f"Many{i}", "quantity": "1", "price": "1"}, a)
p3, p4 = get("/", a)[1], get("/?number=2", a)[1]; ok("lists have pages", "Older" in p3 and "Newer" not in p3 and "Newer" in p4 and "Older" not in p4)
print("Fake redirects")
r = []
for u in ("https://evil.example", "//evil.example", "/\\evil.example", "/\t/evil.example", "javascript:alert(1)", "/x\r\nSet-Cookie: a=b"):
    post(P, {**d, "name": "x", "_back": u}, c); r.append(raw.h.get("location"))
ok("after a form, people always stay on this site", set(r) == {"/"}, r)
post("/_form/login", {"email": f"ann{tag}@ex.com", "password": PW, "_back": "//evil.example"}); ok("same after login", raw.h["location"] == "/")
l = form("/teams", "/_form/logout", a); ok("logout ends the session", post("/_form/logout", l, a)[0] == 303 and get("/", a)[0] == 303)
print(f"\n{n - bad} of {n} held"); sys.exit(bad > 0)
