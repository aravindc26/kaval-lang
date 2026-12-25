"""Email checks, password reset, two-step login and lock-out, against a running tests/mail.kv. Reads the real emails through a small mail server."""
import base64, hashlib, hmac, http.client, json, re, socketserver, struct, sys, threading, time, uuid, quopri
from urllib.parse import urlencode
bad = n = 0; BOX = []
class Mail(socketserver.StreamRequestHandler):
    def handle(s):
        say = lambda x: s.wfile.write((x + "\r\n").encode()); say("220 hi"); to = ""
        for l in s.rfile:
            l = l.decode().strip(); u = l.upper()
            if u.startswith("EHLO"): say("250 hi")
            elif u.startswith("RCPT"): to = l; say("250 ok")
            elif u == "DATA":
                say("354 go"); b = []
                for x in s.rfile:
                    if x.strip() == b".": break
                    b.append(x)
                BOX.append((to, quopri.decodestring(b"".join(b)).decode())); say("250 ok")
            elif u == "QUIT": say("221 bye"); return
            else: say("250 ok")
socketserver.ThreadingTCPServer.allow_reuse_address = True
srv = socketserver.ThreadingTCPServer(("127.0.0.1", 2525), Mail); srv.daemon_threads = True; threading.Thread(target=srv.serve_forever, daemon=True).start()
def raw(m, p, b=None, h=None, frm="127.0.0.1"):
    c = http.client.HTTPConnection("127.0.0.1", 8099, timeout=30, source_address=(frm, 0)); c.request(m, p, b, h or {}); r = c.getresponse(); t = r.read().decode(); raw.h = {k.lower(): v for k, v in r.getheaders()}; return r.status, t
def q(p, b=None, t=None, frm="127.0.0.1", m="POST"):
    s, x = raw(m, "/api" + p, json.dumps(b or {}) if m == "POST" else None, {"Content-Type": "application/json", **({"Authorization": "Bearer " + t} if t else {})}, frm); return s, json.loads(x)
def ok(name, c, i=""):
    global bad, n; n += 1; bad += not c; print(("  held  " if c else "BROKEN  ") + name + ("" if c else f"   {str(i)[:300]}"))
def mail(to, k=1):
    for _ in range(60):
        m = [x for x in BOX if to in x[0]]
        if len(m) >= k: return m[-1][1]
        time.sleep(.05)
    return ""
link = lambda t: (re.search(r"t=([0-9a-f]{64})", t) or [0, ""])[1]
PW, e = "correct horse 42", f"ann{uuid.uuid4().hex[:6]}@ex.com"; L = lambda pw=PW, em=e, frm="127.0.0.1", **k: q("/auth/login", {"email": em, "password": pw, **k}, frm=frm)
print("Email checks")
s, r = q("/auth/signup", {"email": e, "password": PW, "name": "Ann"}); ok("signup works and gives no id away", s == 200 and r == {"ok": True}, r); m1 = mail(e); ok("a link is emailed to a real address of this site", "http://localhost:8099/_confirm?t=" in m1, m1)
ok("can't log in before confirming", L()[0] == 403); t1 = link(m1)
ok("link alone is not enough, the password is needed", q("/auth/confirm", {"token": t1, "password": "someone else's"})[0] == 401); ok("wrong link refused", q("/auth/confirm", {"token": "0" * 64, "password": PW})[0] == 404)
s, x = raw("GET", "/_confirm?t=" + t1); ok("the link opens a page", s == 200 and "Confirm your email" in x and t1 in x); ok("broken link gives nothing away", raw("GET", "/_confirm?t=%3Cscript%3E")[0] == 404)
ok("confirming works", q("/auth/confirm", {"token": t1, "password": PW})[0] == 200 and L()[0] == 200); ok("a link works once", q("/auth/confirm", {"token": t1, "password": PW})[0] == 404)
s, r2 = q("/auth/signup", {"email": e, "password": "other password 1", "name": "X"}); ok("signup never reveals who has an account", s == 200 and r2 == r, r2); ok("the owner is told by email instead", "already have an account" in mail(e, 2)); ok("and nothing about the account changed", L()[0] == 200)
v = f"vic{uuid.uuid4().hex[:6]}@ex.com"; q("/auth/signup", {"email": v, "password": "attacker pass 9", "name": "A"}); old = link(mail(v)); q("/auth/signup", {"email": v, "password": PW, "name": "Vic"}); new = link(mail(v, 2))
ok("someone else's unfinished signup can't take your address", q("/auth/confirm", {"token": old, "password": "attacker pass 9"})[0] == 404 and q("/auth/confirm", {"token": new, "password": PW})[0] == 200 and L("attacker pass 9", v)[0] == 401 and L(PW, v)[0] == 200)
print("Forgotten password")
tok = L()[1]["token"]; k = len(BOX); a, b = q("/auth/forgot", {"email": e}), q("/auth/forgot", {"email": "nobody@ex.com"}); ok("same answer for known and unknown addresses", a == b, (a, b)); t = link(mail(e, 3)); ok("only the known one gets an email", t and not any("nobody" in x[0] for x in BOX))
ok("weak new password refused, link still usable", q("/auth/reset", {"token": t, "password": "short"})[0] == 422); N = "a brand new pass 5"; ok("reset works once", q("/auth/reset", {"token": t, "password": N})[0] == 200 and q("/auth/reset", {"token": t, "password": N})[0] == 404)
ok("old password and old logins stop working", L()[0] == 401 and L(N)[0] == 200 and q("/me", t=tok, m="GET")[0] == 401); ok("a confirm link can't be used to reset", q("/auth/reset", {"token": new, "password": N})[0] == 404)
c0 = len([x for x in BOX if e in x[0]]); [q("/auth/forgot", {"email": e}) for _ in range(15)]; time.sleep(1); c1 = len([x for x in BOX if e in x[0]]); ok(f"nobody can flood an inbox ({c1 - c0} of 15 sent)", c1 - c0 <= 5)
print("Two-step login")
def code(sec, d=0): key = base64.b32decode(sec); h = hmac.new(key, struct.pack(">q", int(time.time()) // 30 + d), hashlib.sha1).digest(); o = h[19] & 15; return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10**6)
tok = L(N)[1]["token"]; s, r = q("/auth/two-step-start", t=tok); sec = r["secret"]; ok("starting gives a secret", s == 200 and r["link"].startswith("otpauth://totp/mailer?secret="), r); ok("not on until a code is typed", L(N)[0] == 200)
ok("wrong code refused", q("/auth/two-step-on", {"code": "000000"}, tok)[0] == 401); s, r = q("/auth/two-step-on", {"code": code(sec, -1)}, tok); rec = r.get("recovery", []); ok("turning on gives 8 recovery codes", s == 200 and len(set(rec)) == 8, r)
s, r = L(N); ok("password alone is no longer enough", s == 401 and "authenticator" in r["error"], r); g = code(sec); ok("password and code work", L(N, code=g)[0] == 200); ok("a code works once", L(N, code=g)[0] == 401)
ok("the code step doesn't reveal a right password by itself", L("wrong password 1", code=code(sec, 1))[1]["error"] == "Wrong email or password"); ok("a recovery code works once", L(N, code=rec[0])[0] == 200 and L(N, code=rec[0])[0] == 401)
ok("a stolen login can't replace or remove it", q("/auth/two-step-start", t=tok)[0] == 409 and q("/auth/two-step-off", {"password": "x", "code": rec[1]}, tok)[0] == 401); ok("the owner can turn it off", q("/auth/two-step-off", {"password": N, "code": rec[1]}, tok)[0] == 200 and L(N)[0] == 200)
print("Lock-out")
o = [L(f"guess {i}", frm="127.0.0.9")[0] for i in range(40)]; ok("guessing gets stopped", o.count(429) >= 35 and o.count(401) <= 5, o); ok("the owner can still log in from elsewhere", L(N)[0] == 200 and L(N, frm="127.0.0.3")[0] == 200)
o = [L(f"guess {i}", frm=f"127.0.1.{i}")[0] for i in range(1, 160)]; ok("guessing from 159 places gets stopped too", o.count(401) <= 100 and o[-1] == 429, (o.count(401), o[-1])); ok("the owner's usual place still works", L(N)[0] == 200); ok("the app owner gets one alert", "from many places" in mail("owner@ex.com") and len([x for x in BOX if "owner@" in x[0]]) == 1)
print("Logs")
time.sleep(.2); log = open(sys.argv[1]).read(); ok("no secrets, links or addresses in the logs", not any(x in log for x in (PW, N, e, v, sec, t, t1, *rec)))
print(f"\n{n - bad} of {n} held"); sys.exit(bad > 0)
