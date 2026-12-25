"""Calls every endpoint of tests/everything.kv, to check that all generated SQL is valid."""
import http.client, json, uuid
def req(m, p, b=None, t=None):
    c = http.client.HTTPConnection("127.0.0.1", 8099, timeout=20); h = {"Content-Type": "application/json"}
    if t: h["Authorization"] = "Bearer " + t
    c.request(m, "/api" + p, json.dumps(b) if b is not None else None, h); r = c.getresponse(); return r.status, json.loads(r.read())
e = uuid.uuid4().hex[:8] + "@ex.com"; bad = 0
def want(st, *a):
    global bad
    s, r = req(*a)
    if s != st: bad += 1; print("WRONG", a[:3], s, r)
    return r
want(200, "POST", "/auth/signup", {"email": e, "password": "zebra crossing", "nick": "zz", "tone": "self_", "code": "abc", "born": "1990-01-01T00:00:00Z"})
t = want(200, "POST", "/auth/login", {"email": e, "password": "zebra crossing"})["token"]
i = want(200, "POST", "/items", {"tone": "type", "due": "2030-01-01T00:00:00+05:30", "mail": "a@b.co"}, t)
assert i["note"] == "ABC" and i["score"] == 1 and i["tone"] == "self_" and i["due"] is None, i
j = want(200, "POST", "/items", {"parent": i["id"]}, t)
r = want(200, "GET", f"/items/{j['id']}/self_/0", None, t); assert r["n"] == 2 * 1 + 2 % 3 - 1 and r["boss"]["nick"] == "zz" and "code" not in r["boss"], r
want(404, "GET", f"/items/{uuid.uuid4()}/self_/0", None, t); want(422, "GET", f"/items/{j['id']}/nope/0", None, t)
want(200, "GET", "/open"); want(200, "GET", "/open?tone=self_&since=2020-01-01T00:00:00Z&all_of=false")
want(200, "POST", "/guest", {"name": "g", "mail": "g@g.co"}); want(404, "POST", "/guest", {"name": "g", "mail": "g@g.co", "item": i["id"]})
want(200, "PUT", "/me", {"code": "abc", "nick": "yy"}, t); want(403, "PUT", "/me", {"code": "bad"}, t)
want(409, "DELETE", "/me", None, t)
d = want(200, "POST", "/days", {"on": "2031-02-03"}, t); assert d["on"] == "2031-02-03", d
assert [x["id"] for x in want(200, "GET", "/days/2031-02-03", None, t)] == [d["id"]]
o = want(200, "POST", "/auth/signup", {"email": "o" + e, "password": "zebra crossing", "nick": "oo", "tone": "self_", "code": "abc"})["id"]
me = want(200, "GET", f"/items/{i['id']}/self_/0", None, t)["boss"]["id"]
want(200, "POST", "/tag", {"who": me}, t); want(404, "POST", "/tag", {"who": o}, t)
a1, a2 = [want(200, "GET", f"/paged?n={k}", None, t)[0]["id"] for k in (1, 2)]; assert a1 != a2 and want(200, "GET", "/paged?n=50", None, t) == []
for x in ("2031-02-03T00:00:00Z", "2031-2-3", "2031-02-30", "+2031-02-03", " 2031-02-03", 5): want(422, "POST", "/days", {"on": x}, t)
print("every endpoint answered correctly" if not bad else f"{bad} wrong"); raise SystemExit(bad)
