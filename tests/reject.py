"""Every program here has a security hole. The compiler must refuse each one, with the right code."""
import json, subprocess, sys, tempfile, os
K = sys.argv[1]
HEAD = 'app "t"\nrate 60 per minute\ntimeout 10 seconds\n'
AUTH = 'auth User { signup(name) session 1 hour login_attempts 5 per 15 minutes password_min 12 }\n'
USER = 'enum Role { member, admin }\ntable User { email: Email unique\n password: Password\n name: Text(1..80)\n role: Role = Role.member\n allow read if id is caller\n allow update(name) if id is caller\n %s }\n'
NOTE = 'table Note { owner: User = caller\n title: Text(1..80)\n n: Int(0..9) = 0\n pin: Secret<Text(4..9)>?\n parent: Note?\n %s }\n'
OWN = 'allow read if owner is caller\n allow create if owner is caller\n allow update(title, n, pin) if owner is caller\n allow delete if owner is caller'
def app(body="", rules=OWN, user="", auth=AUTH, head=HEAD): return head + auth + USER % user + NOTE % rules + body
N = 'get /n/:id (id: Id<Note>) -> Note { %s }'
F = 'let n = find Note(id) else fail 404\n '
P = 'post /n/:id (id: Id<Note>, t: Text(1..80)) { %s }'
L = 'public page /login { title "Log in"\n form login }\n'
E1 = 'post /e (s: Secret<Text(1..9)>) { return ok }\n'
bad = [
 # name, expected code, program
 ("table with no read rule", "K101", app(N % "return find Note(id) else fail 404", rules="allow create if owner is caller")),
 ("table with no delete rule", "K101", app(P % (F+"delete n"), rules="allow read if owner is caller")),
 ("changing a field no rule opens", "K101", app(P % (F+"update n { title: t }"), rules="allow read if owner is caller\n allow update(n) if owner is caller")),
 ("public endpoint reading private table", "K101", app("public "+N % "return find Note(id) else fail 404")),
 ("public endpoint counting private table", "K101", app("public get /c -> Note { let c = count Note\n fail 400 }")),
 ("rule with no condition", "K102", app(rules="allow read")),
 ("rule that is always true", "K102", app(rules="allow read if true")),
 ("rule that never checks the caller", "K102", app(rules='allow read if title is "x"')),
 ("or-branch that lets anyone in", "K102", app(rules="allow read if owner is caller or n is 0")),
 ("rule using is not", "K102", app(rules="allow read if owner is not caller")),
 ("negated owner check", "K102", app(rules="allow read if not owner is caller")),
 ("caller compared with itself", "K102", app(rules="allow read if caller is caller")),
 ("exists that ignores the caller", "K102", app(rules="allow read if exists Note where .title is title")),
 ("caller in a public rule", "K103", app(rules="allow read for everyone if owner is caller")),
 ("caller in a public endpoint", "K103", app("public get /me -> Id<User> { return caller }")),
 ("pick your own role at signup", "K104", app("get /a { require caller.role is Role.admin else fail 403 }", auth=AUTH.replace("(name)", "(name, role)"))),
 ("change your own role", "K104", app("get /a { require caller.role is Role.admin else fail 403 }", user="allow update(role) if id is caller")),
 ("own role via loaded user", "K104", app("get /a { let me = find User(caller) else fail 404\n let r = me.role\n require r is Role.admin else fail 403 }", user="allow update(role) if id is caller")),
 ("own name as admin check in a rule", "K104", app(rules='allow read if caller.name is "boss"')),
 ("update rule without a field list", "K105", app(rules="allow update if owner is caller")),
 ("moving ownership", "K105", app(rules="allow update(owner) if owner is caller")),
 ("forging the owner", "K106", app("post /n (u: Id<User>) { insert Note { owner: u, title: \"x\" } }")),
 ("unverified email grants access", "K107", app(rules='allow read if caller.email is "boss@x.com"')),
 ("creating accounts by hand", "K108", app('post /u { insert User { email: "a@b.co", name: "x" } }')),
 ("search reaching into other tables", "K109", app("get /n (e: Text(1..80)) -> [Note] { return all Note where .owner.name is e limit 5 }")),
 ("reading a field through an id", "K109", app(N.replace("-> Note","-> Text") % (F+"return n.owner.email"))),
 ("returning a secret", "K201", app(N.replace("-> Note","-> Text") % (F+"return n.pin"))),
 ("returning an unwrapped secret", "K201", app(N.replace("-> Note","-> Text") % (F+"let p = n.pin else fail 404\n return p"))),
 ("comparing a secret directly", "K201", app(P % (F+"let p = n.pin else fail 404\n require p is t else fail 403"))),
 ("searching by secret", "K201", app("get /n (t: Text(1..9)) -> [Note] { return all Note where .pin is t limit 5 }")),
 ("sorting by secret", "K201", app("get /n -> [Note] { return all Note order by pin limit 5 }")),
 ("joining a secret into text", "K201", app(P % (F+"let p = n.pin else fail 404\n let x = p + t"))),
 ("secret in a response shape", "K201", app("shape S { pin: Secret<Text(1..9)> }")),
 ("logging a secret", "K201", app(P % (F+'let p = n.pin else fail 404\n log "x", p'))),
 ("hiding a secret inside a function", "K201", app("fn f(p: Secret<Text(1..9)>) -> Text { return p }")),
 ("reading a password", "K201", app("get /p -> Text { let me = find User(caller) else fail 404\n return me.password }")),
 ("secret in a URL", "K202", app("get /s (pin: Secret<Text(1..9)>) { return ok }")),
 ("password in another table", "K203", app("table X { p: Password }")),
 ("password as endpoint input", "K203", app("post /p (p: Password) { return ok }")),
 ("text input with no limit", "K301", app("post /p (t: Text) { return ok }")),
 ("number input with no range", "K301", app("post /p (n: Int) { return ok }")),
 ("money input with no range", "K301", app("post /p (n: Money) { return ok }")),
 ("column with no limit", "K301", app("table X { t: Text }")),
 ("list with no limit", "K302", app("get /n -> [Note] { return all Note }")),
 ("huge list limit", "K302", app("get /n -> [Note] { return all Note limit 99999 }")),
 ("limit picked freely by the client", "K302", app("get /n (l: Int(1..100000)) -> [Note] { return all Note limit l }")),
 ("endless recursion", "K303", app("fn f(a: Int) -> Int { return f(a) }")),
 ("exists check that every login passes", "K102", app(rules="allow read if exists User where .id is caller")),
 ("role checked through exists", "K104", app(rules="allow read if owner is caller and exists User where .id is caller and .role is Role.admin", user="allow update(role) if id is caller")),
 ("email check hidden in a variable", "K107", app('get /a { let e = caller.email\n let yes = e is "boss@x.com"\n require yes else fail 403 }')),
 ("name check hidden in a variable", "K104", app('get /a { let n = caller.name\n require n is "boss" else fail 403 }')),
 ("role check inside a function", "K104", app("fn boss(u: User) -> Bool { return u.role is Role.admin }", user="allow update(role) if id is caller")),
 ("hiding a table link in a new row", "K101", app("table Pub { note: Note\n allow create for everyone }\npublic post /p (n: Id<Note>) { insert Pub { note: n } }")),
 ("ignoring a missing row", "K401", app(N % "return find Note(id)")),
 ("using a maybe-missing row", "K401", app(N.replace("-> Note","-> Text") % "let n = find Note(id)\n return n.title")),
 ("get that changes data", "K501", app(N % (F+'return update n { title: "x" }'))),
 ("get that deletes data", "K501", app(N % (F+"delete n\n return n"))),
 ("logging an email", "K601", app('get /l { let me = find User(caller) else fail 404\n log "x", me.email }')),
 ("logging a whole row", "K601", app(P % (F+'log "x", n'))),
 ("no session expiry", "K006", app(auth=AUTH.replace("session 1 hour",""))),
 ("no login attempt limit", "K006", app(auth=AUTH.replace("login_attempts 5 per 15 minutes",""))),
 ("no request limit", "K006", app(head=HEAD.replace("rate 60 per minute\n",""))),
 ("short passwords", "K006", app(auth=AUTH.replace("password_min 12","password_min 4"))),
 ("user data in an error message", "K001", app(P % "fail 400 t")),
 ("user data as the log message", "K001", app(P % "log t")),
 ("raw SQL", "K001", app(P % 'sql "select 1"')),
 ("calling an unknown function", "K003", app(P % 'let x = http(t)')),
 ("mixing up ids", "K002", app("post /x (u: Id<User>) { let n = find Note(u) else fail 404 }")),
 ("any login may change rows anywhere", "K110", app(rules="allow read if owner is caller\n allow update(n) for any login")),
 ("everyone may delete rows anywhere", "K110", app(rules="allow delete for everyone")),
 ("letting yourself into a group", "K110", app("table Club { name: Text(1..9)\n allow read if exists Seat where .club is id and .who is caller }\ntable Seat { club: Club who: User = caller\n allow create if who is caller }")),
 ("using a rule outside its one endpoint", "K101", app("post /a (id: Id<Note>) { let n = find Note(id) else fail 404\n update n { n: 1 } }\npost /b (id: Id<Note>) { let n = find Note(id) else fail 404\n update n { n: 2 } }", rules="allow read if owner is caller\n allow update(n) for any login only in post /a")),
 ("rule for an endpoint that doesn't exist", "K003", app(rules="allow read if owner is caller only in get /nope")),
 ("guessing a secret without a limit", "K304", app(P % (F+"let p = n.pin else fail 404\n require matches(p, t) else fail 403"))),
 ("guessing hidden in a function", "K304", app("fn same(p: Secret<Text(4..9)>, t: Text) -> Bool { return matches(p, t) }\n" + P % (F+"let p = n.pin else fail 404\n require same(p, t) else fail 403"))),
 ("name check hidden behind two variables and a function", "K104", app('fn low(t: Text) -> Text { return lower(t) }\nget /a { let me = find User(caller) else fail 404\n let a = me.name\n let b = low(a) + "x"\n require b is "bossx" else fail 403 }')),
 ("name check hidden in a shape", "K104", app('shape S { n: Text }\nget /a { let s = S { n: caller.name }\n require s.n is "boss" else fail 403 }')),
 ("name check through a yes/no variable", "K104", app('get /a { let yes = caller.name is "boss"\n require yes else fail 403 }')),
 ("promoting yourself inside a group", "K104", app("enum Seatkind { guest, chief }\ntable Club { boss: User = caller name: Text(1..9)\n allow read if boss is caller\n allow update(name) if exists Seat where .club is id and .who is caller and .kind is Seatkind.chief }\ntable Seat { club: Club who: User kind: Seatkind = Seatkind.guest\n allow create if club.boss is caller\n allow update(kind) if who is caller }")),
 ("adding someone you could never see", "K112", app("table Tag { who: User\n allow create for any login }\npost /t (u: Id<User>) { insert Tag { who: u } }")),
 ("page number with no limit", "K302", app("get /n (p: Int(1..9999999)) -> [Note] { return all Note limit 5 page p }")),
 ("email links that never expire", "K006", app(auth=AUTH.replace("password_min 12", 'password_min 12 email_from "a@b.co"'))),
 ("alerts with no sender", "K006", app(head=HEAD + 'alerts_to "a@b.co"\n')),
 ("showing a secret on a page", "K201", app(L + 'page /n/:id (id: Id<Note>) { let n = find Note(id) else fail 404\n title n.title\n text n.pin }')),
 ("secret as a starting value", "K201", app(L + E1 + 'page /n/:id (id: Id<Note>) { let n = find Note(id) else fail 404\n title "x"\n let p = n.pin else fail 404\n form post /e { s from p } }')),
 ("secret in a link", "K202", app(L + 'page /a (t: Text(0..9)?) { title "a" }\npage /n/:id (id: Id<Note>) { let n = find Note(id) else fail 404\n title "x"\n let p = n.pin else fail 404\n link "go" to /a (t: p) }')),
 ("private data on a public page", "K101", app(L + 'public page /p { title "x"\n for n in all Note limit 5 { text n.title } }')),
 ("caller on a public page", "K103", app(L + 'public page /p { title "x"\n text caller.name }')),
 ("private form on a public page", "K103", app(L + E1 + 'public page /p { title "x"\n form post /e }')),
 ("page that changes data", "K501", app(L + 'page /n/:id (id: Id<Note>) { title "x"\n let n = find Note(id) else fail 404\n delete n }')),
 ("list on a page with no limit", "K302", app(L + 'page /p { title "x"\n for n in all Note { text n.title } }')),
 ("link made from user data", "K701", app(L + 'page /n/:id (id: Id<Note>) { let n = find Note(id) else fail 404\n title "x"\n link "go" to n.title }')),
 ("script link", "K701", app(L + 'page /p { title "x"\n link "go" to "javascript:alert(1)" }')),
 ("insecure http link", "K701", app(L + 'page /p { title "x"\n link "go" to "http://x.com" }')),
 ("raw HTML", "K001", app(L + 'page /p { title "x"\n html "<b>x</b>" }')),
 ("pages with no way to log in", "K006", app('page /p { title "x" }')),
 ("link to a page that doesn't exist", "K003", app(L + 'page /p { title "x"\n link "go" to /nope }')),
 ("form for an endpoint that doesn't exist", "K003", app(L + 'page /p { title "x"\n form post /nope }')),
 ("form asking people to type an id", "K002", app(L + 'post /d (note: Id<Note>) { return ok }\npage /p { title "x"\n form post /d }')),
 ("page with no title", "K005", app(L + 'page /p { text "x" }')),
 ("endpoint that forgets to answer", "K005", app(N % "if true { fail 404 }")),
]
good = [("checked email decides once emails are confirmed", app(rules='allow read if caller.email is "boss@x.com"', auth=AUTH.replace("password_min 12", 'password_min 12 email_from "a@b.co" link_expiry 1 hour'))),
        ("limited guessing", app((P % (F+"let p = n.pin else fail 404\n require matches(p, t) else fail 403")).replace(" {", " at most 5 per 1 minute {", 1))),
        ("showing your own name", app(L + 'page /p { title "Hi", caller.name\n let n = caller.name\n text n }')),
        ("rule used in its one endpoint", app("post /a (id: Id<Note>) { let n = find Note(id) else fail 404\n update n { n: 1 } }", rules="allow read if owner is caller\n allow update(n) for any login only in post /a")),
        ("owner adds members", app("table Club { boss: User = caller name: Text(1..9)\n allow read if boss is caller or exists Seat where .club is id and .who is caller }\ntable Seat { club: Club who: User\n allow create if club.boss is caller }")),
        ("plain owner app", app(N % "return find Note(id) else fail 404")),
        ("admin changes roles", app("get /a { require caller.role is Role.admin else fail 403 }", user="allow update(role) if caller.role is Role.admin"))]
def run(src):
    with tempfile.NamedTemporaryFile("w", suffix=".kv", delete=False) as f: f.write(src)
    r = subprocess.run([K, "check", f.name, "--json"], capture_output=True, text=True); os.unlink(f.name)
    return r.returncode, json.loads(r.stdout) if r.stdout.startswith("[") else r.stderr
miss = 0
for name, code, src in bad:
    rc, d = run(src)
    codes = [x["code"] for x in d] if isinstance(d, list) else [d[-200:]]
    ok = rc == 1 and code in codes
    if not ok or "-v" in sys.argv: print("ok  " if ok else "MISS", code, name, codes)
    miss += not ok
for name, src in good:
    rc, d = run(src)
    if rc: miss += 1; print("MISS good program refused:", name, d)
print(f"{len(bad)} insecure programs, {len(good)} safe programs, {miss} wrong")
sys.exit(miss > 0)
