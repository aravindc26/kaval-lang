"""Breaks good programs at random. The compiler must never crash, and whatever it accepts must build."""
import random, re, subprocess, sys, os, tempfile
K, N = sys.argv[1], int(sys.argv[2])
random.seed(7); src = [open(f).read() for f in ("examples/portal.kv", "tests/everything.kv", "tests/live.kv", "tests/promises.kv")]
tok = [re.findall(r'"(?:\\.|[^"\\])*"|//.*|\w+|\s+|[^\w\s]', s) for s in src]
crash, passed = 0, []
f = tempfile.mktemp(suffix=".kv")
for i in range(N):
    t = list(random.choice(tok))
    for _ in range(random.choice([1, 1, 1, 2, 4])):
        a, b = random.randrange(len(t)), random.randrange(len(t))
        k = random.randrange(4)
        if k == 0: del t[a]
        elif k == 1: t[a] = t[b]
        elif k == 2: t.insert(a, t[b])
        else: t[a], t[b] = t[b], t[a]
    s = "".join(t); open(f, "w").write(s)
    r = subprocess.run([K, "check", f], capture_output=True, text=True, timeout=10)
    if r.returncode not in (0, 1): crash += 1; print("CRASH", r.stderr[-300:]); open(f"/tmp/crash{crash}.kv", "w").write(s)
    if r.returncode == 0 and s not in src: passed.append(s)
for s in ["(" * 100000, "fn f() -> Int { return " + "-" * 50000, "app \"" , "table A {" * 9999, "a.b" * 9999, "get /" + ":" * 999, "style A {" * 9999, "component A () { " + "box { " * 9999, "component A () { state x = " + "[" * 99999]:
    open(f, "w").write(s); r = subprocess.run([K, "check", f], capture_output=True, text=True)
    if r.returncode != 1: crash += 1; print("CRASH on", s[:20])
random.shuffle(passed); wrong = 0; pick = passed[:int(sys.argv[3])]
for s in pick:
    open(f, "w").write(s); r = subprocess.run([K, "build", "--quick", f, "-o", f + ".app"], capture_output=True, text=True)
    if r.returncode: wrong += 1; open(f"/tmp/wrong{wrong}.kv", "w").write(s); print("DOES NOT BUILD", open("kaval-problem.log").read()[:700])
print(f"{N} broken programs, {crash} crashes. {len(passed)} still passed the checks, {len(pick)} of those were built, {wrong} failed")
sys.exit(crash + wrong > 0)
