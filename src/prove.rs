//! Promises: rules that must hold for every row, always. This walks every path through every endpoint and
//! shows that no save can break one. If it can't show that, the program is refused. It never guesses "fine":
//! anything it doesn't understand becomes a value that could be anything.
use crate::ast::*;
use crate::check::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const A06: &str = "A06 Insecure Design";

// ---------- whole-number facts ----------
#[derive(Clone, Debug, PartialEq, Default)]
struct Lin { v: BTreeMap<usize, i128>, c: i128 }
impl Lin {
    fn num(c: i128) -> Lin { Lin { v: BTreeMap::new(), c } }
    fn sym(s: usize) -> Lin { Lin { v: BTreeMap::from([(s, 1)]), c: 0 } }
    /// self * a + other * b. `None` when the numbers get too big to follow.
    fn mix(&self, a: i128, o: &Lin, b: i128) -> Option<Lin> {
        let mut v = BTreeMap::new();
        for s in self.v.keys().chain(o.v.keys()) {
            let x = self.v.get(s).unwrap_or(&0).checked_mul(a)?.checked_add(o.v.get(s).unwrap_or(&0).checked_mul(b)?)?;
            if x != 0 { v.insert(*s, x); }
        }
        Some(Lin { v, c: self.c.checked_mul(a)?.checked_add(o.c.checked_mul(b)?)? })
    }
    fn plus(&self, n: i128) -> Lin { Lin { v: self.v.clone(), c: self.c.saturating_add(n) } }
    fn eval(&self, m: &HashMap<usize, i128>) -> Option<i128> { let mut t = self.c; for (s, k) in &self.v { t = t.checked_add(k.checked_mul(*m.get(s)?)?)?; } Some(t) }
    fn key(&self) -> String { format!("{:?}+{}", self.v, self.c) }
}
#[derive(Clone, Debug, PartialEq)]
enum F { T, N, /// <= 0
    Le(Lin), /// = 0
    Eq(Lin), Ne(Lin), And(Vec<F>), Or(Vec<F>) }
fn le(l: Lin) -> F { if l.v.is_empty() { if l.c <= 0 { F::T } else { F::N } } else { F::Le(l) } }
fn eq(l: Lin) -> F { if l.v.is_empty() { if l.c == 0 { F::T } else { F::N } } else { F::Eq(l) } }
fn and(v: Vec<F>) -> F { let mut o = vec![]; for f in v { match f { F::T => {} F::N => return F::N, F::And(x) => o.extend(x), f => o.push(f) } } match o.len() { 0 => F::T, 1 => o.remove(0), _ => F::And(o) } }
fn or(v: Vec<F>) -> F { let mut o = vec![]; for f in v { match f { F::N => {} F::T => return F::T, F::Or(x) => o.extend(x), f => o.push(f) } } match o.len() { 0 => F::N, 1 => o.remove(0), _ => F::Or(o) } }
fn neg(l: &Lin) -> Lin { Lin { v: l.v.iter().map(|(s, k)| (*s, -k)).collect(), c: -l.c } }
fn not(f: &F) -> F {
    match f { F::T => F::N, F::N => F::T, F::Le(l) => F::Le(neg(l).plus(1)), F::Eq(l) => F::Ne(l.clone()), F::Ne(l) => F::Eq(l.clone()),
        F::And(v) => or(v.iter().map(not).collect()), F::Or(v) => and(v.iter().map(not).collect()) }
}
fn syms_of(f: &F, o: &mut BTreeSet<usize>) { match f { F::T | F::N => {} F::Le(l) | F::Eq(l) | F::Ne(l) => o.extend(l.v.keys()), F::And(v) | F::Or(v) => v.iter().for_each(|f| syms_of(f, o)) } }
fn holds(f: &F, m: &HashMap<usize, i128>) -> Option<bool> {
    Some(match f { F::T => true, F::N => false, F::Le(l) => l.eval(m)? <= 0, F::Eq(l) => l.eval(m)? == 0, F::Ne(l) => l.eval(m)? != 0,
        F::And(v) => { for f in v { if !holds(f, m)? { return Some(false); } } true } F::Or(v) => { for f in v { if holds(f, m)? { return Some(true); } } false } })
}

enum Found { Never, Example(HashMap<usize, i128>), Unsure }
type Bounds = (Option<i128>, Option<i128>);
/// Can all of these be true at once? "Never" is only said when it is certain.
fn solve(facts: &[F], range: &dyn Fn(usize) -> Bounds) -> Found {
    fn go(mut todo: Vec<F>, mut lits: Vec<(Lin, bool)>, mut ors: Vec<Vec<F>>, left: &mut usize, range: &dyn Fn(usize) -> Bounds) -> Found {
        while let Some(f) = todo.pop() { match f { F::T => {} F::N => return Found::Never, F::And(v) => todo.extend(v), F::Or(v) => ors.push(v), F::Ne(l) => { let a = l.plus(1); let b = neg(&l).plus(1); ors.push(vec![le(a), le(b)]); } F::Le(l) => lits.push((l, false)), F::Eq(l) => lits.push((l, true)) } }
        if *left == 0 { return Found::Unsure; }
        *left -= 1;
        let mut all: BTreeSet<usize> = lits.iter().flat_map(|l| l.0.v.keys().copied()).collect();
        ors.iter().flatten().for_each(|f| syms_of(f, &mut all));
        let m = match linear(&lits, &all, range) { Found::Never => return Found::Never, Found::Example(m) => Some(m), Found::Unsure => None };
        let pick = match &m { Some(m) => ors.iter().position(|o| !o.iter().any(|f| holds(f, m) == Some(true))), None => if ors.is_empty() { None } else { Some(0) } };
        let Some(i) = pick else { return m.map_or(Found::Unsure, Found::Example) };
        let alts = ors.remove(i);
        let mut unsure = false;
        for a in alts { match go(vec![a], lits.clone(), ors.clone(), left, range) { Found::Never => {} Found::Unsure => unsure = true, e => return e } }
        if unsure { Found::Unsure } else { Found::Never }
    }
    go(facts.to_vec(), vec![], vec![], &mut 1500, range)
}
fn gcd(a: i128, b: i128) -> i128 { if b == 0 { a.abs() } else { gcd(b, a % b) } }
/// Fourier-Motzkin elimination, tightened for whole numbers.
fn linear(lits: &[(Lin, bool)], all: &BTreeSet<usize>, range: &dyn Fn(usize) -> Bounds) -> Found {
    enum Step { Is(usize, Lin), Between(usize, Vec<Lin>) }
    let tidy = |mut l: Lin| -> Option<Lin> { let g = l.v.values().fold(0, |g, k| gcd(g, *k)); if g > 1 { l.v.values_mut().for_each(|k| *k /= g); l.c = -((-l.c).div_euclid(g)); } Some(l) };
    let (mut les, mut eqs): (Vec<Lin>, Vec<Lin>) = (vec![], vec![]);
    for (l, e) in lits { if *e { eqs.push(l.clone()) } else { les.push(l.clone()) } }
    for s in all { let (a, b) = range(*s); if let Some(a) = a { les.push(Lin { v: BTreeMap::from([(*s, -1)]), c: a }); } if let Some(b) = b { les.push(Lin { v: BTreeMap::from([(*s, 1)]), c: -b }); } }
    let mut steps = vec![];
    while let Some(mut e) = eqs.pop() {
        if e.v.is_empty() { if e.c != 0 { return Found::Never; } continue; }
        let g = e.v.values().fold(0, |g, k| gcd(g, *k));
        if e.c % g != 0 { return Found::Never; }
        e.v.values_mut().for_each(|k| *k /= g);
        e.c /= g;
        let Some((s, k)) = e.v.iter().find(|x| x.1.abs() == 1).map(|(s, k)| (*s, *k)) else { les.push(neg(&e)); les.push(e); continue };
        // s = the rest
        let mut r = e.clone();
        r.v.remove(&s);
        let r = if k == 1 { neg(&r) } else { r };
        for x in eqs.iter_mut().chain(les.iter_mut()) { if let Some(k) = x.v.remove(&s) { let Some(n) = x.mix(1, &r, k) else { return Found::Unsure }; *x = n; } }
        steps.push(Step::Is(s, r));
    }
    loop {
        let mut keep: Vec<Lin> = vec![];
        for l in les { let Some(l) = tidy(l) else { return Found::Unsure }; if l.v.is_empty() { if l.c > 0 { return Found::Never; } continue; }
            // Of two that differ only in the number, keep the stronger.
            match keep.iter_mut().find(|k| k.v == l.v) { Some(k) => k.c = k.c.max(l.c), None => keep.push(l) } }
        les = keep;
        if les.len() > 1500 { return Found::Unsure; }
        let vs: BTreeSet<usize> = les.iter().flat_map(|l| l.v.keys().copied()).collect();
        let Some(s) = vs.into_iter().min_by_key(|s| { let (p, n) = les.iter().fold((0usize, 0usize), |(p, n), l| match l.v.get(s) { Some(k) if *k > 0 => (p + 1, n), Some(_) => (p, n + 1), None => (p, n) }); p * n }) else { break };
        let (with, mut rest): (Vec<Lin>, Vec<Lin>) = les.into_iter().partition(|l| l.v.contains_key(&s));
        for a in with.iter().filter(|l| l.v[&s] > 0) { for b in with.iter().filter(|l| l.v[&s] < 0) {
            let Some(x) = a.mix(-b.v[&s], b, a.v[&s]) else { return Found::Unsure };
            rest.push(x);
        } }
        steps.push(Step::Between(s, with));
        les = rest;
    }
    // Work backwards to an example.
    let mut m: HashMap<usize, i128> = HashMap::new();
    let mut calc = || -> Option<()> {
        for st in steps.iter().rev() { match st {
            Step::Is(s, r) => { for v in r.v.keys() { m.entry(*v).or_insert(0); } let x = r.eval(&m)?; m.insert(*s, x); }
            Step::Between(s, with) => {
                let (mut lo, mut hi): Bounds = (None, None);
                for l in with { let k = l.v[s]; let mut r = l.clone(); r.v.remove(s); for v in r.v.keys() { m.entry(*v).or_insert(0); } let r = r.eval(&m)?;
                    if k > 0 { let x = (-r).div_euclid(k); hi = Some(hi.map_or(x, |h| h.min(x))); } else { let x = -((-r).div_euclid(-k)); lo = Some(lo.map_or(x, |l| l.max(x))); } }
                if let (Some(a), Some(b)) = (lo, hi) { if a > b { return None; } }
                let x = 0.max(lo.unwrap_or(0)).min(hi.unwrap_or(i128::MAX));
                m.insert(*s, x);
            }
        } }
        Some(())
    };
    if calc().is_none() { return Found::Unsure; }
    for s in all { m.entry(*s).or_insert_with(|| { let (a, b) = range(*s); 0.max(a.unwrap_or(0)).min(b.unwrap_or(i128::MAX)) }); }
    let good = lits.iter().all(|(l, e)| l.eval(&m).map_or(false, |x| if *e { x == 0 } else { x <= 0 })) && all.iter().all(|s| { let (a, b) = range(*s); a.map_or(true, |a| m[s] >= a) && b.map_or(true, |b| m[s] <= b) });
    if good { Found::Example(m) } else { Found::Unsure }
}

// ---------- values ----------
#[derive(Clone, Debug)]
struct Row { table: String, seen: u64, f: BTreeMap<String, V> }
#[derive(Clone, Debug)]
enum V { N(Lin), B(F), /// (when is it none, the value otherwise)
    O(F, Box<V>), R(Row), /// not followed
    X }
struct Sym { lo: Option<i128>, hi: Option<i128>, name: String, ty: Ty, /// made up, because this doesn't follow where it comes from
    vague: bool, len: Option<(i64, i64)> }

struct P<'a> {
    c: &'a C, syms: Vec<Sym>, facts: Vec<F>, /// what arithmetic itself guarantees, on every path
    always: Vec<F>, vars: Vec<(String, V, usize)>, uid: usize, texts: Vec<String>, memo: HashMap<String, V>, me: Option<Row>,
    /// When each field of each table was last changed in this request, and what to for which row.
    count: u64, wrote: HashMap<(String, String), u64>, latest: HashMap<(String, String, String), (u64, V)>,
    dot: Vec<Row>, at: String, out: Vec<Diag>, kept: BTreeMap<(String, usize), BTreeSet<String>>,
}
type Saved = (HashMap<(String, String), u64>, HashMap<(String, String, String), (u64, V)>);

impl C {
    /// Checks how promises are written. Whether they are kept is checked once everything else is right.
    pub fn promises(&mut self, t: &Table) {
        for p in &t.promises {
            match &p.k {
                Keep::Always(e) | Keep::Locked(e) => {
                    if matches!(p.k, Keep::Locked(_)) && t.name == self.user { self.d("K903", "", p.pos, "accounts can't be locked like this, because people must be able to change their password", "put the locked fields in their own table"); }
                    if self.promise_form(e) { self.promise_type(&t.name, e); }
                }
                Keep::Goes(f, v) => {
                    let ty = self.field(&t.name, f);
                    match ty { Some(Ty::Enum(n)) => {
                            for x in v { if !self.enums[&n].contains(x) { self.d("K003", "", p.pos, format!("`{n}` has no value `{x}`"), ""); } }
                            if t.name == self.user { self.d("K903", "", p.pos, "the steps of an account field can't be promised, because `kaval user` can set it directly", "put it in its own table"); }
                            if v.len() < 2 { self.d("K903", "", p.pos, "this needs at least two steps", "like `promise status goes draft, paid, shipped`"); }
                        }
                        Some(_) => self.d("K903", "", p.pos, format!("only a field with a fixed list of values can go in steps, and `{f}` is not one"), "make it an enum that is always there"),
                        None => self.d("K003", "", p.pos, format!("`{}` has no field `{f}`", t.name), "") }
                }
            }
        }
    }
    fn promise_type(&mut self, t: &str, e: &Expr) { let ty = self.rule_type(t, e); self.want_bool(&ty, e); }
    /// A promise is about one row. Everything in it must be in that row.
    fn promise_form(&mut self, e: &Expr) -> bool {
        match &e.k {
            E::Int(_) | E::Str(_) | E::Bool(_) | E::None | E::Var(_) => true,
            E::Field(b, _) if matches!(&b.k, E::Var(n) if self.enums.contains_key(n)) => true,
            E::Not(a) | E::Neg(a) => self.promise_form(a),
            E::Bin(Op::Div | Op::Mod, ..) => { self.d("K903", "", e.pos, "a promise can't divide", "multiply the other side instead"); false }
            E::Bin(_, a, b) => { let (a, b) = (self.promise_form(a), self.promise_form(b)); a && b }
            E::Call(n, a) if n == "len" && a.len() == 1 => self.promise_form(&a[0]),
            E::Caller => { self.d("K903", "", e.pos, "a promise must be true for everyone, so it can't use `caller`", "write who may do what with `allow`"); false }
            _ => { self.d("K903", "", e.pos, "a promise can only use fields of its own row and fixed values", "to limit a total over many rows, keep the total in one row and promise something about that"); false }
        }
    }
    /// The same rule for the database. It is a second lock, and it checks the rows that are already there.
    pub fn promise_sql(&self, e: &Expr) -> String {
        match &e.k {
            E::Int(n) => format!("({n})::bigint"), E::Str(s) => format!("'{}'::text", s.replace('\'', "''")), E::Bool(b) => b.to_string(), E::None => "NULL".into(),
            E::Var(f) => format!("\"{f}\""), E::Field(_, v) => format!("'{v}'::text"),
            E::Not(a) => format!("(NOT {})", self.promise_yes(a)), E::Neg(a) => format!("(-{})", self.promise_sql(a)),
            E::Bin(Op::And, a, b) => format!("({} AND {})", self.promise_yes(a), self.promise_yes(b)), E::Bin(Op::Or, a, b) => format!("({} OR {})", self.promise_yes(a), self.promise_yes(b)),
            E::Bin(op, a, b) if matches!(a.k, E::None) || matches!(b.k, E::None) => format!("({} {})", self.promise_sql(if matches!(a.k, E::None) { b } else { a }), if *op == Op::Eq { "IS NULL" } else { "IS NOT NULL" }),
            E::Bin(op, a, b) => { let x = format!("({} {} {})", self.promise_sql(a), match op { Op::Add => "+", Op::Sub => "-", Op::Mul => "*", Op::Eq => "=", Op::Ne => "<>", Op::Lt => "<", Op::Le => "<=", Op::Gt => ">", _ => ">=" }, self.promise_sql(b)); if matches!(op, Op::Add | Op::Sub | Op::Mul) { x } else { format!("COALESCE({x}, false)") } }
            E::Call(_, a) => format!("char_length({})::bigint", self.promise_sql(&a[0])),
            _ => "false".into(),
        }
    }
    fn promise_yes(&self, e: &Expr) -> String { let s = self.promise_sql(e); if matches!(e.k, E::Var(_)) { format!("COALESCE({s}, false)") } else { s } }

    /// Runs last, on a program that is right in every other way.
    pub fn prove(&mut self) {
        if self.tables.values().all(|t| t.promises.is_empty()) { return; }
        let (mut out, mut kept) = (vec![], BTreeMap::new());
        {
            let mut p = P { c: self, syms: vec![], facts: vec![], always: vec![], vars: vec![], uid: 0, texts: vec![], memo: HashMap::new(), me: None, count: 0, wrote: HashMap::new(), latest: HashMap::new(), dot: vec![], at: String::new(), out: vec![], kept: BTreeMap::new() };
            for t in self.tables.values().filter(|t| !t.promises.is_empty()) {
                p.clear();
                p.row(&t.name, "x");
                let f = p.facts.clone();
                if let Found::Never = p.look(&f) { p.out.push(Diag { code: "K903", owasp: "", pos: t.promises[0].pos, msg: format!("no `{}` could ever keep these promises", t.name), help: "two of them, or one and the field limits, exclude each other".into() }); }
            }
            for r in self.p.routes.iter().filter(|r| r.method != "get" && r.method != "page") {
                p.clear();
                p.at = format!("{} {}", r.method, r.path);
                for x in &r.params { let t = self.look_up(&x.ty); let v = p.any(&t, &x.name, false); p.bind(&x.name, v); }
                p.block(&r.body);
            }
            if let Some(a) = self.p.auth.as_ref().filter(|a| a.signup.is_some()) {
                p.clear();
                p.at = "signup".into();
                let t = self.tables[&self.user].clone();
                for f in &t.fields { if ["email", "password"].contains(&f.name.as_str()) || a.signup.iter().flatten().any(|n| *n == f.name) { let v = p.any(&f.ty, &f.name, false); p.bind(&f.name, v); } }
                let fs: Fields = p.vars.iter().map(|v| (v.0.clone(), Expr { k: E::Var(v.0.clone()), pos: a.pos }, a.pos)).collect();
                p.insert(&t.name, &fs, a.pos);
            }
            std::mem::swap(&mut out, &mut p.out);
            std::mem::swap(&mut kept, &mut p.kept);
        }
        self.diags.extend(out);
        self.kept = kept;
    }
    fn look_up(&self, t: &Ty) -> Ty { match t { Ty::Named(n) if self.enums.contains_key(n) => Ty::Enum(n.clone()), Ty::Opt(t) => Ty::Opt(Box::new(self.look_up(t))), t => t.clone() } }
}

impl P<'_> {
    fn clear(&mut self) { self.syms.clear(); self.facts.clear(); self.always.clear(); self.vars.clear(); self.memo.clear(); self.me = None; self.count = 0; self.wrote.clear(); self.latest.clear(); self.dot.clear(); }
    fn bind(&mut self, n: &str, v: V) { self.uid += 1; self.vars.push((n.into(), v, self.uid)); }
    fn sym(&mut self, ty: &Ty, lo: Option<i128>, hi: Option<i128>, name: &str, vague: bool) -> Lin { self.syms.push(Sym { lo, hi, name: name.into(), ty: ty.clone(), vague, len: None }); Lin::sym(self.syms.len() - 1) }
    /// A value we know nothing about except its type.
    fn any(&mut self, t: &Ty, name: &str, vague: bool) -> V {
        let r = |r: &Range| (r.map(|r| r.0 as i128), r.map(|r| r.1 as i128));
        match t {
            Ty::Int(x) | Ty::Money(x) => { let (a, b) = r(x); V::N(self.sym(t, a.or(Some(i64::MIN as i128)), b.or(Some(i64::MAX as i128)), name, vague)) }
            Ty::Enum(e) => { let n = self.c.enums[e].len() as i128; V::N(self.sym(t, Some(0), Some(n - 1), name, vague)) }
            Ty::Bool => V::B(self.yes(name, vague)),
            Ty::Text(x) => { let l = self.sym(t, None, None, name, vague); if let Some(s) = self.syms.last_mut() { s.len = *x; } V::N(l) }
            Ty::Email | Ty::DateTime | Ty::Date | Ty::Id(_) => V::N(self.sym(t, None, None, name, vague)),
            Ty::Opt(i) => { let n = self.sym(&Ty::None, Some(0), Some(1), name, vague); let i = self.any(i, name, vague); V::O(eq(n.plus(-1)), Box::new(i)) }
            Ty::Row(t) => V::R(self.row(t, name)),
            _ => V::X,
        }
    }
    fn yes(&mut self, name: &str, vague: bool) -> F { eq(self.sym(&Ty::Bool, Some(0), Some(1), name, vague).plus(-1)) }
    /// A row that is in the database now. It keeps its promises, because every save before this one did.
    fn row(&mut self, t: &str, name: &str) -> Row {
        let table = self.c.tables[t].clone();
        let mut f = BTreeMap::from([("id".to_string(), self.any(&Ty::Id(t.into()), &format!("{name}.id"), false)), ("created_at".into(), self.any(&Ty::DateTime, &format!("{name}.created_at"), false))]);
        for x in &table.fields { let v = self.any(&x.ty, &format!("{name}.{}", x.name), false); f.insert(x.name.clone(), v); }
        let r = Row { table: t.into(), seen: self.count, f };
        let p = self.promised(&r);
        self.facts.push(p);
        r
    }
    fn promised(&mut self, r: &Row) -> F { let c = self.c; let v = c.tables[&r.table].promises.iter().filter_map(|p| if let Keep::Always(e) = &p.k { Some(self.about(e, r)) } else { None }).collect(); and(v) }
    fn look(&self, f: &[F]) -> Found { solve(f, &|s| (self.syms[s].lo, self.syms[s].hi)) }

    // ---------- a promise, read for one row ----------
    fn about(&mut self, e: &Expr, r: &Row) -> F { match self.of(e, r) { V::B(f) => f, V::O(n, v) => match *v { V::B(f) => and(vec![not(&n), f]), _ => self.yes("?", true) }, _ => self.yes("?", true) } }
    fn of(&mut self, e: &Expr, r: &Row) -> V {
        match &e.k {
            E::Var(f) => r.f.get(f).cloned().unwrap_or(V::X),
            E::Not(a) => { let f = self.about(a, r); V::B(not(&f)) }
            E::Bin(Op::And, a, b) => { let v = vec![self.about(a, r), self.about(b, r)]; V::B(and(v)) }
            E::Bin(Op::Or, a, b) => { let v = vec![self.about(a, r), self.about(b, r)]; V::B(or(v)) }
            E::Neg(a) => { let v = self.of(a, r); self.math(Op::Sub, V::N(Lin::num(0)), v, "?") }
            E::Bin(op, a, b) => {
                let (x, y) = (self.of(a, r), self.of(b, r));
                if matches!(op, Op::Add | Op::Sub | Op::Mul) { return self.math(*op, x, y, "?"); }
                if matches!(a.k, E::None) || matches!(b.k, E::None) { return self.cmp(*op, x, y); }
                // A comparison with something missing is not true, here and in the database.
                let mut gone = vec![];
                let mut open = |v: V| if let V::O(n, v) = v { gone.push(not(&n)); *v } else { v };
                let (x, y) = (open(x), open(y));
                let f = match self.cmp(*op, x, y) { V::B(f) => f, _ => F::N };
                gone.push(f);
                V::B(and(gone))
            }
            E::Call(_, a) => match self.of(&a[0], r) { V::O(n, v) => { let l = self.len(*v); V::O(n, Box::new(l)) } v => self.len(v) },
            _ => self.val(e),
        }
    }

    // ---------- arithmetic and comparing ----------
    fn cmp(&mut self, op: Op, a: V, b: V) -> V {
        let f = match (a, b) {
            (V::O(F::T, _), V::O(n, _)) | (V::O(n, _), V::O(F::T, _)) => n,
            (V::R(r), b) => return self.cmp(op, r.f["id"].clone(), b), (a, V::R(r)) => return self.cmp(op, a, r.f["id"].clone()),
            (V::B(a), V::B(b)) => or(vec![and(vec![a.clone(), b.clone()]), and(vec![not(&a), not(&b)])]),
            (V::N(a), V::N(b)) => match a.mix(1, &b, -1) {
                Some(d) => return V::B(match op { Op::Eq => eq(d), Op::Ne => not(&eq(d)), Op::Lt => le(d.plus(1)), Op::Le => le(d), Op::Gt => le(neg(&d).plus(1)), _ => le(neg(&d)) }),
                None => return V::B(self.yes("?", true)) },
            _ => return V::B(self.yes("?", true)),
        };
        V::B(if op == Op::Ne { not(&f) } else { f })
    }
    fn math(&mut self, op: Op, a: V, b: V, name: &str) -> V {
        let (V::N(a), V::N(b)) = (a, b) else { return V::X };
        let big = Ty::Money(None);
        let all = (Some(i64::MIN as i128), Some(i64::MAX as i128));
        let r = match op {
            Op::Add => a.mix(1, &b, 1), Op::Sub => a.mix(1, &b, -1),
            Op::Mul if b.v.is_empty() => a.mix(b.c, &Lin::default(), 0), Op::Mul if a.v.is_empty() => b.mix(a.c, &Lin::default(), 0),
            Op::Div | Op::Mod if a.v.is_empty() && b.v.is_empty() && b.c != 0 => Some(Lin::num(if op == Op::Div { a.c / b.c } else { a.c % b.c })),
            _ => {
                let (x, y) = if op == Op::Mul && b.key() < a.key() { (b, a) } else { (a, b) };
                let k = format!("{op:?} {} {}", x.key(), y.key());
                if let Some(v) = self.memo.get(&k) { return v.clone(); }
                let known = y.v.is_empty() && y.c > 0 && op != Op::Mul;
                let q = self.sym(&big, all.0, all.1, name, !known);
                if known {
                    // q = x / k, rounded towards zero, and the remainder is what is left
                    let kq = if op == Op::Div { q.mix(y.c, &Lin::default(), 0) } else { let d = self.sym(&big, all.0, all.1, name, false); let kd = d.mix(y.c, &Lin::default(), 0); kd.and_then(|kd| { if let Some(e) = x.mix(1, &kd, -1).and_then(|r| r.mix(1, &q, -1)) { self.always.push(eq(e)); } Some(kd) }) };
                    if let Some(rest) = kq.and_then(|kq| x.mix(1, &kq, -1)) {
                        self.always.push(or(vec![and(vec![le(neg(&x)), le(neg(&rest)), le(rest.plus(1 - y.c))]), and(vec![le(x.plus(1)), le(rest.clone()), le(neg(&rest).plus(1 - y.c))])]));
                    }
                } else if op == Op::Mul {
                    // Same signs give zero or more, different signs zero or less.
                    let (xp, xn, yp, yn) = (le(neg(&x)), le(x.clone()), le(neg(&y)), le(y.clone()));
                    self.always.push(or(vec![not(&xp), not(&yp), le(neg(&q))])); self.always.push(or(vec![not(&xn), not(&yn), le(neg(&q))]));
                    self.always.push(or(vec![not(&xp), not(&yn), le(q.clone())])); self.always.push(or(vec![not(&xn), not(&yp), le(q.clone())]));
                }
                self.memo.insert(k, V::N(q.clone()));
                Some(q)
            }
        };
        r.map_or_else(|| V::N(self.sym(&big, all.0, all.1, name, true)), V::N)
    }
    fn len(&mut self, v: V) -> V {
        let V::N(l) = v else { return V::N(self.sym(&Ty::Int(None), Some(0), Some(i64::MAX as i128), "?", true)) };
        if l.v.is_empty() { return V::N(Lin::num(self.texts.get(l.c as usize).map_or(0, |s| s.chars().count()) as i128)); }
        let k = format!("len {}", l.key());
        if let Some(v) = self.memo.get(&k) { return v.clone(); }
        let (r, name) = match l.v.keys().next().and_then(|s| self.syms.get(*s)) { Some(s) => (s.len, format!("len({})", s.name)), None => (None, "?".into()) };
        let n = V::N(self.sym(&Ty::Int(None), Some(r.map_or(0, |r| r.0 as i128)), Some(r.map_or(i64::MAX as i128, |r| r.1 as i128)), &name, false));
        self.memo.insert(k, n.clone());
        n
    }

    // ---------- the program's own values ----------
    fn truth(&mut self, e: &Expr) -> F { match self.val(e) { V::B(f) => f, _ => self.yes(&say(e), true) } }
    /// Do something that only happens when `when` is true. What it teaches is only true then.
    fn only<T>(&mut self, when: F, f: impl FnOnce(&mut Self) -> T) -> T {
        let n = self.facts.len();
        self.facts.push(when.clone());
        let r = f(self);
        let got = and(self.facts.split_off(n + 1));
        self.facts.truncate(n);
        self.facts.push(or(vec![not(&when), got]));
        r
    }
    /// The same words mean the same value, as long as nothing was saved in between.
    fn same(&mut self, e: &Expr, make: impl FnOnce(&mut Self) -> V) -> V {
        let mut names = vec![];
        used(e, &mut names);
        let ids: Vec<usize> = names.iter().filter_map(|n| self.vars.iter().rev().find(|v| v.0 == *n).map(|v| v.2)).collect();
        let row = self.dot.iter().map(|r| match &r.f["id"] { V::N(l) => l.key(), _ => "?".into() }).collect::<Vec<_>>();
        let k = format!("{} {ids:?} {row:?} {}", say(e), self.count);
        if let Some(v) = self.memo.get(&k) { return v.clone(); }
        let v = make(self);
        self.memo.insert(k, v.clone());
        v
    }
    fn val(&mut self, e: &Expr) -> V {
        match &e.k {
            E::Int(n) => V::N(Lin::num(*n as i128)), E::Bool(b) => V::B(if *b { F::T } else { F::N }), E::None => V::O(F::T, Box::new(V::X)),
            E::Str(s) => { let i = self.texts.iter().position(|t| t == s).unwrap_or_else(|| { self.texts.push(s.clone()); self.texts.len() - 1 }); V::N(Lin::num(i as i128)) }
            E::Caller => self.caller().f["id"].clone(),
            E::Var(n) => self.vars.iter().rev().find(|v| v.0 == *n).map_or(V::X, |v| v.1.clone()),
            E::Dot(f) => self.dot.last().and_then(|r| r.f.get(f).cloned()).unwrap_or(V::X),
            E::Field(b, f) => {
                if let E::Var(n) = &b.k { if let Some(v) = self.c.enums.get(n) { return V::N(Lin::num(v.iter().position(|x| x == f).unwrap_or(0) as i128)); } }
                if matches!(b.k, E::Caller) { return self.caller().f.get(f).cloned().unwrap_or(V::X); }
                match self.val(b) { V::R(r) => r.f.get(f).cloned().unwrap_or(V::X), _ => V::X }
            }
            E::Not(a) => { let f = self.truth(a); V::B(not(&f)) }
            E::Neg(a) => { let v = self.val(a); self.math(Op::Sub, V::N(Lin::num(0)), v, &say(e)) }
            E::Bin(Op::And, a, b) => { let a = self.truth(a); let b = self.only(a.clone(), |p| p.truth(b)); V::B(and(vec![a, b])) }
            E::Bin(Op::Or, a, b) => { let a = self.truth(a); let b = self.only(not(&a), |p| p.truth(b)); V::B(or(vec![a, b])) }
            E::Bin(op @ (Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod), a, b) => { let (x, y) = (self.val(a), self.val(b)); match self.math(*op, x, y, &say(e)) { V::X => self.same(e, |p| p.any(&Ty::Text(None), &say(e), true)), v => v } }
            E::Bin(op, a, b) => { let (x, y) = (self.val(a), self.val(b)); self.cmp(*op, x, y) }
            E::ElseFail(a, ..) => match self.val(a) { V::O(n, v) => { self.facts.push(not(&n)); *v } v => v },
            E::ElseVal(a, b) => match self.val(a) {
                V::O(n, v) => { let b = self.only(n.clone(), |p| p.val(b)); self.either(n, b, *v, &say(e)) }
                v => { self.val(b); v }
            },
            E::FindId(t, id) => { let id = self.val(id); self.find(t, |p, r| { let f = p.cmp(Op::Eq, r.f["id"].clone(), id); if let V::B(f) = f { f } else { F::T } }) }
            E::FindWhere(t, c) => { let c = c.clone(); self.find(t, move |p, r| { p.dot.push(r.clone()); let f = p.truth(&c); p.dot.pop(); f }) }
            E::Count(..) => self.same(e, |p| V::N(p.sym(&Ty::Int(None), Some(0), Some(i64::MAX as i128), &say(e), true))),
            E::Sum(..) => self.same(e, |p| p.any(&Ty::Money(None), &say(e), true)),
            E::Exists(..) => self.same(e, |p| V::B(p.yes(&say(e), true))),
            E::Call(n, a) => self.call(e, n, a),
            E::Shape(_, fs) => { for (_, x, _) in fs { self.val(x); } V::X }
            E::Insert(t, fs) => V::R(self.insert(t, fs, e.pos)),
            E::Update(v, fs) => self.update(v, fs, e.pos).map_or(V::X, V::R),
            E::All { limit, page, .. } => { for x in limit.iter().chain(page) { self.val(x); } V::X }
            E::OkVal | E::List(_) | E::Ask(..) => V::X,
        }
    }
    /// `a` if `when`, otherwise `b`.
    fn either(&mut self, when: F, a: V, b: V, name: &str) -> V {
        let no = not(&when);
        match (a, b) {
            (a, _) if when == F::T => a, (_, b) if when == F::N => b,
            (V::N(a), V::N(b)) => { let r = self.sym(&Ty::Money(None), None, None, name, false); if let (Some(x), Some(y)) = (r.mix(1, &a, -1), r.mix(1, &b, -1)) { self.facts.push(or(vec![and(vec![when, eq(x)]), and(vec![no, eq(y)])])); } V::N(r) }
            (V::B(a), V::B(b)) => V::B(or(vec![and(vec![when, a]), and(vec![no, b])])),
            (V::R(a), V::R(_)) => V::R(self.row(&a.table, name)),
            _ => V::X,
        }
    }
    fn caller(&mut self) -> Row { let r = match self.me.take() { Some(r) => self.now(&r, "caller").0, None => { let u = self.c.user.clone(); self.row(&u, "caller") } }; self.me = Some(r.clone()); r }
    fn find(&mut self, t: &str, cond: impl FnOnce(&mut Self, &Row) -> F) -> V {
        let n = self.facts.len();
        let gone = self.yes(t, false);
        let r = self.row(t, &t.to_lowercase());
        let c = cond(self, &r);
        self.facts.push(c);
        // All of this is only known if a row was found.
        let got = and(self.facts.split_off(n));
        self.facts.push(or(vec![gone.clone(), got]));
        V::O(gone, Box::new(V::R(r)))
    }
    fn call(&mut self, e: &Expr, n: &str, a: &[Expr]) -> V {
        let mut v: Vec<V> = a.iter().map(|x| self.val(x)).collect();
        match n {
            "len" => { if let V::X = v[0] { self.same(e, |p| V::N(p.sym(&Ty::Int(None), Some(0), Some(i64::MAX as i128), &say(e), true))) } else { let x = v.remove(0); self.len(x) } }
            "now" | "today" => { let t = if n == "now" { Ty::DateTime } else { Ty::Date }; if let Some(v) = self.memo.get(n) { return v.clone(); } let x = self.any(&t, n, false); self.memo.insert(n.into(), x.clone()); x }
            "lower" => self.same(e, |p| p.any(&Ty::Text(None), &say(e), true)),
            "contains" | "matches" => self.same(e, |p| V::B(p.yes(&say(e), true))),
            _ => {
                let Some(f) = self.c.p.funcs.iter().find(|f| f.name == n) else { return V::X };
                if let [Stmt { k: S::Return(r), .. }] = &f.body[..] {
                    // A one-line fn is as clear as writing the line here.
                    let old = std::mem::take(&mut self.vars);
                    for (p, v) in f.params.iter().zip(v) { let t = self.c.look_up(&p.ty); let v = wrap(&t, v); self.bind(&p.name, v); }
                    let r = self.val(r);
                    self.vars = old;
                    return wrap(&self.c.look_up(&f.ret), r);
                }
                let t = self.c.look_up(&f.ret);
                self.same(e, |p| p.any(&t, &say(e), true))
            }
        }
    }

    // ---------- saves ----------
    fn wrote(&mut self, t: &str, f: &str) { self.wrote.insert((t.into(), f.into()), self.count); }
    /// What the row looks like right now, if something was saved since it was read. Also: is any of it unknown?
    fn now(&mut self, r: &Row, name: &str) -> (Row, BTreeSet<String>) {
        let id = match &r.f["id"] { V::N(l) => l.key(), _ => "?".into() };
        let (mut out, mut lost, mut moved) = (r.clone(), BTreeSet::new(), false);
        for f in self.c.tables[&r.table].fields.clone() {
            let w = *self.wrote.get(&(r.table.clone(), f.name.clone())).unwrap_or(&0);
            if w <= r.seen { continue; }
            moved = true;
            let v = match self.latest.get(&(r.table.clone(), id.clone(), f.name.clone())) { Some((at, v)) if *at == w => v.clone(), _ => { lost.insert(f.name.clone()); self.any(&f.ty, &format!("{name}.{}", f.name), true) } };
            out.f.insert(f.name, v);
        }
        out.seen = self.count;
        if moved { let p = self.promised(&out); self.facts.push(p); }
        (out, lost)
    }
    /// The checks every save goes through: a value outside its field's limits is refused before it gets anywhere.
    fn fits(&mut self, t: &Ty, v: &V) {
        match (t, v) {
            (Ty::Opt(t), V::O(n, v)) => { let k = self.facts.len(); self.fits(t, v); let got = and(self.facts.split_off(k)); self.facts.push(or(vec![n.clone(), got])); }
            (Ty::Int(Some((a, b))) | Ty::Money(Some((a, b))), V::N(l)) => { self.facts.push(le(neg(l).plus(*a as i128))); self.facts.push(le(l.plus(-(*b as i128)))); }
            (Ty::Text(Some((a, b))), V::N(_)) => { if let V::N(l) = self.len(v.clone()) { self.facts.push(le(neg(&l).plus(*a as i128))); self.facts.push(le(l.plus(-(*b as i128)))); } }
            _ => {}
        }
    }
    fn insert(&mut self, t: &str, fs: &Fields, pos: Pos) -> Row {
        let table = self.c.tables[t].clone();
        let id = self.any(&Ty::Id(t.into()), "id", false);
        let mut r = Row { table: t.into(), seen: 0, f: BTreeMap::from([("id".to_string(), id.clone())]) };
        let made = self.any(&Ty::DateTime, "created_at", false);
        r.f.insert("created_at".into(), made);
        let mut text = BTreeMap::new();
        for f in &table.fields {
            let x = fs.iter().find(|x| x.0 == f.name).map(|x| &x.1).or(f.default.as_ref());
            let v = match x { Some(x) => { text.insert(f.name.clone(), say(x)); self.val(x) } None => { text.insert(f.name.clone(), "none".into()); V::O(F::T, Box::new(V::X)) } };
            let v = wrap(&f.ty, v);
            self.fits(&f.ty, &v);
            r.f.insert(f.name.clone(), v);
        }
        for (i, p) in table.promises.iter().enumerate() {
            match &p.k {
                Keep::Always(e) => { let g = self.about(e, &r); self.need(t, i, p, g, pos, |_| fix(e, &r, &|f| text.get(f).cloned())); }
                Keep::Goes(f, v) if table.promises[..i].iter().all(|q| !matches!(&q.k, Keep::Goes(g, _) if g == f)) => {
                    let g = self.is(&r, f, &v[0]);
                    self.need(t, i, p, g, pos, |c| format!("start with `{f}: {}.{}`", step_of(c, t, f), v[0]));
                }
                _ => {}
            }
        }
        r.seen = self.count;
        r
    }
    fn is(&mut self, r: &Row, f: &str, v: &str) -> F { let Some(Ty::Enum(e)) = self.c.field(&r.table, f) else { return F::N }; let n = self.c.enums[&e].iter().position(|x| x == v).unwrap_or(0) as i128; match &r.f[f] { V::N(l) => eq(l.plus(-n)), _ => self.yes("?", true) } }
    fn update(&mut self, v: &str, fs: &Fields, pos: Pos) -> Option<Row> {
        let V::R(r) = self.vars.iter().rev().find(|x| x.0 == v)?.1.clone() else { return None };
        let table = self.c.tables[&r.table].clone();
        let mut set = vec![];
        for (n, x, _) in fs { let ty = self.c.field(&r.table, n)?; let y = self.val(x); let y = wrap(&ty, y); self.fits(&ty, &y); set.push((n.clone(), y, say(x))); }
        let (old, lost) = self.now(&r, v);
        let mut new = old.clone();
        for (n, y, _) in &set { new.f.insert(n.clone(), y.clone()); }
        let sets = |f: &str| set.iter().find(|s| s.0 == f).map(|s| s.2.clone());
        let again = |f: &[String]| f.iter().any(|f| lost.contains(f) && sets(f).is_none()).then(|| format!("something was saved after `{v}` was found, so it may have changed. Find it again before this line"));
        for (i, p) in table.promises.iter().enumerate() {
            match &p.k {
                Keep::Always(e) => {
                    let mut names = vec![]; used(e, &mut names);
                    if !names.iter().any(|n| sets(n).is_some()) { continue; }
                    let g = self.about(e, &new);
                    self.need(&r.table, i, p, g, pos, |_| again(&names).unwrap_or_else(|| fix(e, &new, &|f| Some(sets(f).unwrap_or_else(|| format!("{v}.{f}"))))));
                }
                Keep::Goes(f, _) => {
                    if sets(f).is_none() || table.promises[..i].iter().any(|q| matches!(&q.k, Keep::Goes(g, _) if g == f)) { continue; }
                    let steps: Vec<(String, String)> = table.promises.iter().filter_map(|q| if let Keep::Goes(g, v) = &q.k { (g == f).then_some(v) } else { None }).flat_map(|v| v.windows(2).map(|w| (w[0].clone(), w[1].clone()))).collect();
                    let mut ok = vec![match self.cmp(Op::Eq, old.f[f].clone(), new.f[f].clone()) { V::B(f) => f, _ => F::N }];
                    for (a, b) in &steps { let x = vec![self.is(&old, f, a), self.is(&new, f, b)]; ok.push(and(x)); }
                    let t = sets(f).unwrap_or_default();
                    self.need(&r.table, i, p, or(ok), pos, |c| again(&[f.clone()]).unwrap_or_else(|| {
                        let e = step_of(c, &r.table, f);
                        let from: Vec<String> = steps.iter().filter(|s| format!("{e}.{}", s.1) == t).map(|s| format!("{v}.{f} is {e}.{}", s.0)).collect();
                        if from.is_empty() { format!("check that `{v}.{f}` is the step before, with `require`") } else { format!("add this line before it: `require {} else fail 409 \"This step isn't possible now\"`", from.join(" or ")) }
                    }));
                }
                Keep::Locked(e) => self.unlocked(&r.table, i, p, e, &old, v, pos, &again),
            }
        }
        self.count += 1;
        let id = match &r.f["id"] { V::N(l) => l.key(), _ => "?".into() };
        for (n, y, _) in set { self.wrote(&r.table, &n); self.latest.insert((r.table.clone(), id.clone(), n), (self.count, y)); }
        new.seen = self.count;
        Some(new)
    }
    #[allow(clippy::too_many_arguments)]
    fn unlocked(&mut self, t: &str, i: usize, p: &Promise, e: &Expr, old: &Row, v: &str, pos: Pos, again: &dyn Fn(&[String]) -> Option<String>) {
        let g = not(&self.about(e, old));
        let mut names = vec![]; used(e, &mut names);
        self.need(t, i, p, g, pos, |_| again(&names).unwrap_or_else(|| {
            let put = |f: &str| Some(format!("{v}.{f}"));
            let c = match &e.k { E::Bin(Op::Eq, a, b) => format!("{} is not {}", put_in(a, &put, 5), put_in(b, &put, 5)), _ => format!("not ({})", put_in(e, &put, 0)) };
            format!("add this line before it: `require {c} else fail 409 \"This can't be changed any more\"`")
        }));
    }
    fn delete(&mut self, v: &str, pos: Pos) {
        let Some(V::R(r)) = self.vars.iter().rev().find(|x| x.0 == v).map(|x| x.1.clone()) else { return };
        let (old, lost) = self.now(&r, v);
        for (i, p) in self.c.tables[&r.table].promises.iter().enumerate() { if let Keep::Locked(e) = &p.k {
            self.unlocked(&r.table, i, p, e, &old, v, pos, &|f: &[String]| f.iter().any(|f| lost.contains(f)).then(|| format!("something was saved after `{v}` was found, so it may have changed. Find it again before this line")));
        } }
    }
    /// The heart of it: with everything known on this path, can the promise still be broken?
    fn need(&mut self, t: &str, i: usize, p: &Promise, goal: F, pos: Pos, help: impl FnOnce(&C) -> String) {
        self.kept.entry((t.into(), i)).or_default().insert(self.at.clone());
        let mut all = vec![not(&goal)];
        let mut near = BTreeSet::new();
        syms_of(&all[0], &mut near);
        let first = near.clone();
        // Only facts that have something to do with it.
        let mut left: Vec<(&F, BTreeSet<usize>)> = self.facts.iter().chain(&self.always).map(|f| { let mut s = BTreeSet::new(); syms_of(f, &mut s); (f, s) }).collect();
        loop { let n = left.len(); left.retain(|(f, s)| if **f == F::N || s.iter().any(|x| near.contains(x)) { near.extend(s); all.push((*f).clone()); false } else { true }); if left.len() == n { break; } }
        let (code, msg) = match self.look(&all) {
            Found::Never => return,
            Found::Example(m) if !near.iter().any(|s| self.syms[*s].vague) => {
                let l: Vec<String> = first.iter().filter_map(|s| self.example(*s, *m.get(s)?)).take(4).collect();
                ("K901", format!("this can break the promise `{}`{}", p.src, if l.is_empty() { String::new() } else { format!(", for example when {}", l.join(" and ")) }))
            }
            _ => ("K902", format!("Kaval can't be sure that this keeps the promise `{}`", p.src)),
        };
        let help = help(self.c);
        if !self.out.iter().any(|d| d.pos == pos && d.msg == msg) { self.out.push(Diag { code, owasp: A06, pos, msg, help }); }
        // Say it once, not again for every line after it.
        self.facts.push(goal);
    }
    fn example(&self, s: usize, n: i128) -> Option<String> {
        let s = &self.syms[s];
        Some(format!("`{}` is {}", s.name, match &s.ty { Ty::Int(_) => n.to_string(), Ty::Money(_) => format!("{n}"), Ty::Bool => n.eq(&1).to_string(), Ty::None if n == 1 => "none".into(), Ty::Enum(e) => self.c.enums[e].get(n as usize)?.clone(), _ => return None }))
    }

    // ---------- the paths ----------
    /// Returns true if nothing after this block can run.
    fn block(&mut self, b: &[Stmt]) -> bool {
        let keep = self.vars.len();
        let mut done = false;
        for s in b {
            match &s.k {
                S::Let(n, e) => {
                    let k = self.syms.len();
                    let v = self.val(e);
                    // Examples should use the program's own name for the row.
                    if let V::R(r) = &v { let was = format!("{}.", r.table.to_lowercase()); for s in &mut self.syms[k..] { if let Some(f) = s.name.strip_prefix(&was) { s.name = format!("{n}.{f}"); } } }
                    self.bind(n, v);
                }
                S::Require(c, ..) => { let f = self.truth(c); self.facts.push(f); }
                S::Fail(..) => done = true,
                S::Return(e) => { self.val(e); done = true; }
                S::Do(e) => { self.val(e); }
                S::Log(_, v) => for e in v { self.val(e); },
                S::Delete(v) => self.delete(v, s.pos),
                S::If(c, a, b) => {
                    let c = self.truth(c);
                    let before: Saved = (self.wrote.clone(), self.latest.clone());
                    let n = self.facts.len();
                    self.facts.push(c.clone());
                    let da = self.block(a);
                    let fa = self.facts.split_off(n);
                    let after: Saved = (self.wrote.clone(), self.latest.clone());
                    (self.wrote, self.latest) = before.clone();
                    self.facts.push(not(&c));
                    let db = self.block(b);
                    let fb = self.facts.split_off(n);
                    match (da, db) {
                        (true, true) => done = true,
                        (true, false) => self.facts.extend(fb),
                        (false, true) => { self.facts.extend(fa); (self.wrote, self.latest) = after; }
                        (false, false) => {
                            self.facts.push(or(vec![and(fa), and(fb)]));
                            // Saved on one side only: from here on the value is not known.
                            let changed: BTreeSet<(String, String)> = after.0.iter().chain(&self.wrote).filter(|(k, v)| before.0.get(k) != Some(v)).map(|x| x.0.clone()).collect();
                            if !changed.is_empty() { self.count += 1; for (t, f) in changed { self.wrote(&t, &f); } }
                        }
                    }
                }
                _ => {}
            }
            if done { break; }
        }
        self.vars.truncate(keep);
        done
    }
}

fn step_of(c: &C, t: &str, f: &str) -> String { match c.field(t, f) { Some(Ty::Enum(e)) => e, _ => "?".into() } }
/// A plain value where a missing one is allowed, and a row where its id is stored.
fn wrap(t: &Ty, v: V) -> V { match (t, v) { (Ty::Opt(_), v @ V::O(..)) => v, (Ty::Opt(t), v) => V::O(F::N, Box::new(wrap(t, v))), (Ty::Id(_), V::R(r)) => r.f["id"].clone(), (_, v) => v } }
/// Is this value none? Yes, no, or it depends.
fn gone(v: Option<&V>) -> Option<bool> { match v { Some(V::O(F::T, _)) => Some(true), Some(V::O(F::N, _)) => Some(false), Some(V::O(..)) => None, _ => Some(false) } }
/// The promise without the parts that are already settled here.
fn settle(e: &Expr, r: &Row) -> Expr {
    let yes = |b| Expr { k: E::Bool(b), pos: e.pos };
    match &e.k {
        E::Bin(op @ (Op::Eq | Op::Ne), a, b) if matches!(b.k, E::None) => if let E::Var(f) = &a.k { match gone(r.f.get(f)) { Some(g) => yes(g == (*op == Op::Eq)), None => e.clone() } } else { e.clone() },
        E::Bin(op @ (Op::And | Op::Or), a, b) => { let (a, b) = (settle(a, r), settle(b, r)); let end = *op == Op::Or;
            match (&a.k, &b.k) { (E::Bool(x), _) => if *x == end { a } else { b }, (_, E::Bool(y)) => if *y == end { b } else { a }, _ => Expr { k: E::Bin(*op, Box::new(a), Box::new(b)), pos: e.pos } } }
        E::Not(a) => match settle(a, r).k { E::Bool(b) => yes(!b), k => Expr { k: E::Not(Box::new(Expr { k, pos: a.pos })), pos: e.pos } },
        _ => e.clone(),
    }
}
fn fix(e: &Expr, r: &Row, put: &dyn Fn(&str) -> Option<String>) -> String {
    let e = &settle(e, r);
    let mut names = vec![]; used(e, &mut names);
    if let Some(f) = names.iter().find(|f| gone(r.f.get(*f)).is_none()) { return format!("check it before this line with `require`. Where `{0}` may be missing, write `({0} else ...)`", put(f).unwrap_or_default()); }
    format!("add this line before it: `require {} else fail 409 \"Not possible\"`", put_in(e, put, 0)) }
fn used(e: &Expr, o: &mut Vec<String>) {
    match &e.k {
        E::Var(n) => o.push(n.clone()), E::Field(a, _) | E::Not(a) | E::Neg(a) | E::Exists(_, a) | E::FindId(_, a) | E::FindWhere(_, a) | E::ElseFail(a, ..) => used(a, o),
        E::Bin(_, a, b) | E::ElseVal(a, b) => { used(a, o); used(b, o); } E::Call(_, v) | E::List(v) => v.iter().for_each(|e| used(e, o)),
        E::Count(_, Some(a)) | E::Sum(_, _, Some(a)) => used(a, o), E::All { cond, limit, page, .. } => cond.iter().chain(limit).chain(page).for_each(|e| used(e, o)),
        E::Update(v, f) => { o.push(v.clone()); f.iter().for_each(|f| used(&f.1, o)); } E::Insert(_, f) | E::Shape(_, f) | E::Ask(_, _, f) => f.iter().for_each(|f| used(&f.1, o)), _ => {}
    }
}
fn say(e: &Expr) -> String { put_in(e, &|n| Some(n.into()), 0) }
/// The expression in Kaval's own words, with names replaced.
fn put_in(e: &Expr, put: &dyn Fn(&str) -> Option<String>, tight: u8) -> String {
    let go = |e: &Expr, n: u8| put_in(e, put, n);
    let (s, p) = match &e.k {
        E::Int(n) => (n.to_string(), if *n < 0 { 7 } else { 9 }), E::Str(s) => (format!("{s:?}"), 9), E::Bool(b) => (b.to_string(), 9), E::None => ("none".into(), 9), E::Caller => ("caller".into(), 9), E::OkVal => ("ok".into(), 9),
        // What replaces a name may be a longer expression.
        E::Var(n) => { let s = put(n).unwrap_or_else(|| n.clone()); let simple = s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') || s.starts_with('"'); let has = |v: &[&str]| v.iter().any(|x| s.contains(x));
            let p = if simple { 9 } else if has(&[" or ", " and ", " is ", "<", ">", "else ", "where ", "not ", "\""]) { 1 } else if has(&[" + ", " - "]) { 5 } else { 6 }; (s, p) }
        E::Dot(f) => (format!(".{f}"), 9), E::Field(a, f) => { if let E::Var(n) = &a.k { if n.starts_with(|c: char| c.is_ascii_uppercase()) { return format!("{n}.{f}"); } } (format!("{}.{f}", go(a, 9)), 9) }
        E::Not(a) => (format!("not {}", go(a, 9)), 3), E::Neg(a) => (format!("-{}", go(a, 9)), 7),
        E::Bin(op, a, b) => { let (w, n) = match op { Op::Or => ("or", 1), Op::And => ("and", 2), Op::Eq => ("is", 4), Op::Ne => ("is not", 4), Op::Lt => ("<", 4), Op::Le => ("<=", 4), Op::Gt => (">", 4), Op::Ge => (">=", 4), Op::Add => ("+", 5), Op::Sub => ("-", 5), Op::Mul => ("*", 6), Op::Div => ("/", 6), Op::Mod => ("%", 6) };
            (format!("{} {w} {}", go(a, if n == 4 { 5 } else { n }), go(b, n + 1)), n) }
        E::Call(n, v) => (format!("{n}({})", v.iter().map(|e| go(e, 0)).collect::<Vec<_>>().join(", ")), 9),
        E::ElseFail(a, n, m) => (format!("{} else fail {n} {m:?}", go(a, 9)), 0), E::ElseVal(a, b) => (format!("{} else {}", go(a, 9), go(b, 1)), 0),
        E::FindId(t, a) => (format!("find {t}({})", go(a, 0)), 0), E::FindWhere(t, a) => (format!("find {t} where {}", go(a, 0)), 0), E::Exists(t, a) => (format!("exists {t} where {}", go(a, 0)), 0),
        E::Count(t, c) => (format!("count {t}{}", c.as_ref().map_or(String::new(), |c| format!(" where {}", go(c, 0)))), 0), E::Sum(t, f, c) => (format!("sum {t}.{f}{}", c.as_ref().map_or(String::new(), |c| format!(" where {}", go(c, 0)))), 0),
        _ => ("...".into(), 9),
    };
    if p < tight { format!("({s})") } else { s }
}
