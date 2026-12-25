//! Type checking, security checking and Rust generation happen in one pass:
//! nothing is generated that has not been checked.
use crate::ast::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

const A01: &str = "A01 Broken Access Control";
const A04: &str = "A04 Cryptographic Failures";
const A06: &str = "A06 Insecure Design";
const A07: &str = "A07 Authentication Failures";
const A09: &str = "A09 Logging Failures";
const A10: &str = "A10 Mishandling of Exceptional Conditions";
pub const MAX_LIST: i64 = 1000;

pub struct Out { pub main: String, pub schema: String, pub js: String }

pub struct Env { from: HashMap<String, Vec<(String, Ty)>>, vars: Vec<(String, Ty)>, public: bool, get: bool, pure: bool, cond: bool, ret: Ty, fns: usize, page: bool, at: String }
/// A SQL query being built. `params` holds the Rust code for $1, $2, ...
#[derive(Default)]
struct Q { this: Option<(String, String)>, inner: Option<(String, String)>, params: Vec<String>, n: usize, rule: bool, public: bool }
impl Q {
    fn param(&mut self, code: String) -> usize { self.params.push(code); self.params.len() }
    fn caller(&mut self) -> String {
        let i = match self.params.iter().position(|p| p == "caller") { Some(i) => i + 1, None => self.param("caller".into()) };
        format!("${i}::uuid")
    }
    fn alias(&mut self) -> String { self.n += 1; format!("s{}", self.n) }
}

pub struct C {
    pub p: Program, pub enums: HashMap<String, Vec<String>>, pub shapes: HashMap<String, Vec<Param>>, pub tables: BTreeMap<String, Table>,
    pub comps: HashMap<String, crate::ui::Comp>, pub asks: BTreeSet<usize>, pub js_fns: BTreeSet<String>, /// (table, which promise) -> the places that could break it
    pub kept: BTreeMap<(String, usize), BTreeSet<String>>, live: bool, pub funcs: Vec<(String, Vec<Ty>, Ty)>, pub diags: Vec<Diag>, authority: BTreeSet<(String, Pos)>, pub user: String, pub gates: BTreeSet<String>, forms: BTreeSet<usize>, power: BTreeSet<(String, String, Pos)>, guesses: bool, fn_guess: BTreeSet<String>, login_page: Option<String>, menu: Vec<Stmt>, specs: Vec<(bool, Vec<String>, i64, String, String, Option<(i64, i64)>)>,
}

pub fn tname(t: &Ty) -> String {
    let r = |n: &str, r: &Range| match r { Some((a, b)) => format!("{n}({a}..{b})"), None => n.to_string() };
    match t {
        Ty::Int(x) => r("Int", x), Ty::Money(x) => r("Money", x), Ty::Text(x) => r("Text", x), Ty::Email => "Email".into(), Ty::Bool => "Bool".into(),
        Ty::DateTime => "DateTime".into(), Ty::Date => "Date".into(), Ty::Password => "Password".into(), Ty::Secret(t) => format!("Secret<{}>", tname(t)),
        Ty::Enum(n) | Ty::Row(n) | Ty::Shape(n) | Ty::Named(n) => n.clone(), Ty::Id(n) => format!("Id<{n}>"),
        Ty::List(t) => format!("[{}]", tname(t)), Ty::Opt(t) => format!("{}?", tname(t)), Ty::Ok => "Ok".into(), Ty::None => "none".into(), Ty::Err => "?".into(),
    }
}
pub fn base(t: &Ty) -> Ty {
    match t { Ty::Int(_) => Ty::Int(None), Ty::Money(_) => Ty::Money(None), Ty::Text(_) | Ty::Email => Ty::Text(None), Ty::Opt(t) => base(t), t => t.clone() }
}
pub fn sealed(t: &Ty) -> bool { match t { Ty::Secret(_) | Ty::Password => true, Ty::Opt(t) | Ty::List(t) => sealed(t), _ => false } }
fn has_email(t: &Ty) -> bool { match t { Ty::Email => true, Ty::Opt(t) | Ty::List(t) => has_email(t), _ => false } }
pub fn unopt(t: &Ty) -> &Ty { if let Ty::Opt(t) = t { t } else { t } }
fn tbl(n: &str) -> String { format!("\"kv_{n}\"") }
fn lit(s: &str) -> String { format!("{s:?}") }
fn callerish(e: &Expr) -> bool { match &e.k { E::Caller => true, E::Field(i, _) => callerish(i), _ => false } }
fn mentions_caller(e: &Expr) -> bool {
    match &e.k {
        E::Caller => true, E::Field(a, _) | E::Not(a) | E::Neg(a) | E::Exists(_, a) => mentions_caller(a),
        E::Bin(_, a, b) => mentions_caller(a) || mentions_caller(b), E::Call(_, v) => v.iter().any(mentions_caller), _ => false,
    }
}
fn has_dot(e: &Expr) -> bool {
    match &e.k {
        E::Dot(_) => true, E::Field(a, _) | E::Not(a) | E::Neg(a) => has_dot(a), E::Bin(_, a, b) => has_dot(a) || has_dot(b),
        E::Call(_, v) => v.iter().any(has_dot), _ => false,
    }
}
/// True when every way of passing this rule depends on who the caller is.
fn guarded(e: &Expr, by: Option<&str>, user: &str) -> bool {
    match &e.k {
        E::Bin(Op::Or, a, b) => guarded(a, by, user) && guarded(b, by, user),
        E::Bin(Op::And, a, b) => guarded(a, by, user) || guarded(b, by, user),
        E::Bin(Op::Eq, a, b) => {
            let one = callerish(a) != callerish(b);
            match by { None => one, Some(f) => one && [a, b].iter().any(|x| matches!(&x.k, E::Field(i, n) if n == f && matches!(i.k, E::Caller))) }
        }
        // Every login matches a row in the auth table, so looking there proves nothing.
        E::Exists(t, c) if by.is_none() && t != user => guarded(c, by, user),
        _ => false,
    }
}
/// Like `guarded`, but "this row has my name on it" is not enough, because anyone can make such a row.
fn vouched(e: &Expr) -> bool {
    match &e.k {
        E::Bin(Op::Or, a, b) => vouched(a) && vouched(b),
        E::Bin(Op::And, a, b) => vouched(a) || vouched(b),
        E::Bin(Op::Eq, a, b) => callerish(a) != callerish(b) && !matches!((&a.k, &b.k), (E::Caller, E::Var(_)) | (E::Var(_), E::Caller)),
        E::Exists(_, c) => guarded(c, None, ""),
        _ => false,
    }
}
fn returns(b: &[Stmt]) -> bool {
    b.iter().any(|s| match &s.k { S::Return(_) | S::Fail(..) => true, S::If(_, a, b) => returns(a) && returns(b), _ => false })
}

impl C {
    pub fn new(p: Program) -> C {
        C { p, enums: HashMap::new(), shapes: HashMap::new(), tables: BTreeMap::new(), comps: HashMap::new(), asks: BTreeSet::new(), js_fns: BTreeSet::new(), kept: BTreeMap::new(), live: false, funcs: vec![], diags: vec![], authority: BTreeSet::new(), user: String::new(), gates: BTreeSet::new(), forms: BTreeSet::new(), power: BTreeSet::new(), guesses: false, fn_guess: BTreeSet::new(), login_page: None, menu: vec![], specs: vec![] }
    }
    pub fn d(&mut self, code: &'static str, owasp: &'static str, pos: Pos, msg: impl Into<String>, help: impl Into<String>) {
        if !self.diags.iter().any(|x| x.code == code && x.pos == pos) { self.diags.push(Diag { code, owasp, pos, msg: msg.into(), help: help.into() }); }
    }
    fn mails(&self) -> bool { self.p.auth.as_ref().map_or(false, |a| a.email_from.is_some()) }
    pub fn program(&self) -> &Program { &self.p }

    // ---------- types ----------
    pub fn resolve(&mut self, t: &Ty, pos: Pos, column: bool) -> Ty {
        match t {
            Ty::Named(n) if self.enums.contains_key(n) => Ty::Enum(n.clone()),
            Ty::Named(n) if self.shapes.contains_key(n) => Ty::Shape(n.clone()),
            Ty::Named(n) if self.tables.contains_key(n) => if column { Ty::Id(n.clone()) } else { Ty::Row(n.clone()) },
            Ty::Named(n) => { self.d("K003", "", pos, format!("unknown type `{n}`"), ""); Ty::Err }
            Ty::Id(n) if !self.tables.contains_key(n) => { self.d("K003", "", pos, format!("unknown table `{n}`"), ""); Ty::Err }
            Ty::Opt(i) => {
                let i = self.resolve(i, pos, column);
                if matches!(i, Ty::List(_) | Ty::Ok | Ty::Opt(_)) { self.d("K002", "", pos, format!("`{}` can't be optional", tname(&i)), ""); }
                Ty::Opt(Box::new(i))
            }
            Ty::List(i) => Ty::List(Box::new(self.resolve(i, pos, column))),
            Ty::Secret(i) => {
                if !matches!(**i, Ty::Text(_)) { self.d("K002", "", pos, "only text can be Secret", "write Secret<Text(1..200)>"); return Ty::Err; }
                Ty::Secret(Box::new(self.resolve(i, pos, column)))
            }
            Ty::Text(Some((a, _))) if *a < 0 => { self.d("K002", "", pos, "a text length can't be negative", ""); t.clone() }
            t => t.clone(),
        }
    }
    /// Anything stored or received from outside needs hard limits.
    fn bounded(&mut self, t: &Ty, pos: Pos, name: &str) {
        match t {
            Ty::Opt(t) | Ty::Secret(t) => self.bounded(t, pos, name),
            Ty::Text(None) => self.d("K301", A06, pos, format!("`{name}` has no length limit"), "give it one, like Text(1..200)"),
            Ty::Int(None) => self.d("K301", A06, pos, format!("`{name}` has no range, so -5 or 9 billion would be accepted"), "give it one, like Int(1..100)"),
            Ty::Money(None) => self.d("K301", A06, pos, format!("`{name}` has no range, so a negative amount would be accepted"), "give it one, like Money(1..10_000_000)"),
            _ => {}
        }
    }
    fn rty(&self, t: &Ty) -> String {
        match t {
            Ty::Int(_) | Ty::Money(_) => "i64".into(), Ty::Text(_) | Ty::Email => "String".into(), Ty::Bool => "bool".into(), Ty::DateTime => "rt::DateTime".into(), Ty::Date => "rt::Date".into(),
            Ty::Secret(_) | Ty::Password => "rt::Secret".into(), Ty::Enum(n) => format!("E_{n}"), Ty::Id(_) => "rt::Uuid".into(), Ty::Row(n) => format!("T_{n}"),
            Ty::Shape(n) => format!("S_{n}"), Ty::List(t) => format!("Vec<{}>", self.rty(t)), Ty::Opt(t) => format!("Option<{}>", self.rty(t)), _ => "()".into(),
        }
    }
    fn json(&self, t: &Ty, c: &str) -> String {
        match t {
            Ty::Enum(_) => format!("rt::json!(({c}).as_str())"), Ty::DateTime => format!("rt::json!(rt::iso({c}))"), Ty::Date => format!("rt::json!(({c}).to_string())"),
            Ty::Row(_) | Ty::Shape(_) => format!("({c}).json()"), Ty::Ok => "rt::json!({\"ok\": true})".into(),
            Ty::List(t) => format!("rt::Value::Array(({c}).iter().map(|x| {}).collect())", self.json(t, "x")),
            Ty::Opt(t) => format!("match &({c}) {{ Some(x) => {}, None => rt::Value::Null }}", self.json(t, "x")),
            _ => format!("rt::json!({c})"),
        }
    }
    /// Turn a Rust value into something Postgres can bind.
    fn bind(&self, t: &Ty, c: &str) -> String {
        match t { Ty::Enum(_) => format!("({c}).as_str()"), Ty::Opt(t) if matches!(**t, Ty::Enum(_)) => format!("({c}).map(|x| x.as_str())"), _ => c.into() }
    }
    fn cast(t: &Ty) -> &'static str {
        match unopt(t) { Ty::Int(_) | Ty::Money(_) => "bigint", Ty::Bool => "boolean", Ty::Id(_) => "uuid", Ty::DateTime => "timestamptz", Ty::Date => "date", Ty::Secret(_) => "bytea", _ => "text" }
    }
    pub fn field(&self, table: &str, f: &str) -> Option<Ty> {
        match f { "id" => Some(Ty::Id(table.into())), "created_at" => Some(Ty::DateTime),
            _ => self.tables.get(table)?.fields.iter().find(|x| x.name == f).map(|x| x.ty.clone()) }
    }
    fn cols(&self, table: &str, a: &str) -> String {
        let mut v = vec![format!("{a}\"id\""), format!("{a}\"created_at\"")];
        v.extend(self.tables[table].fields.iter().filter(|f| f.ty != Ty::Password).map(|f| format!("{a}\"{}\"", f.name)));
        v.join(", ")
    }

    /// Check that `got` can be used where `want` is needed, and convert the code.
    pub fn fit(&mut self, want: &Ty, got: &Ty, e: &Expr, c: String) -> String {
        if *want == Ty::Err || *got == Ty::Err { return c; }
        if let Ty::Opt(w) = want {
            return match got { Ty::None => "None".into(), Ty::Opt(g) => { self.fit(w, g, e, "x".into()); c } _ => format!("Some({})", self.fit(w, got, e, c)) };
        }
        if let (Ty::Secret(w), false) = (want, matches!(got, Ty::Secret(_) | Ty::Opt(_))) { let c = self.fit(w, got, e, c); return format!("rt::Secret::new({c})"); }
        let ok = match (want, got) {
            (Ty::Text(_), Ty::Text(_) | Ty::Email) | (Ty::Int(_), Ty::Int(_)) | (Ty::Money(_), Ty::Money(_)) | (Ty::Secret(_), Ty::Secret(_)) => true,
            (Ty::Money(_), Ty::Int(_)) => matches!(e.k, E::Int(_)),
            (Ty::List(a), Ty::List(b)) => base(a) == base(b),
            _ => want == got,
        };
        if !ok {
            if let Ty::Opt(g) = got {
                if base(want) == base(g) {
                    self.d("K401", A10, e.pos, "this may be missing, and that case is not handled", "add `else fail 404 \"Not found\"` (or `else <value>`) after it");
                    return c;
                }
            }
            if sealed(got) {
                self.d("K201", A04, e.pos, format!("a {} can't be used as {}", tname(got), tname(want)), "secrets can only be stored, or checked with matches(secret, input)");
                return c;
            }
            self.d("K002", "", e.pos, format!("expected {}, found {}", tname(want), tname(got)), "");
        }
        if let (Ty::Int(Some((a, b))) | Ty::Money(Some((a, b))), E::Int(n)) = (want, &e.k) {
            if n < a || n > b { self.d("K002", "", e.pos, format!("{n} is outside {}", tname(want)), ""); }
        }
        if let (Ty::Text(Some((a, b))), E::Str(s)) = (want, &e.k) {
            let n = s.chars().count() as i64;
            if n < *a || n > *b { self.d("K002", "", e.pos, format!("this text has {n} letters, outside {}", tname(want)), ""); }
        }
        c
    }
    pub fn comparable(&mut self, op: Op, a: &Ty, ae: &Expr, b: &Ty, be: &Expr, pos: Pos) {
        if *a == Ty::Err || *b == Ty::Err { return; }
        if sealed(a) || sealed(b) {
            return self.d("K201", A04, pos, "secrets can't be compared directly, because timing or errors could leak them", "use matches(secret, input)");
        }
        let lit_money = |x: &Ty, y: &Ty, ye: &Expr| matches!(base(x), Ty::Money(_)) && matches!(base(y), Ty::Int(_)) && matches!(ye.k, E::Int(_));
        let same = base(a) == base(b) || lit_money(a, b, be) || lit_money(b, a, ae);
        let kind = matches!(op, Op::Eq | Op::Ne) && matches!(base(a), Ty::Int(_) | Ty::Money(_) | Ty::Text(_) | Ty::Bool | Ty::DateTime | Ty::Date | Ty::Enum(_) | Ty::Id(_))
            || matches!(base(a), Ty::Int(_) | Ty::Money(_) | Ty::DateTime | Ty::Date);
        if !same || !kind { self.d("K002", "", pos, format!("can't compare {} with {}", tname(a), tname(b)), ""); }
    }
    fn user_field(&mut self, f: &str, t: &Ty, cond: bool, pos: Pos) {
        if f == "email" && cond && !self.mails() {
            self.d("K107", A07, pos, "email addresses are not verified, so they can't decide who gets access", "compare `caller` itself, or a role an admin sets. Or turn on email checks with `email_from` in the auth block");
        } else if f != "id" && f != "created_at" && f != "email" && !sealed(t) && (cond || matches!(base(t), Ty::Enum(_) | Ty::Bool)) {
            self.authority.insert((f.into(), pos));
        }
    }

    /// Every field of an account that shaped this value, through variables, functions and shapes.
    fn sources(&self, e: &Expr, env: &Env) -> Vec<(String, Ty)> {
        let mut v = vec![];
        let mut add = |x: &Expr| v.extend(self.sources(x, env));
        match &e.k {
            E::Var(n) => { if let Some(x) = env.from.get(n) { return x.clone(); } }
            E::Field(b, f) => {
                add(b);
                let user = match &b.k { E::Caller => true, E::Var(n) => env.vars.iter().any(|x| x.0 == *n && matches!(unopt(&x.1), Ty::Row(t) if *t == self.user)), E::ElseFail(i, ..) => matches!(&i.k, E::FindId(t, _) | E::FindWhere(t, _) if *t == self.user), _ => false };
                if user { if let Some(t) = self.field(&self.user, f) { v.push((f.clone(), t)); } }
            }
            E::Bin(_, a, b) | E::ElseVal(a, b) => { add(a); add(b); }
            E::Not(a) | E::Neg(a) | E::ElseFail(a, ..) => add(a),
            E::Call(_, a) => a.iter().for_each(add),
            E::Shape(_, f) => f.iter().for_each(|x| add(&x.1)),
            _ => {}
        }
        v
    }
    fn decides(&mut self, e: &Expr, env: &Env) { for (f, t) in self.sources(e, env) { self.user_field(&f, &t, true, e.pos); } }

    // ---------- SQL ----------
    fn sql(&mut self, e: &Expr, q: &mut Q, env: &mut Env) -> (Ty, String) {
        if !q.rule && !has_dot(e) {
            let (t, c) = self.expr(e, env);
            if sealed(&t) { self.d("K201", A04, e.pos, "a secret can't be used in a search", "find the row first, then use matches(row.secret, input)"); return (Ty::Err, "NULL".into()); }
            if t == Ty::None { return (t, "NULL".into()); }
            if t == Ty::Err { return (t, "NULL".into()); }
            if !matches!(base(&t), Ty::Int(_) | Ty::Money(_) | Ty::Text(_) | Ty::Bool | Ty::DateTime | Ty::Date | Ty::Enum(_) | Ty::Id(_)) {
                self.d("K002", "", e.pos, format!("{} can't be used in a search", tname(&t)), ""); return (Ty::Err, "NULL".into());
            }
            let b = self.bind(&t, &c);
            let s = if c == "caller" { q.caller() } else { let n = q.param(b); format!("${n}::{}", Self::cast(&t)) };
            return (t, s);
        }
        let bad = |c: &mut C, m: &str| { c.d("K002", "", e.pos, m, ""); (Ty::Err, "NULL".to_string()) };
        match &e.k {
            E::Int(n) => (Ty::Int(Some((*n, *n))), format!("({n})")),
            E::Str(s) => (Ty::Text(None), format!("'{}'::text", s.replace('\'', "''"))),
            E::Bool(b) => (Ty::Bool, b.to_string()),
            E::None => (Ty::None, "NULL".into()),
            E::Caller => {
                if q.public { self.d("K103", A01, e.pos, "a public rule can't use `caller`, because nobody is logged in", "drop `for everyone`, or drop `caller`"); }
                (Ty::Id(self.user.clone()), q.caller())
            }
            E::Dot(f) => {
                let r = self.col(q.inner.clone(), f, e.pos);
                if q.rule && q.inner.as_ref().map_or(false, |i| i.0 == self.user) { self.user_field(f, &r.0, true, e.pos); }
                else if let (true, Some((t, _))) = (q.rule, &q.inner) { if !matches!(unopt(&r.0), Ty::Id(_) | Ty::Err) { self.power.insert((t.clone(), f.clone(), e.pos)); } }
                r
            }
            E::Var(f) => {
                if q.this.is_none() { return bad(self, "this needs a row"); }
                self.col(q.this.clone(), f, e.pos)
            }
            E::Field(b, v) if matches!(&b.k, E::Var(n) if self.enums.contains_key(n)) => {
                let E::Var(n) = &b.k else { unreachable!() };
                if !self.enums[n].contains(v) { return bad(self, &format!("`{n}` has no value `{v}`")); }
                (Ty::Enum(n.clone()), format!("'{v}'::text"))
            }
            E::Field(b, f) => {
                if !q.rule {
                    self.d("K109", A01, e.pos, "a search can't reach into another table, because that would skip its rules", "find the other row first");
                    return (Ty::Err, "NULL".into());
                }
                let (t, s) = self.sql(b, q, env);
                let Ty::Id(table) = unopt(&t).clone() else { if t != Ty::Err { return bad(self, &format!("{} has no field `{f}`", tname(&t))); } return (Ty::Err, "NULL".into()) };
                let a = q.alias();
                let (ft, c) = self.col(Some((table.clone(), a.clone())), f, e.pos);
                if table == self.user { self.user_field(f, &ft, true, e.pos); }
                (ft, format!("(SELECT {c} FROM {} {a} WHERE {a}.\"id\" = {s})", tbl(&table)))
            }
            E::Not(a) => { let (t, s) = self.sql(a, q, env); self.want_bool(&t, a); (Ty::Bool, format!("(NOT {s})")) }
            E::Bin(op @ (Op::And | Op::Or), a, b) => {
                let (ta, sa) = self.sql(a, q, env);
                let (tb, sb) = self.sql(b, q, env);
                self.want_bool(&ta, a);
                self.want_bool(&tb, b);
                (Ty::Bool, format!("({sa} {} {sb})", if *op == Op::And { "AND" } else { "OR" }))
            }
            E::Bin(op, a, b) => {
                let s = match op { Op::Eq => "=", Op::Ne => "<>", Op::Lt => "<", Op::Le => "<=", Op::Gt => ">", Op::Ge => ">=", _ => return bad(self, "do the arithmetic before the search, with `let`") };
                let (ta, sa) = self.sql(a, q, env);
                let (tb, sb) = self.sql(b, q, env);
                if ta == Ty::None || tb == Ty::None {
                    if sealed(&ta) || sealed(&tb) { /* asking whether a secret exists is fine */ }
                    let x = if ta == Ty::None { sb } else { sa };
                    return match op { Op::Eq => (Ty::Bool, format!("({x} IS NULL)")), Op::Ne => (Ty::Bool, format!("({x} IS NOT NULL)")), _ => bad(self, "none can only be compared with `is` or `is not`") };
                }
                self.comparable(*op, &ta, a, &tb, b, e.pos);
                (Ty::Bool, format!("({sa} {s} {sb})"))
            }
            E::Exists(t, c) if q.rule => {
                if !self.tables.contains_key(t) { return bad(self, &format!("unknown table `{t}`")); }
                self.gates.insert(t.clone());
                let a = q.alias();
                let old = q.inner.replace((t.clone(), a.clone()));
                let (ct, s) = self.sql(c, q, env);
                self.want_bool(&ct, c);
                q.inner = old;
                (Ty::Bool, format!("EXISTS (SELECT 1 FROM {} {a} WHERE {s})", tbl(t)))
            }
            E::Call(n, v) if n == "now" && v.is_empty() => (Ty::DateTime, "now()".into()),
            E::Call(n, v) if n == "today" && v.is_empty() => (Ty::Date, "((now() AT TIME ZONE 'UTC')::date)".into()),
            _ => bad(self, "this can't be used here"),
        }
    }
    /// The type of something written inside a table, about one of its rows.
    pub fn rule_type(&mut self, t: &str, e: &Expr) -> Ty {
        match &e.k {
            E::Var(f) => match self.field(t, f) { Some(x) => x, None => { self.d("K003", "", e.pos, format!("`{t}` has no field `{f}`"), ""); Ty::Err } },
            E::Bin(op @ (Op::Add | Op::Sub | Op::Mul), a, b) => match (base(&self.rule_type(t, a)), base(&self.rule_type(t, b)), op) {
                (Ty::Err, _, _) | (_, Ty::Err, _) => Ty::Err, (Ty::Int(_), Ty::Int(_), _) => Ty::Int(None),
                (Ty::Money(_), Ty::Money(_), Op::Add | Op::Sub) | (Ty::Money(_), Ty::Int(_), Op::Mul) | (Ty::Int(_), Ty::Money(_), Op::Mul) => Ty::Money(None),
                (x, y, _) => { self.d("K002", "", e.pos, format!("this doesn't work on {} and {}", tname(&x), tname(&y)), ""); Ty::Err } },
            E::Bin(Op::And | Op::Or, a, b) => { for x in [a, b] { let y = self.rule_type(t, x); self.want_bool(&if let Ty::Opt(y) = y { *y } else { y }, x); } Ty::Bool }
            E::Bin(op, a, b) => {
                let (x, y) = (self.rule_type(t, a), self.rule_type(t, b));
                if x == Ty::None || y == Ty::None { let z = if x == Ty::None { y } else { x }; if !matches!(z, Ty::Opt(_) | Ty::Err) { self.d("K002", "", e.pos, format!("{} is never none", tname(&z)), ""); } else if !matches!(op, Op::Eq | Op::Ne) { self.d("K002", "", e.pos, "none can only be compared with `is` or `is not`", ""); } }
                else if x != Ty::Err && y != Ty::Err { self.comparable(*op, &base(&x), a, &base(&y), b, e.pos); }
                Ty::Bool
            }
            E::Not(a) => { let x = self.rule_type(t, a); self.want_bool(&if let Ty::Opt(y) = x { *y } else { x }, a); Ty::Bool }
            E::Neg(a) => { let x = base(&self.rule_type(t, a)); if !matches!(x, Ty::Int(_) | Ty::Money(_) | Ty::Err) { self.d("K002", "", e.pos, format!("can't negate {}", tname(&x)), ""); return Ty::Err; } x }
            E::Call(..) => { let E::Call(_, v) = &e.k else { return Ty::Err }; let x = self.rule_type(t, &v[0]); if !matches!(base(&x), Ty::Text(_) | Ty::Err) || sealed(&x) { self.d("K002", "", e.pos, format!("len() works on text, not {}", tname(&x)), ""); return Ty::Err; } Ty::Int(None) }
            E::Int(n) => Ty::Int(Some((*n, *n))), E::Str(_) => Ty::Text(None), E::Bool(_) => Ty::Bool, E::None => Ty::None,
            E::Field(b, v) => { let E::Var(n) = &b.k else { return Ty::Err }; if !self.enums[n].contains(v) { self.d("K003", "", e.pos, format!("`{n}` has no value `{v}`"), ""); return Ty::Err; } Ty::Enum(n.clone()) }
            _ => Ty::Err,
        }
    }
    fn col(&mut self, src: Option<(String, String)>, f: &str, pos: Pos) -> (Ty, String) {
        let Some((t, a)) = src else { self.d("K002", "", pos, format!("`.{f}` only makes sense inside `where`"), ""); return (Ty::Err, "NULL".into()) };
        match self.field(&t, f) {
            Some(ty) => (ty, format!("{a}.\"{f}\"")),
            None => { self.d("K003", "", pos, format!("`{t}` has no field `{f}`"), ""); (Ty::Err, "NULL".into()) }
        }
    }
    pub fn want_bool(&mut self, t: &Ty, e: &Expr) { if !matches!(t, Ty::Bool | Ty::Err) { self.d("K002", "", e.pos, format!("expected a yes/no value, found {}", tname(t)), ""); } }

    /// The SQL condition for an action. `None` means no rule could ever allow it.
    fn access(&mut self, table: &str, act: Act, field: Option<&str>, q: &mut Q, alias: &str, env: &mut Env) -> Option<String> {
        let rules: Vec<Allow> = self.tables[table].allows.iter()
            .filter(|a| a.act == act && (!env.public || a.who == Who::Public) && a.only.as_ref().map_or(true, |o| *o == env.at) && field.map_or(true, |f| a.fields.iter().any(|x| x == f))).cloned().collect();
        if rules.is_empty() { return None; }
        let (this, inner, rule, public) = (q.this.replace((table.into(), alias.into())), q.inner.take(), q.rule, q.public);
        q.rule = true;
        let v: Vec<String> = rules.iter().map(|r| { q.public = r.who == Who::Public; match &r.cond { Some(c) => self.sql(c, q, env).1, None => "true".into() } }).collect();
        (q.this, q.inner, q.rule, q.public) = (this, inner, rule, public);
        Some(format!("({})", v.join(" OR ")))
    }
    fn denied(&mut self, table: &str, what: &str, env: &Env, pos: Pos) {
        let (m, h) = if env.public { (format!("nobody without a login may {what} `{table}`"), format!("remove `public` from the endpoint, or add `allow {what} for everyone` to the table if everyone on the internet should have this")) }
            else { (format!("no rule lets anyone {what} `{table}`"), format!("add a rule to the table, like `allow {what} if owner is caller`. If only this endpoint needs it, end the rule with `only in {}`", env.at)) };
        self.d("K101", A01, pos, m, h);
    }
    /// Wrap a query so its parameters are evaluated first and passed separately from the SQL text.
    fn run(q: &Q, first: usize, call: impl Fn(&str) -> String) -> String {
        let mut s = String::from("{ ");
        for (i, p) in q.params.iter().enumerate().skip(first) { let _ = write!(s, "let p{i} = {p}; "); }
        let a = (0..q.params.len()).map(|i| format!("&p{i}")).collect::<Vec<_>>().join(", ");
        s + &call(&format!("&[{a}]")) + " }"
    }
    fn query(&mut self, table: &str, cond: Option<&Expr>, env: &mut Env, pos: Pos) -> Option<(Q, String)> {
        if env.pure { self.d("K002", "", pos, "a fn can't touch the database", "do it in the endpoint and pass the value in"); return None; }
        if !self.tables.contains_key(table) { self.d("K003", "", pos, format!("unknown table `{table}`"), ""); return None; }
        let mut q = Q::default();
        let Some(rule) = self.access(table, Act::Read, None, &mut q, "t", env) else { self.denied(table, "read", env, pos); return None };
        let mut w = rule;
        if let Some(c) = cond {
            q.inner = Some((table.into(), "t".into()));
            let (t, s) = self.sql(c, &mut q, env);
            self.want_bool(&t, c);
            w = format!("{w} AND {s}");
        }
        Some((q, w))
    }

    // ---------- expressions ----------
    fn expr(&mut self, e: &Expr, env: &mut Env) -> (Ty, String) {
        let none = (Ty::Err, "todo!()".to_string());
        match &e.k {
            E::Int(n) => (Ty::Int(Some((*n, *n))), format!("({n}i64)")),
            E::Str(s) => (Ty::Text(None), format!("{}.to_string()", lit(s))),
            E::Bool(b) => (Ty::Bool, b.to_string()),
            E::None => (Ty::None, "None".into()),
            E::OkVal => (Ty::Ok, "()".into()),
            E::Caller => {
                if env.pure { self.d("K002", "", e.pos, "a fn can't use `caller`", "pass the value in"); return none; }
                if env.public { self.d("K103", A01, e.pos, "a public endpoint has no `caller`", "remove `public` so a login is required"); return none; }
                (Ty::Id(self.user.clone()), "caller".into())
            }
            E::Var(n) => match env.vars.iter().rev().find(|v| v.0 == *n) {
                Some((_, t)) => {
                    let t = t.clone();
                    (t, format!("v_{n}.clone()"))
                }
                None => { self.d("K003", "", e.pos, format!("unknown name `{n}`"), "if you mean a field of the row being searched, write it with a dot, like `.status`"); none }
            },
            E::Dot(f) => { self.d("K002", "", e.pos, format!("`.{f}` only makes sense inside `where`"), ""); none }
            E::Field(b, f) => {
                if let E::Var(n) = &b.k { if let Some(v) = self.enums.get(n) {
                    if !v.contains(f) { self.d("K003", "", e.pos, format!("`{n}` has no value `{f}`"), ""); return none; }
                    return (Ty::Enum(n.clone()), format!("E_{n}::V_{f}"));
                } }
                let (t, c) = self.expr(b, env);
                let c = if matches!(b.k, E::Var(_)) { c.trim_end_matches(".clone()").to_string() } else { format!("({c})") };
                match t {
                    Ty::Err => none,
                    Ty::Id(t) if matches!(b.k, E::Caller) && t == self.user => {
                        let Some(ft) = self.field(&t, f) else { self.d("K003", "", e.pos, format!("`{t}` has no field `{f}`"), ""); return none };
                        if ft == Ty::Password { self.d("K201", A04, e.pos, "passwords can never be read", "logins are checked for you"); return none; }
                        self.user_field(f, &ft, env.cond, e.pos);
                        let s = format!("SELECT {} FROM {} t WHERE t.\"id\" = $1::uuid", self.cols(&t, "t."), tbl(&t));
                        (ft, format!("T_{t}::from_row(&cx.one({}, &[&caller]).await?)?.f_{f}", lit(&s)))
                    }
                    Ty::Row(t) => {
                        let Some(ft) = self.field(&t, f) else { self.d("K003", "", e.pos, format!("`{t}` has no field `{f}`"), ""); return none };
                        if ft == Ty::Password { self.d("K201", A04, e.pos, "passwords can never be read", "logins are checked for you"); return none; }
                        if t == self.user { self.user_field(f, &ft, env.cond, e.pos); }
                        (ft, format!("{c}.f_{f}.clone()"))
                    }
                    Ty::Shape(s) => match self.shapes[&s].iter().find(|p| p.name == *f) {
                        Some(p) => (p.ty.clone(), format!("{c}.f_{f}.clone()")),
                        None => { self.d("K003", "", e.pos, format!("`{s}` has no field `{f}`"), ""); none }
                    },
                    Ty::Opt(_) => { self.d("K401", A10, e.pos, "this may be missing, and that case is not handled", "add `else fail 404 \"Not found\"` where the value is created"); none }
                    Ty::Id(t) => { self.d("K109", A01, e.pos, format!("this is only the id of a `{t}`"), format!("load it with `find {t}(...) else fail 404`, so its rules are checked")); none }
                    t => { self.d("K002", "", e.pos, format!("{} has no field `{f}`", tname(&t)), ""); none }
                }
            }
            E::List(_) => { self.d("K002", "", e.pos, "lists like this only work inside a component", ""); none }
            E::Ask(..) => { self.d("K002", "", e.pos, "`call` is for components, which run in the browser", "here you can use the database directly"); none }
            E::Not(a) => { let (t, c) = self.expr(a, env); self.want_bool(&t, a); (Ty::Bool, format!("(!{c})")) }
            E::Neg(a) => {
                let (t, c) = self.expr(a, env);
                if !matches!(t, Ty::Int(_) | Ty::Money(_) | Ty::Err) { self.d("K002", "", e.pos, format!("can't negate {}", tname(&t)), ""); }
                (base(&t), format!("rt::sub(0, {c})?"))
            }
            E::Bin(op @ (Op::And | Op::Or), a, b) => {
                let (ta, ca) = self.expr(a, env);
                let (tb, cb) = self.expr(b, env);
                self.want_bool(&ta, a);
                self.want_bool(&tb, b);
                (Ty::Bool, format!("({ca} {} {cb})", if *op == Op::And { "&&" } else { "||" }))
            }
            E::Bin(op @ (Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod), a, b) => {
                let (ta, ca) = self.expr(a, env);
                let (tb, cb) = self.expr(b, env);
                if ta == Ty::Err || tb == Ty::Err { return none; }
                if sealed(&ta) || sealed(&tb) { self.d("K201", A04, e.pos, "a secret can't be combined with other values", "secrets can only be stored, or checked with matches(secret, input)"); return none; }
                if matches!(ta, Ty::Opt(_)) || matches!(tb, Ty::Opt(_)) { self.d("K401", A10, e.pos, "one side may be missing, and that case is not handled", "add `else fail ...` or `else <value>` first"); return none; }
                let f = match op { Op::Add => "add", Op::Sub => "sub", Op::Mul => "mul", Op::Div => "div", _ => "rem" };
                let t = match (base(&ta), base(&tb), op) {
                    (Ty::Int(_), Ty::Int(_), _) => Ty::Int(None),
                    (Ty::Money(_), Ty::Money(_), Op::Add | Op::Sub) | (Ty::Money(_), Ty::Int(_), Op::Mul | Op::Div) | (Ty::Int(_), Ty::Money(_), Op::Mul) => Ty::Money(None),
                    (Ty::Text(_), Ty::Text(_), Op::Add) => return (Ty::Text(None), format!("rt::cat({ca}, {cb})?")),
                    _ => { self.d("K002", "", e.pos, format!("this doesn't work on {} and {}", tname(&ta), tname(&tb)), ""); return none; }
                };
                (t, format!("rt::{f}({ca}, {cb})?"))
            }
            E::Bin(op, a, b) => {
                self.decides(e, env);
                let old = std::mem::replace(&mut env.cond, true);
                let (ta, ca) = self.expr(a, env);
                let (tb, cb) = self.expr(b, env);
                env.cond = old;
                if (ta == Ty::Email || tb == Ty::Email) && !self.mails() { self.d("K107", A07, e.pos, "email addresses are not verified, so they can't decide anything", "compare ids, or a role an admin sets"); }
                if ta == Ty::None || tb == Ty::None {
                    let (t, c) = if ta == Ty::None { (tb, cb) } else { (ta, ca) };
                    if !matches!(t, Ty::Opt(_) | Ty::Err) { self.d("K002", "", e.pos, format!("{} is never none", tname(&t)), ""); }
                    return match op { Op::Eq => (Ty::Bool, format!("({c}).is_none()")), Op::Ne => (Ty::Bool, format!("({c}).is_some()")),
                        _ => { self.d("K002", "", e.pos, "none can only be compared with `is` or `is not`", ""); none } };
                }
                if matches!(ta, Ty::Opt(_)) || matches!(tb, Ty::Opt(_)) { self.d("K401", A10, e.pos, "one side may be missing, and that case is not handled", "add `else fail ...` or `else <value>` first"); return none; }
                self.comparable(*op, &ta, a, &tb, b, e.pos);
                let s = match op { Op::Eq => "==", Op::Ne => "!=", Op::Lt => "<", Op::Le => "<=", Op::Gt => ">", _ => ">=" };
                (Ty::Bool, format!("({ca} {s} {cb})"))
            }
            E::Call(n, args) => self.call(e, n, args, env),
            E::ElseFail(a, st, m) => {
                let (t, c) = self.expr(a, env);
                match t { Ty::Opt(t) => (*t, format!("rt::some({c}, {st}, {})?", lit(m))), Ty::Err => none,
                    _ => { self.d("K002", "", e.pos, "this value is never missing, so `else` does nothing", "remove the `else`"); none } }
            }
            E::ElseVal(a, b) => {
                let (t, c) = self.expr(a, env);
                let (tb, cb) = self.expr(b, env);
                match t { Ty::Opt(t) => { let cb = self.fit(&t, &tb, b, cb); let t = Box::new(match (&*t, &tb) { (Ty::Int(None), _) | (_, Ty::Int(None)) => base(&t), _ => *t }); (*t, format!("match {c} {{ Some(x) => x, None => {cb} }}")) } Ty::Err => none,
                    _ => { self.d("K002", "", e.pos, "this value is never missing, so `else` does nothing", "remove the `else`"); none } }
            }
            E::Shape(n, fs) => {
                let Some(def) = self.shapes.get(n).cloned() else { self.d("K003", "", e.pos, format!("unknown shape `{n}`"), ""); return none };
                let mut out = vec![];
                for (f, x, p) in fs {
                    let (t, c) = self.expr(x, env);
                    match def.iter().find(|d| d.name == *f) { Some(d) => { let c = self.fit(&d.ty, &t, x, c); out.push(format!("f_{f}: {c}")); }
                        None => self.d("K003", "", *p, format!("`{n}` has no field `{f}`"), "") }
                }
                for d in &def { if fs.iter().filter(|f| f.0 == d.name).count() != 1 { self.d("K002", "", e.pos, format!("`{}` must be given exactly once", d.name), ""); } }
                (Ty::Shape(n.clone()), format!("S_{n} {{ {} }}", out.join(", ")))
            }
            E::FindId(t, id) => {
                let cond = Expr { k: E::Bin(Op::Eq, Box::new(Expr { k: E::Dot("id".into()), pos: id.pos }), id.clone()), pos: id.pos };
                self.find(t, &cond, env, e.pos)
            }
            E::FindWhere(t, c) => self.find(t, c, env, e.pos),
            E::Exists(t, c) => {
                let Some((q, w)) = self.query(t, Some(c), env, e.pos) else { return none };
                let s = format!("SELECT count(*) FROM (SELECT 1 FROM {} t WHERE {w} LIMIT 1) x", tbl(t));
                (Ty::Bool, Self::run(&q, 0, |a| format!("cx.int({}, {a}).await? > 0", lit(&s))))
            }
            E::Count(t, c) => {
                let Some((q, w)) = self.query(t, c.as_deref(), env, e.pos) else { return none };
                let s = format!("SELECT count(*) FROM {} t WHERE {w}", tbl(t));
                (Ty::Int(None), Self::run(&q, 0, |a| format!("cx.int({}, {a}).await?", lit(&s))))
            }
            E::Sum(t, f, c) => {
                let Some((q, w)) = self.query(t, c.as_deref(), env, e.pos) else { return none };
                let ty = match self.field(t, f).map(|t| base(&t)) { Some(t @ (Ty::Int(_) | Ty::Money(_))) => t,
                    Some(_) => { self.d("K002", "", e.pos, format!("`{f}` is not a number"), ""); return none }
                    None => { self.d("K003", "", e.pos, format!("`{t}` has no field `{f}`"), ""); return none } };
                let s = format!("SELECT COALESCE(SUM(t.\"{f}\"), 0)::bigint FROM {} t WHERE {w}", tbl(t));
                (ty, Self::run(&q, 0, |a| format!("cx.int({}, {a}).await?", lit(&s))))
            }
            E::All { table, cond, order, limit, page } => {
                let Some(lim) = limit else {
                    self.d("K302", A06, e.pos, "this list has no limit, so one request could load the whole table", format!("add `limit 50` (at most {MAX_LIST})")); return none };
                let Some((mut q, w)) = self.query(table, cond.as_deref(), env, e.pos) else { return none };
                let (lt, lc) = self.expr(lim, env);
                match lt { Ty::Int(Some((a, b))) if a >= 1 && b <= MAX_LIST => {} Ty::Err => {}
                    _ => self.d("K302", A06, lim.pos, "the limit itself is not limited", format!("use a number, or an input like `limit: Int(1..100)` (at most {MAX_LIST})")) }
                let ord = match order {
                    None => "t.\"created_at\" DESC, t.\"id\"".to_string(),
                    Some((f, d)) => {
                        match self.field(table, f) { None => self.d("K003", "", e.pos, format!("`{table}` has no field `{f}`"), ""),
                            Some(t) if sealed(&t) => self.d("K201", A04, e.pos, "sorting by a secret would leak it", "sort by another field"), _ => {} }
                        format!("t.\"{f}\" {}, t.\"id\"", if *d { "DESC" } else { "ASC" })
                    }
                };
                let mut skip = String::new();
                if let Some(p) = page {
                    let (pt, pc) = self.expr(p, env);
                    match pt { Ty::Int(Some((a, b))) if a >= 1 && b <= 100_000 => {} Ty::Err => {} _ => self.d("K302", A06, p.pos, "the page number is not limited", "use an input like `number: Int(1..1000)`, or `(number else 1)`") }
                    let k = q.param(format!("rt::mul(rt::sub({pc}, 1)?, {lc})?"));
                    skip = format!(" OFFSET ${k}::bigint");
                }
                let n = q.param(lc);
                let s = format!("SELECT {} FROM {} t WHERE {w} ORDER BY {ord} LIMIT ${n}::bigint{skip}", self.cols(table, "t."), tbl(table));
                (Ty::List(Box::new(Ty::Row(table.clone()))), Self::run(&q, 0, |a| format!("cx.many({}, {a}).await?.iter().map(T_{table}::from_row).collect::<Result<Vec<_>, _>>()?", lit(&s))))
            }
            E::Insert(t, fs) => self.insert(e, t, fs, env),
            E::Update(v, fs) => self.update(e, v, fs, env),
        }
    }
    fn find(&mut self, t: &str, c: &Expr, env: &mut Env, pos: Pos) -> (Ty, String) {
        let Some((q, w)) = self.query(t, Some(c), env, pos) else { return (Ty::Err, "todo!()".into()) };
        let s = format!("SELECT {} FROM {} t WHERE {w} ORDER BY t.\"created_at\", t.\"id\" LIMIT 1", self.cols(t, "t."), tbl(t));
        (Ty::Opt(Box::new(Ty::Row(t.into()))), Self::run(&q, 0, |a| format!("cx.maybe({}, {a}).await?.as_ref().map(T_{t}::from_row).transpose()?", lit(&s))))
    }
    fn call(&mut self, e: &Expr, n: &str, args: &[Expr], env: &mut Env) -> (Ty, String) {
        let none = (Ty::Err, "todo!()".to_string());
        let v: Vec<(Ty, String)> = args.iter().map(|a| self.expr(a, env)).collect();
        if v.iter().any(|x| x.0 == Ty::Err) { return none; }
        let count = |c: &mut C, k: usize| { let ok = v.len() == k; if !ok { c.d("K002", "", e.pos, format!("`{n}` takes {k} value(s)"), ""); } ok };
        match n {
            "now" => { if count(self, 0) { (Ty::DateTime, "cx_now".into()) } else { none } }
            "today" => { if count(self, 0) { (Ty::Date, "rt::day_of(cx_now)".into()) } else { none } }
            "contains" => {
                if !count(self, 2) { return none; }
                let (a, b) = (self.fit(&Ty::Text(None), &v[0].0, &args[0], v[0].1.clone()), self.fit(&Ty::Text(None), &v[1].0, &args[1], v[1].1.clone()));
                (Ty::Bool, format!("({a}).to_lowercase().contains(&({b}).to_lowercase())"))
            }
            "len" if v.len() == 1 && matches!(v[0].0, Ty::List(_)) => (Ty::Int(None), format!("(({}).len() as i64)", v[0].1)),
            "len" | "lower" => {
                if !count(self, 1) { return none; }
                let c = self.fit(&Ty::Text(None), &v[0].0, &args[0], v[0].1.clone());
                if n == "len" { (Ty::Int(None), format!("(({c}).chars().count() as i64)")) } else { (Ty::Text(None), format!("({c}).to_lowercase()")) }
            }
            "matches" => {
                self.guesses = true;
                if !count(self, 2) { return none; }
                if !matches!(v[0].0, Ty::Secret(_)) { self.fit(&Ty::Secret(Box::new(Ty::Text(None))), &if matches!(v[0].0, Ty::Opt(_)) { v[0].0.clone() } else { Ty::Bool }, &args[0], String::new()); }
                if !matches!(v[1].0, Ty::Secret(_) | Ty::Text(_)) { self.fit(&Ty::Text(None), &v[1].0, &args[1], String::new()); }
                let b = if matches!(v[1].0, Ty::Secret(_)) { v[1].1.clone() } else { format!("rt::Secret::new({})", v[1].1) };
                (Ty::Bool, format!("rt::matches(&{}, &{b})", v[0].1))
            }
            _ => {
                let Some(i) = self.funcs.iter().position(|f| f.0 == n) else {
                    if self.p.funcs.iter().any(|f| f.name == n) {
                        self.d("K303", A06, e.pos, format!("`{n}` is used before it is defined"), "a fn can only call fns written above it. This rules out endless recursion, so every request finishes");
                    } else { self.d("K003", "", e.pos, format!("unknown function `{n}`"), "built in: now(), today(), len(text), lower(text), contains(text, part), matches(secret, input)"); }
                    return none;
                };
                if i >= env.fns { self.d("K303", A06, e.pos, format!("`{n}` is used before it is defined"), "a fn can only call fns written above it"); return none; }
                let (_, ps, r) = self.funcs[i].clone();
                if self.fn_guess.contains(n) { self.guesses = true; }
                if !count(self, ps.len()) { return none; }
                let a: Vec<String> = ps.iter().zip(&v).zip(args).map(|((p, x), a)| self.fit(p, &x.0, a, x.1.clone())).collect();
                (r, format!("fn_{n}(cx_now, {})?", a.join(", ")))
            }
        }
    }
    fn writable(&mut self, env: &Env, pos: Pos) -> bool {
        if env.pure { self.d("K002", "", pos, "a fn can't touch the database", "do it in the endpoint"); return false; }
        if env.get { self.d("K501", A01, pos, "a `get` endpoint can't change data", "use post, put, patch or delete. Links, previews and other sites can trigger a get"); }
        true
    }
    /// Validate, convert and bind one column value. Returns (setup code, bind expression).
    fn column(&mut self, table: &str, f: &Field, e: &Expr, env: &mut Env, id: &str) -> (String, String) {
        let (t, c) = self.expr(e, env);
        let c = self.fit(&f.ty, &t, e, c);
        let v = format!("c_{}", f.name);
        let mut s = format!("let {v}: {} = {c}; ", self.rty(&f.ty));
        let ck = match unopt(&f.ty) { Ty::Int(Some((a, b))) | Ty::Money(Some((a, b))) => format!("rt::ck_int(*x, {a}, {b}, {})?; ", lit(&f.name)),
            Ty::Text(Some((a, b))) => format!("rt::ck_text(x, {a}, {b}, {})?; ", lit(&f.name)),
            Ty::Secret(i) => match **i { Ty::Text(Some((a, b))) => format!("rt::ck_text(x.expose(), {a}, {b}, {})?; ", lit(&f.name)), _ => String::new() }, _ => String::new() };
        let opt = matches!(f.ty, Ty::Opt(_));
        if !ck.is_empty() { s += &if opt { format!("if let Some(x) = &{v} {{ {ck} }} ") } else { format!("{{ let x = &{v}; {ck} }} ") }; }
        if let Ty::Secret(_) = unopt(&f.ty) {
            let l = lit(&format!("{table}.{}", f.name));
            s += &if opt { format!("let {v} = match &{v} {{ Some(x) => Some(rt::seal(x, {l}, {id})?), None => None }}; ") } else { format!("let {v} = rt::seal(&{v}, {l}, {id})?; ") };
        }
        let b = self.bind(&f.ty, &v);
        (s, b)
    }
    fn insert(&mut self, e: &Expr, t: &str, fs: &Fields, env: &mut Env) -> (Ty, String) {
        let none = (Ty::Err, "todo!()".to_string());
        if !self.writable(env, e.pos) { return none; }
        let Some(table) = self.tables.get(t).cloned() else { self.d("K003", "", e.pos, format!("unknown table `{t}`"), ""); return none };
        if t == self.user { self.d("K108", A07, e.pos, "accounts can only be made through signup", "list the extra fields in `auth { signup(...) }`"); return none; }
        let mut s = String::from("{ let id = rt::new_id(); ");
        let (mut cols, mut vals) = (vec!["\"id\"".to_string()], vec!["id".to_string()]);
        for (i, (n, _, p)) in fs.iter().enumerate() {
            if !table.fields.iter().any(|f| f.name == *n) { self.d("K003", "", *p, format!("`{t}` has no field `{n}`"), ""); }
            if fs[..i].iter().any(|f| f.0 == *n) { self.d("K004", "", *p, format!("`{n}` is given twice"), ""); }
        }
        for f in &table.fields {
            let given = fs.iter().find(|x| x.0 == f.name);
            let auto = matches!(&f.default, Some(d) if matches!(d.k, E::Caller));
            let x = match (given, &f.default) {
                (Some(g), _) if auto => { self.d("K106", A01, g.2, format!("`{}` is always the logged-in user and can't be set by hand", f.name), "remove it"); continue }
                (Some(g), _) => &g.1,
                (None, Some(d)) => d,
                (None, None) if matches!(f.ty, Ty::Opt(_)) => continue,
                (None, None) => { self.d("K002", "", e.pos, format!("`{}` is missing", f.name), ""); continue }
            };
            let (code, b) = self.column(t, f, x, env, "id");
            s += &code;
            // Pointing at a row you can't see is refused, so ids can't be used to attach to other people's data.
            if let (Ty::Id(r), false) = (unopt(&f.ty).clone(), auto) {
                if !matches!(x.k, E::Caller) {
                    let only_me = |e: &Expr| matches!(&e.k, E::Bin(Op::Eq, a, b) if matches!((&a.k, &b.k), (E::Var(v), E::Caller) | (E::Caller, E::Var(v)) if v == "id"));
                    let seen: Vec<&Allow> = self.tables[&r].allows.iter().filter(|a| a.act == Act::Read && (!env.public || a.who == Who::Public) && a.only.as_ref().map_or(true, |o| *o == env.at)).collect();
                    if r == self.user && !seen.is_empty() && seen.iter().all(|a| a.cond.as_ref().map_or(false, only_me)) {
                        self.d("K112", A01, given.map_or(e.pos, |g| g.2), format!("people can only see themselves here, so `{}` could never be anyone else", f.name), format!("to let them add others by id, write this in `{r}`: `allow read for any login only in {}`. For themselves only, use `caller`", env.at));
                    }
                    let mut q = Q::default();
                    q.param("rid".into());
                    if let Some(w) = self.access(&r, Act::Read, None, &mut q, "t", env) {
                        let sq = format!("SELECT count(*) FROM {} t WHERE t.\"id\" = $1::uuid AND {w}", tbl(&r));
                        let run = Self::run(&q, 0, |a| format!("if cx.int({}, {a}).await? == 0 {{ return Err(rt::fail(404, \"Not found\")); }}", lit(&sq)));
                        s += &if matches!(f.ty, Ty::Opt(_)) { format!("if let Some(rid) = c_{} {run} ", f.name) } else { format!("{{ let rid = c_{}; {run} }} ", f.name) };
                    } else { self.denied(&r, "read", env, given.map_or(e.pos, |g| g.2)); }
                }
            }
            cols.push(format!("\"{}\"", f.name));
            vals.push(b);
        }
        let ph: Vec<String> = (1..=vals.len()).map(|i| format!("${i}")).collect();
        let sq = format!("INSERT INTO {} ({}) VALUES ({}) RETURNING {}", tbl(t), cols.join(", "), ph.join(", "), self.cols(t, ""));
        for (i, v) in vals.iter().enumerate() { let _ = write!(s, "let b{i} = {v}; "); }
        let refs: Vec<String> = (0..vals.len()).map(|i| format!("&b{i}")).collect();
        let _ = write!(s, "let row = cx.one({}, &[{}]).await?; ", lit(&sq), refs.join(", "));
        let mut q = Q::default();
        q.param("id".into());
        match self.access(t, Act::Create, None, &mut q, "t", env) {
            Some(w) => { let sq = format!("SELECT count(*) FROM {} t WHERE t.\"id\" = $1::uuid AND {w}", tbl(t));
                s += &Self::run(&q, 0, |a| format!("if cx.int({}, {a}).await? == 0 {{ return Err(rt::denied()); }}", lit(&sq))); }
            None => self.denied(t, "create", env, e.pos),
        }
        let _ = write!(s, " cx.audit(\"create\", {}, id); T_{t}::from_row(&row)? }}", lit(t));
        (Ty::Row(t.into()), s)
    }
    fn row_var(&mut self, v: &str, env: &Env, pos: Pos) -> Option<String> {
        match env.vars.iter().rev().find(|x| x.0 == v).map(|x| x.1.clone()) {
            Some(Ty::Row(t)) => Some(t), Some(Ty::Err) => None,
            Some(Ty::Opt(_)) => { self.d("K401", A10, pos, format!("`{v}` may be missing"), "add `else fail 404` where it is found"); None }
            Some(t) => { self.d("K002", "", pos, format!("`{v}` is {}, not a row", tname(&t)), "find the row first, then use its name here"); None }
            None => { self.d("K003", "", pos, format!("unknown name `{v}`"), "find the row first: `let x = find Thing(id) else fail 404`"); None }
        }
    }
    fn update(&mut self, e: &Expr, v: &str, fs: &Fields, env: &mut Env) -> (Ty, String) {
        let none = (Ty::Err, "todo!()".to_string());
        if !self.writable(env, e.pos) { return none; }
        let Some(t) = self.row_var(v, env, e.pos) else { return none };
        if fs.is_empty() { self.d("K002", "", e.pos, "nothing to update", ""); return none; }
        let mut q = Q::default();
        q.param("id".into());
        let (mut s, mut sets, mut rules) = (format!("{{ let id = v_{v}.f_id; "), vec![], vec![]);
        for (n, x, p) in fs {
            let Some(f) = self.tables[&t].fields.iter().find(|f| f.name == *n).cloned() else { self.d("K003", "", *p, format!("`{t}` can't change `{n}`"), ""); continue };
            if f.ty == Ty::Password { self.d("K203", A07, *p, "passwords are changed through /auth/password", ""); continue; }
            let (code, b) = self.column(&t, &f, x, env, "id");
            s += &code;
            let i = q.param(b);
            sets.push(format!("\"{n}\" = ${i}"));
            match self.access(&t, Act::Update, Some(n), &mut q, "t", env) {
                Some(w) => if !rules.contains(&w) { rules.push(w) },
                None => { let (m, h) = if env.public { (format!("nobody without a login may change `{t}.{n}`"), "remove `public` from the endpoint".to_string()) }
                    else { (format!("no rule lets anyone change `{t}.{n}`"), format!("add `{n}` to an `allow update(...)` rule, if it should be changeable")) };
                    self.d("K101", A01, *p, m, h); }
            }
        }
        let sq = format!("UPDATE {} t SET {} WHERE t.\"id\" = $1 AND {} RETURNING {}", tbl(&t), sets.join(", "), rules.join(" AND "), self.cols(&t, "t."));
        s += &Self::run(&q, 0, |a| format!("let row = cx.maybe({}, {a}).await?.ok_or_else(rt::denied)?; cx.audit(\"update\", {}, id); T_{t}::from_row(&row)?", lit(&sq), lit(&t)));
        (Ty::Row(t), s + " }")
    }

    // ---------- statements ----------
    fn block(&mut self, b: &[Stmt], env: &mut Env) -> String {
        let keep = env.vars.len();
        let mut o = String::new();
        let mut done = false;
        for s in b {
            if done { self.d("K005", "", s.pos, "this line can never run", "remove it"); break; }
            match &s.k {
                S::Let(n, e) => {
                    let (t, c) = self.expr(e, env);
                    if matches!(t, Ty::None | Ty::Ok) { self.d("K002", "", e.pos, "this has no useful value", ""); }
                    if env.vars.iter().any(|v| v.0 == *n) { self.d("K004", "", s.pos, format!("`{n}` already exists"), "pick another name"); }
                    let _ = writeln!(o, "let v_{n} = {c};");
                    let src = self.sources(e, env);
                    env.from.insert(n.clone(), src);
                    env.vars.push((n.clone(), t));
                }
                S::If(c, a, b) => {
                    env.cond = true;
                    self.decides(c, env);
                    let (t, cc) = self.expr(c, env);
                    env.cond = false;
                    self.want_bool(&t, c);
                    let (x, y) = (self.block(a, env), self.block(b, env));
                    let _ = writeln!(o, "if ({cc}) {{\n{x}}} else {{\n{y}}}");
                    done = returns(a) && returns(b);
                }
                S::Require(c, n, m) => {
                    env.cond = true;
                    self.decides(c, env);
                    let (t, cc) = self.expr(c, env);
                    env.cond = false;
                    self.want_bool(&t, c);
                    let _ = writeln!(o, "if !({cc}) {{ return Err(rt::fail({n}, {})); }}", lit(m));
                }
                S::Fail(n, m) => { done = true; let _ = writeln!(o, "return Err(rt::fail({n}, {}));", lit(m)); }
                S::Return(e) if !env.page => {
                    done = true;
                    let (t, c) = self.expr(e, env);
                    let want = env.ret.clone();
                    let c = self.fit(&want, &t, e, c);
                    let j = if env.pure { format!("return Ok({c});") } else { format!("let r: {} = {c}; return Ok({});", self.rty(&want), self.json(&want, "r")) };
                    let _ = writeln!(o, "{j}");
                }
                S::Delete(v) => {
                    if !self.writable(env, s.pos) { continue; }
                    let Some(t) = self.row_var(v, env, s.pos) else { continue };
                    let mut q = Q::default();
                    q.param("id".into());
                    match self.access(&t, Act::Delete, None, &mut q, "t", env) {
                        Some(w) => { let sq = format!("DELETE FROM {} t WHERE t.\"id\" = $1 AND {w} RETURNING t.\"id\"", tbl(&t));
                            let r = Self::run(&q, 0, |a| format!("cx.maybe({}, {a}).await?.ok_or_else(rt::denied)?; cx.audit(\"delete\", {}, id);", lit(&sq), lit(&t)));
                            let _ = writeln!(o, "{{ let id = v_{v}.f_id; {r} }}"); }
                        None => self.denied(&t, "delete", env, s.pos),
                    }
                }
                S::Log(m, v) => {
                    if env.pure { self.d("K002", "", s.pos, "a fn can't write logs", "log from the endpoint"); }
                    let mut a = vec![];
                    for e in v {
                        let (t, c) = self.expr(e, env);
                        if sealed(&t) { self.d("K201", A09, e.pos, "a secret can't be written to the log", "remove it"); continue; }
                        if has_email(&t) { self.d("K601", A09, e.pos, "an email address is personal data and can't be written to the log", "log the user's id instead"); continue; }
                        if matches!(t, Ty::Row(_) | Ty::Shape(_) | Ty::List(_) | Ty::Ok | Ty::None) { self.d("K601", A09, e.pos, format!("a whole {} can't be logged", tname(&t)), "log only the fields you need"); continue; }
                        if t != Ty::Err { a.push(self.json(&t, &c)); }
                    }
                    let _ = writeln!(o, "cx.log({}, vec![{}]);", lit(m), a.join(", "));
                }
                S::Styled(st, i) => {
                    let l: Vec<String> = st.iter().map(|(n, c)| { self.style_ok(n, s.pos); let on = match c { None => "true".into(), Some(c) => { let (t, x) = self.expr(c, env); self.want_bool(&t, c); x } }; format!("({}, {on})", lit(&format!("s_{n}"))) }).collect();
                    let _ = writeln!(o, "{{ let l = [{}]; h.look(&l); }}", l.join(", "));
                    o += &self.block(std::slice::from_ref(&**i), env);
                }
                S::Show(n, args, on, pos) => {
                    let Some((ps, login)) = self.comps.get(n).map(|c| (c.params.clone(), c.login)) else { self.no_comp(n, *pos); continue };
                    self.live = true;
                    if !on.is_empty() { self.d("K002", "", *pos, "only a component can react to `on`", ""); }
                    if let (true, Some(_)) = (env.public, login) { self.d("K103", A01, *pos, format!("`{n}` calls an endpoint that needs a login, but this page is public"), "remove `public` from the page, or make that endpoint public if everyone should use it"); }
                    let mut j = vec![];
                    for (f, x, p) in args { let (t, c) = self.expr(x, env); match ps.iter().find(|w| w.0 == *f) { Some(w) => { let c = self.fit(&w.1, &t, x, c); j.push(format!("{}: ({{ let x: {} = {c}; {} }})", lit(f), self.rty(&w.1), self.json(&w.1, "x"))); } None => self.d("K003", "", *p, format!("`{n}` has no input `{f}`"), "") } }
                    for w in &ps { if !args.iter().any(|a| a.0 == w.0) { if matches!(w.1, Ty::Opt(_)) { j.push(format!("{}: rt::Value::Null", lit(&w.0))); } else { self.d("K002", "", *pos, format!("`{n}` needs `{}`", w.0), ""); } } }
                    let _ = writeln!(o, "{{ let v = rt::json!({{ {} }}); h.island({}, &v); }}", j.join(", "), lit(n));
                }
                S::State(..) | S::OnStart(_) | S::Every(..) | S::Button(..) | S::Input(..) | S::Set(..) | S::Call(..) | S::Go(..) | S::Send(..) => self.d("K002", "", s.pos, "this only works inside a component", "write a `component`, and put it on the page with `show`"),
                S::Title(v) | S::Heading(v) | S::Text(v) => {
                    let t = self.words(v, env);
                    let _ = writeln!(o, "{{ let s = {t}; h.{}(&s); }}", match &s.k { S::Title(_) => "title", S::Heading(_) => "heading", _ => "text" });
                }
                S::Box(k, b) => { let b = self.block(b, env); let _ = writeln!(o, "h.open({});\n{b}h.close();", lit(k)); }
                S::For(n, e, b, none) => {
                    let (t, c) = self.expr(e, env);
                    let t = match t { Ty::List(t) => *t, Ty::Err => Ty::Err, t => { self.d("K002", "", e.pos, format!("{} is not a list", tname(&t)), "loop over something like `all Thing limit 50`"); Ty::Err } };
                    if env.vars.iter().any(|v| v.0 == *n) { self.d("K004", "", s.pos, format!("`{n}` already exists"), "pick another name"); }
                    let empty = self.block(none, env);
                    let src = self.sources(e, env);
                    env.from.insert(n.clone(), src);
                    env.vars.push((n.clone(), t));
                    let b = self.block(b, env);
                    env.vars.pop();
                    let _ = writeln!(o, "{{ let list = {c}; if list.is_empty() {{ {empty} }} for v_{n} in list {{\n{b}}} }}");
                }
                S::Link(v, to) => {
                    let t = self.words(v, env);
                    let _ = match to { Goto::Web(u) => writeln!(o, "{{ let s = {t}; h.web_link(&s, {}); }}", lit(u)),
                        Goto::Page(p, a) => { let u = self.url(p, a, env, s.pos); writeln!(o, "{{ let s = {t}; let u = {u}; h.link(&s, &u); }}") } };
                }
                S::Form { kind, path, items, button, then } => { let f = self.form(kind, path, items, button.as_deref(), then.as_deref(), env, s.pos); o += &f; }
                S::Return(_) => self.d("K002", "", s.pos, "a page shows things, it doesn't return them", "use title, heading, text, link, card, row, for or form"),
                S::Do(e) => { let (_, c) = self.expr(e, env); let _ = writeln!(o, "let _ = {c};"); }
            }
        }
        env.vars.truncate(keep);
        o
    }

    // ---------- pages ----------
    /// Values become escaped text. There is no way to say "this is already HTML".
    fn show(&mut self, t: &Ty, c: &str, pos: Pos) -> String {
        match t {
            Ty::Text(_) | Ty::Email => c.into(), Ty::Int(_) | Ty::Id(_) => format!("({c}).to_string()"), Ty::Money(_) => format!("rt::cash({c})"), Ty::Bool => format!("rt::yes({c})"),
            Ty::DateTime => format!("rt::when({c})"), Ty::Date => format!("rt::day({c})"), Ty::Enum(_) => format!("rt::nice(({c}).as_str())"), Ty::Err => "String::new()".into(),
            Ty::Opt(i) if !sealed(t) => { let x = self.show(i, "x", pos); format!("match {c} {{ Some(x) => {x}, None => String::new() }}") }
            t if sealed(t) => { self.d("K201", A04, pos, "a secret can't be shown on a page", "remove it, or check it with matches(secret, input)"); "String::new()".into() }
            t => { self.d("K002", "", pos, format!("a whole {} can't be shown at once", tname(t)), "show its fields one by one"); "String::new()".into() }
        }
    }
    fn words(&mut self, v: &[Expr], env: &mut Env) -> String {
        let p: Vec<String> = v.iter().map(|e| { let (t, c) = self.expr(e, env); self.show(&t, &c, e.pos) }).collect();
        format!("[{}].join(\" \")", p.join(", "))
    }
    pub fn page_at(&mut self, path: &str, pos: Pos) -> Option<Route> {
        if path == "/_account" || path == "/_forgot" && self.mails() { return Some(Route { at_most: None, public: false, method: "page".into(), path: path.into(), params: vec![], ret: Ty::Ok, body: vec![], pos }); }
        let r = self.p.routes.iter().find(|r| r.method == "page" && r.path == path).cloned();
        if r.is_none() { self.d("K003", "", pos, format!("there is no page `{path}`"), "write the path exactly as the page declares it, like /things/:id"); }
        r
    }
    fn url(&mut self, path: &str, args: &Fields, env: &mut Env, pos: Pos) -> String {
        let Some(page) = self.page_at(path, pos) else { return "String::new()".into() };
        let mut got: HashMap<String, String> = HashMap::new();
        for (n, e, p) in args {
            let (t, c) = self.expr(e, env);
            let Some(par) = page.params.iter().find(|x| x.name == *n) else { self.d("K003", "", *p, format!("`{path}` has no input `{n}`"), ""); continue };
            if sealed(&t) { self.d("K202", A04, *p, "a secret can't be put in a link, because addresses are saved in logs and history", "remove it"); continue; }
            let want = self.resolve(&par.ty, par.pos, false);
            let c = self.fit(&want, &t, e, c);
            let raw = |t: &Ty, c: &str| match t { Ty::Enum(_) => format!("({c}).as_str().to_string()"), Ty::DateTime => format!("rt::iso({c})"), _ => format!("({c}).to_string()") };
            got.insert(n.clone(), match &want { Ty::Opt(t) => format!("({c}).map(|x| {})", raw(t, "x")), t => format!("Some({})", raw(t, &c)) });
        }
        for p in &page.params { if !matches!(p.ty, Ty::Opt(_)) && !got.contains_key(&p.name) { self.d("K002", "", pos, format!("the link needs `{}`", p.name), format!("write `to {path} ({}: ...)`", p.name)); } }
        let mut s = String::from("{ let mut u = rt::Url::new(); ");
        for seg in path.trim_start_matches('/').split('/') {
            if let Some(n) = seg.strip_prefix(':') { let _ = write!(s, "u.seg({}); ", got.remove(n).unwrap_or("None".into())); } else { let _ = write!(s, "u.fixed({}); ", lit(seg)); }
        }
        let mut rest: Vec<_> = got.into_iter().collect();
        rest.sort();
        for (n, c) in rest { let _ = write!(s, "u.query({}, {c}); ", lit(&n)); }
        s + "u.done() }"
    }
    #[allow(clippy::too_many_arguments)]
    fn form(&mut self, kind: &str, path: &str, items: &[Item], button: Option<&str>, then: Option<&str>, env: &mut Env, pos: Pos) -> String {
        let mut max_secs = None;
        let (action, params, public) = match kind {
            "login" => { max_secs = Some(()); ("login".to_string(), { let mut v = vec![("email".to_string(), Ty::Email), ("password".into(), Ty::Password)]; if self.p.auth.as_ref().map_or(false, |a| a.two_step) { v.push(("code".into(), Ty::Opt(Box::new(Ty::Text(Some((6, 20))))))); } v }, true) }
            "logout" => { if env.public { self.d("K103", A01, pos, "nobody is logged in on a public page", "put the logout form on another page or in the menu"); } ("logout".into(), vec![], false) }
            "signup" => {
                let user = self.tables[&self.user].clone();
                let Some(names) = self.p.auth.as_ref().and_then(|a| a.signup.clone()) else { self.d("K003", "", pos, "signup is turned off", "add `signup(...)` to the auth block"); return String::new() };
                let mut v = vec![("email".to_string(), Ty::Email), ("password".into(), Ty::Password)];
                v.extend(names.iter().filter_map(|n| user.fields.iter().find(|f| f.name == *n)).map(|f| (f.name.clone(), f.ty.clone())));
                ("signup".into(), v, true)
            }
            _ => {
                let Some(i) = self.p.routes.iter().position(|r| r.method == kind && r.path == path) else { self.d("K003", "", pos, format!("there is no endpoint `{kind} {path}`"), "write the endpoint first, then the form checks itself against it"); return String::new() };
                if kind == "get" { self.d("K002", "", pos, "a form can't use a `get` endpoint", "link to a page instead"); return String::new(); }
                self.forms.insert(i);
                let r = self.p.routes[i].clone();
                (i.to_string(), r.params.iter().map(|p| (p.name.clone(), self.resolve(&p.ty, p.pos, false))).collect(), r.public)
            }
        };
        if env.public && !public { self.d("K103", A01, pos, "this form needs a login, but the page is public", "remove `public` from the page, or make the endpoint public if everyone should use it"); }
        for (i, it) in items.iter().enumerate() {
            if !params.iter().any(|p| p.0 == it.name) { self.d("K003", "", it.pos, format!("this form has no input `{}`", it.name), ""); }
            if items[..i].iter().any(|x| x.name == it.name) { self.d("K004", "", it.pos, format!("`{}` is listed twice", it.name), ""); }
        }
        // Without `then`, people return to the page they were on.
        let back = match then { Some(p) => { if let Some(r) = self.page_at(p, pos) { if r.params.iter().any(|x| !matches!(x.ty, Ty::Opt(_))) { self.d("K002", "", pos, "`then` needs a page without required inputs", "leave out `then` to stay on this page"); } } lit(p) + ".to_string()" } None => "cx.here.clone()".into() };
        let _ = max_secs;
        let mut o = format!("{{ let back = {back}; h.form(cx, {}, &back); ", lit(&action));
        let mut asks = 0;
        // Questions keep the order written in the form; anything not mentioned follows.
        let mut order: Vec<&(String, Ty)> = items.iter().filter_map(|i| params.iter().find(|p| p.0 == i.name)).collect();
        order.extend(params.iter().filter(|p| !items.iter().any(|i| i.name == p.0)));
        order.sort_by_key(|p| !items.iter().any(|i| i.name == p.0 && i.fixed.is_some()));
        for (n, t) in order {
            let it = items.iter().find(|i| i.name == *n);
            let p = it.map_or(pos, |i| i.pos);
            let raw = |t: &Ty, c: &str| match t { Ty::Enum(_) => format!("({c}).as_str().to_string()"), Ty::Money(_) => format!("rt::plain_cash({c})"), Ty::DateTime => format!("rt::for_input({c})"), _ => format!("({c}).to_string()") };
            let value = |c: &mut C, e: &Expr, env: &mut Env| {
                let (g, code) = c.expr(e, env);
                if sealed(&g) || sealed(t) { c.d("K201", A04, e.pos, "a secret can't be written into a page", "let people type it instead"); return "None".to_string(); }
                let want = if let Ty::Opt(_) = g { Ty::Opt(Box::new(unopt(t).clone())) } else { unopt(t).clone() };
                let code = c.fit(&want, &g, e, code);
                match &want { Ty::Opt(t) => format!("({code}).map(|x| {})", raw(t, "x")), t => format!("Some({})", raw(t, &code)) }
            };
            if let Some(e) = it.and_then(|i| i.fixed.as_ref()) { let v = value(self, e, env); let _ = write!(o, "{{ let v = {v}; h.hidden({}, v); }} ", lit(n)); continue; }
            asks += 1;
            let start = match it.and_then(|i| i.start.as_ref()) { Some(e) => value(self, e, env), None => "None".into() };
            let label = it.and_then(|i| i.label.clone()).unwrap_or_else(|| { if kind == "login" && n == "code" { return "Two-step code, if you use one".into(); } let s = n.replace('_', " "); s[..1].to_uppercase() + &s[1..] });
            let need = !matches!(t, Ty::Opt(_));
            let head = format!("{}, {}, {need}", lit(n), lit(&label));
            if let Some((e, by)) = it.and_then(|i| i.pick.as_ref()) {
                let (lt, c) = self.expr(e, env);
                let row = match (&lt, unopt(t)) { (Ty::List(r), Ty::Id(want)) if matches!(&**r, Ty::Row(x) if x == want) => want.clone(), (Ty::Err, _) => continue,
                    _ => { self.d("K002", "", p, format!("`{n}` can't be picked from {}", tname(&lt)), ""); continue } };
                let Some(ft) = self.field(&row, by) else { self.d("K003", "", p, format!("`{row}` has no field `{by}`"), ""); continue };
                let s = self.show(&ft, &format!("x.f_{by}.clone()"), p);
                let _ = write!(o, "{{ let start = {start}; let list: Vec<(String, String)> = ({c}).iter().map(|x| (x.f_id.to_string(), {s})).collect(); h.choice({head}, list, start); }} ");
                continue;
            }
            let _ = match unopt(t) {
                Ty::Id(r) => { self.d("K002", "", p, format!("people can't type the id of a `{r}`"), format!("set it with `{n}: value`, or offer a list with `{n} pick from things by name`")); Ok(()) }
                Ty::Enum(e) => { let l: Vec<String> = self.enums[e].iter().map(|v| format!("({}.to_string(), rt::nice({}))", lit(v), lit(v))).collect();
                    write!(o, "{{ let start = {start}; h.choice({head}, vec![{}], start); }} ", l.join(", ")) }
                Ty::Bool if need => write!(o, "{{ let start = {start}; h.tick({}, {}, start); }} ", lit(n), lit(&label)),
                Ty::Bool => write!(o, "{{ let start = {start}; h.choice({head}, vec![(\"true\".to_string(), \"Yes\".to_string()), (\"false\".to_string(), \"No\".to_string())], start); }} "),
                u => {
                    let (k, a, b) = match u { Ty::Text(Some((a, b))) => (if *b > 200 { "long" } else { "text" }, *a, *b), Ty::Int(Some((a, b))) => ("number", *a, *b), Ty::Money(Some((a, b))) => ("money", *a, *b),
                        Ty::Email => ("email", 3, 254), Ty::DateTime => ("datetime-local", 0, 0), Ty::Date => ("date", 0, 0), Ty::Password => (if kind == "login" { "login" } else { "new" }, if kind == "login" { 1 } else { self.p.auth.as_ref().and_then(|a| a.pw_min).unwrap_or(8) }, 256),
                        Ty::Secret(i) => match **i { Ty::Text(Some((a, b))) => ("password", a, b), _ => ("password", 1, 200) }, _ => ("text", 0, 200) };
                    write!(o, "{{ let start = {start}; h.ask({head}, {}, {a}, {b}, start); }} ", lit(k))
                }
            };
        }
        if kind == "login" && self.mails() { o += "h.link(\"Forgot your password?\", \"/_forgot\"); "; }
        let b = button.unwrap_or(match kind { "login" => "Log in", "signup" => "Sign up", "logout" => "Log out", "delete" => "Delete", _ => "Save" });
        let _ = writeln!(o, "h.end_form({}, {}); }}", lit(b), asks == 0);
        o
    }

    // ---------- declarations ----------
    pub fn run_all(&mut self) -> Option<Out> {
        let p0 = Pos { line: 1, col: 1 };
        let mut names = BTreeSet::new();
        let (en, sh, ta) = (self.p.enums.clone(), self.p.shapes.clone(), self.p.tables.clone());
        for (n, pos) in en.iter().map(|x| (&x.0, x.2)).chain(sh.iter().map(|x| (&x.0, x.2))).chain(ta.iter().map(|x| (&x.name, x.pos))) {
            if !names.insert(n.to_lowercase()) { self.d("K004", "", pos, format!("`{n}` is already defined"), ""); }
        }
        for (n, v, pos) in &en {
            if v.iter().collect::<BTreeSet<_>>().len() != v.len() { self.d("K004", "", *pos, format!("`{n}` lists a value twice"), ""); }
            self.enums.insert(n.clone(), v.clone());
        }
        for (n, v, _) in &sh { self.shapes.insert(n.clone(), v.clone()); }
        for t in &ta { self.tables.insert(t.name.clone(), t.clone()); }
        for (n, v, _) in &sh {
            let mut out = vec![];
            for f in v {
                let ty = self.resolve(&f.ty, f.pos, false);
                if sealed(&ty) { self.d("K201", A04, f.pos, "a shape is sent to clients, so it can't hold a secret", "remove this field"); }
                if let Ty::Shape(_) = unopt(&ty) { self.d("K002", "", f.pos, "a shape can't contain another shape directly", ""); }
                if let Ty::List(i) = &ty { if matches!(**i, Ty::Shape(_)) { self.d("K002", "", f.pos, "a shape can't contain another shape", ""); } }
                out.push(Param { name: f.name.clone(), ty, pos: f.pos });
            }
            self.shapes.insert(n.clone(), out);
        }
        // Settings with security impact must be written down. There are no silent defaults.
        if self.p.name.is_none() { self.d("K006", "", p0, "the app has no name", "add `app \"my-app\"`"); }
        if self.p.rate.is_none() { self.d("K006", A06, p0, "no request limit is set", "add a line like `rate 120 per minute`"); }
        if self.p.timeout.is_none() { self.d("K006", A06, p0, "no request timeout is set", "add a line like `timeout 10 seconds`"); }
        let Some(auth) = self.p.auth.clone() else { self.d("K006", A07, p0, "there is no login setup", "add an `auth User { ... }` block"); return None };
        self.user = auth.table.clone();
        if auth.session_secs.is_none() { self.d("K006", A07, auth.pos, "logins never expire unless you say when", "add a line like `session 12 hours`"); }
        if auth.attempts.is_none() { self.d("K006", A07, auth.pos, "password guessing is not limited", "add a line like `login_attempts 5 per 15 minutes`"); }
        match auth.pw_min { None => self.d("K006", A07, auth.pos, "no minimum password length is set", "add a line like `password_min 12`"),
            Some(n) if !(8..=64).contains(&n) => self.d("K006", A07, auth.pos, "password_min must be between 8 and 64", ""), _ => {} }
        if auth.email_from.is_some() && auth.link_secs.is_none() { self.d("K006", A07, auth.pos, "email links never expire unless you say when", "add a line like `link_expiry 1 hour`"); }
        if self.p.alerts.is_some() && auth.email_from.is_none() { self.d("K006", A09, auth.pos, "alerts need a sender address", "add `email_from \"...\"` to the auth block"); }
        if !self.tables.contains_key(&self.user) { self.d("K003", "", auth.pos, format!("unknown table `{}`", self.user), ""); return None; }

        // columns
        for t in &ta {
            let mut t2 = t.clone();
            for f in &mut t2.fields {
                if f.name == "id" || f.name == "created_at" { self.d("K004", "", f.pos, format!("`{}` is added to every table for you", f.name), "remove it"); }
                f.ty = self.resolve(&f.ty, f.pos, true);
                self.bounded(&f.ty.clone(), f.pos, &f.name);
                if t.fields.iter().filter(|x| x.name == f.name).count() > 1 { self.d("K004", "", f.pos, format!("`{}` is listed twice", f.name), ""); }
                if matches!(unopt(&f.ty), Ty::List(_) | Ty::Shape(_) | Ty::Ok | Ty::Row(_)) { self.d("K002", "", f.pos, format!("a column can't be {}", tname(&f.ty)), "use another table"); }
                if *unopt(&f.ty) == Ty::Password && (t.name != self.user || f.name != "password" || f.ty != Ty::Password) { self.d("K203", A07, f.pos, "Password only belongs in the auth table, as `password: Password`", "for other secrets use Secret<Text(..)>"); }
                if f.any_case && !matches!(unopt(&f.ty), Ty::Text(_) | Ty::Email) { self.d("K002", "", f.pos, format!("`any case` only makes sense for text, and `{}` is {}", f.name, tname(&f.ty)), "remove `any case`"); }
                if f.unique && sealed(&f.ty) { self.d("K201", A04, f.pos, "a secret can't be unique, because that would reveal when two match", "remove `unique`"); }
                if sealed(&f.ty) && f.default.is_some() { self.d("K201", A04, f.pos, "a secret can't have a default written in the code", "remove the default"); }
            }
            self.tables.insert(t.name.clone(), t2);
        }
        let user = self.tables[&self.user].clone();
        if !user.fields.iter().any(|f| f.name == "email" && f.ty == Ty::Email && f.unique) { self.d("K006", A07, user.pos, "the auth table needs `email: Email unique`", ""); }
        if !user.fields.iter().any(|f| f.name == "password" && f.ty == Ty::Password) { self.d("K006", A07, user.pos, "the auth table needs `password: Password`", ""); }

        // rules
        for t in self.tables.clone().values() {
            for f in &t.fields {
                if let Some(d) = &f.default {
                    match &d.k {
                        E::Caller => { if f.ty != Ty::Id(self.user.clone()) { self.d("K002", "", f.pos, format!("only a `{}` field can default to caller", self.user), ""); }
                            if t.name == self.user { self.d("K002", "", f.pos, "the auth table can't default to caller", ""); } }
                        E::Int(_) | E::Str(_) | E::Bool(_) | E::Field(..) | E::None => { let mut env = Env { from: HashMap::new(), vars: vec![], public: true, get: false, pure: true, cond: false, ret: Ty::Ok, fns: 0, page: false, at: String::new() };
                            let (ty, c) = self.expr(d, &mut env); self.fit(&f.ty, &ty, d, c); }
                        E::Call(n, _) if n == "now" && f.ty == Ty::DateTime || n == "today" && f.ty == Ty::Date => {}
                        _ => self.d("K002", "", f.pos, "a default must be a plain value, caller or now()", ""),
                    }
                }
            }
            for u in &t.uniques { for n in u { match self.field(&t.name, n) { None => self.d("K003", "", t.pos, format!("unique(...) names an unknown field `{n}`"), ""),
                Some(ty) if sealed(&ty) => self.d("K201", A04, t.pos, "a secret can't be unique", ""), _ => {} } } if u.is_empty() { self.d("K002", "", t.pos, "unique() is empty", ""); } }
            for a in &t.allows {
                if a.act == Act::Create && t.name == self.user { self.d("K108", A07, a.pos, "accounts can only be made through signup", "remove this rule and use `auth { signup(...) }`"); }
                for f in &a.fields {
                    match t.fields.iter().find(|x| x.name == *f) {
                        None => self.d("K003", "", a.pos, format!("`{}` has no changeable field `{f}`", t.name), ""),
                        Some(x) if x.ty == Ty::Password => self.d("K203", A07, a.pos, "passwords are changed through /auth/password", ""),
                        Some(x) if t.name == self.user && x.name == "email" => self.d("K107", A07, a.pos, "changing a login email needs verification, which this version doesn't have", "remove `email`"),
                        Some(x) if matches!(unopt(&x.ty), Ty::Id(_)) => self.d("K105", A01, a.pos, format!("`{f}` decides who owns this row, so it can't be changed"), "delete the row and create a new one instead"),
                        _ => {}
                    }
                }
                if a.act == Act::Update && a.fields.is_empty() { self.d("K105", A01, a.pos, "this update rule opens no fields", ""); }
                match (&a.cond, a.who) {
                    (None, Who::Rule) => self.d("K102", A01, a.pos, "this rule doesn't say who it is for", "add `if owner is caller`. If you really mean everyone, write `for any login` or `for everyone`"),
                    (Some(c), Who::Rule) if !guarded(c, None, &self.user) => self.d("K102", A01, a.pos, if mentions_caller(c) { "part of this rule lets people in without checking who they are" } else { "this rule never checks who the caller is" },
                        "every side of an `or` must compare something with `caller`. If you really mean everyone, use a separate rule with `for everyone` or `for any login`"),
                    (Some(c), Who::Public) if mentions_caller(c) => self.d("K103", A01, a.pos, "a public rule can't use `caller`, because nobody is logged in", "drop `for everyone`, or drop `caller`"),
                    _ => {}
                }
                if let Some(c) = &a.cond {
                    let mut q = Q { this: Some((t.name.clone(), "t".into())), rule: true, public: a.who == Who::Public, ..Q::default() };
                    let mut env = Env { from: HashMap::new(), vars: vec![], public: false, get: false, pure: false, cond: false, ret: Ty::Ok, fns: 0, page: false, at: String::new() };
                    let (ty, _) = self.sql(c, &mut q, &mut env);
                    self.want_bool(&ty, c);
                }
            }
        }
        for t in self.tables.clone().values() { self.promises(t); }
        for t in self.tables.clone().values() { for a in &t.allows {
            if let Some(o) = &a.only {
                if !self.p.routes.iter().any(|r| format!("{} {}", r.method, r.path) == *o) { self.d("K003", "", a.pos, format!("there is no `{o}`"), "write the endpoint exactly as it is declared"); }
                continue;
            }
            if matches!(a.act, Act::Update | Act::Delete) && a.who != Who::Rule {
                self.d("K110", A01, a.pos, format!("this lets {} {} these rows from any endpoint, now or later", if a.who == Who::Public { "everyone" } else { "any user" }, if a.act == Act::Update { "change" } else { "delete" }), "name the one place it is for, like `only in post /orders`, or check who the caller is");
            }
            if a.act == Act::Create && self.gates.contains(&t.name) && !a.cond.as_ref().map_or(false, vouched) {
                self.d("K110", A01, a.pos, format!("a `{}` row gives access to other tables, and this lets people make their own", t.name), "name the one place it is for, like `only in post /courses/:id/join`, or check that someone in charge adds it, like `team.owner is caller`");
            }
        } }
        // signup
        if let Some(s) = &auth.signup {
            for n in s { match user.fields.iter().find(|f| f.name == *n) { None => self.d("K003", "", auth.pos, format!("signup names an unknown field `{n}`"), ""),
                Some(f) if matches!(n.as_str(), "email" | "password") => self.d("K004", "", auth.pos, format!("`{}` is always part of signup", f.name), "remove it from the list"),
                Some(f) if matches!(unopt(&f.ty), Ty::Id(_)) => self.d("K104", A01, auth.pos, format!("`{n}` links to another table and can't be chosen at signup"), "remove it from the list"), _ => {} } }
            for f in &user.fields { if f.default.is_none() && !matches!(f.ty, Ty::Opt(_)) && f.name != "email" && f.name != "password" && !s.contains(&f.name) {
                self.d("K002", "", f.pos, format!("`{}` has no value at signup", f.name), "give it a default, make it optional with `?`, or list it in signup(...)"); } }
        }
        let order = self.order(&ta);

        // functions
        let mut body = String::new();
        for (i, f) in self.p.funcs.clone().iter().enumerate() {
            let ps: Vec<Ty> = f.params.iter().map(|p| self.resolve(&p.ty, p.pos, false)).collect();
            let ret = self.resolve(&f.ret, f.pos, false);
            if self.funcs.iter().any(|x| x.0 == f.name) || ["contains", "add", "remove", "replace", "now", "today", "len", "lower", "matches"].contains(&f.name.as_str()) { self.d("K004", "", f.pos, format!("`{}` already exists", f.name), ""); }
            let mut env = Env { from: HashMap::new(), vars: f.params.iter().zip(&ps).map(|(p, t)| (p.name.clone(), t.clone())).collect(), public: true, get: false, pure: true, cond: false, ret: ret.clone(), fns: i, page: false, at: String::new() };
            self.guesses = false;
            let b = self.block(&f.body, &mut env);
            if self.guesses { self.fn_guess.insert(f.name.clone()); }
            if !returns(&f.body) { self.d("K005", A10, f.pos, format!("`{}` can end without returning", f.name), "add a return at the end"); }
            let sig: Vec<String> = f.params.iter().zip(&ps).map(|(p, t)| format!("v_{}: {}", p.name, self.rty(t))).collect();
            let _ = writeln!(body, "fn fn_{}(cx_now: rt::DateTime, {}) -> Result<{}, rt::Fail> {{\n{b}}}\n", f.name, sig.join(", "), self.rty(&ret));
            self.funcs.push((f.name.clone(), ps, ret));
        }
        for s in &self.p.styles.clone() { if self.p.styles.iter().filter(|x| x.name == s.name && x.motion == s.motion).count() > 1 { self.d("K004", "", s.pos, format!("`{}` is already defined", s.name), ""); } }
        let css = crate::css::build(&self.p.styles, &mut self.diags);
        let ui = self.components();
        // Pages that need a login send people to the page that has the login form.
        fn login_in(b: &[Stmt]) -> bool { b.iter().any(|s| match &s.k { S::Form { kind, .. } => kind == "login", S::Box(_, b) => login_in(b), S::If(_, a, b) | S::For(_, _, a, b) => login_in(a) || login_in(b), _ => false }) }
        self.login_page = self.p.routes.iter().find(|r| r.method == "page" && r.public && login_in(&r.body) && r.params.iter().all(|p| matches!(p.ty, Ty::Opt(_)))).map(|r| r.path.clone());
        if self.login_page.is_none() { if let Some(p) = self.p.routes.iter().find(|r| r.method == "page").map(|r| r.pos) { self.d("K006", A07, p, "there are pages, but no way to log in", "add `public page /login { title \"Log in\"  form login then / }`"); } }
        self.menu = self.p.menu.clone();
        for m in self.menu.clone() { if !matches!(&m.k, S::Link(..)) && !matches!(&m.k, S::Form { kind, .. } if kind == "logout") { self.d("K002", "", m.pos, "a menu can only hold links and `form logout`", ""); } }
        // endpoints and pages
        let mut routes = String::new();
        let mut seen = BTreeSet::new();
        for (i, r) in self.p.routes.clone().iter().enumerate() { self.route(i, r, &mut seen, &mut body, &mut routes); }
        for i in self.asks.clone() {
            let Some((public, names, max, name, hide, at_most)) = self.specs.get(i).cloned() else { continue };
            let write = self.p.routes[i].method != "get";
            let _ = writeln!(routes, "    r = rt::call_route(r, \"/_call/{i}\", rt::Spec {{ name: {}, public: {public}, write: {write}, names: &[{}], url: &[], hide: &[{hide}], max: {}, at: {}, at_most: {at_most:?}, live: false }}, parse_{i}, run_{i});", lit(&name.replace("form ", "call ")), names.join(", "), max + 256, lit(name.trim_start_matches("form ")));
        }
        for i in self.forms.clone() {
            let Some((public, names, max, name, hide, at_most)) = self.specs.get(i).cloned() else { continue };
            let _ = writeln!(routes, "    r = rt::form_route(r, \"/_form/{i}\", rt::Spec {{ name: {}, public: {public}, write: true, names: &[{}], url: &[], hide: &[{hide}], max: {}, at: {}, at_most: {at_most:?}, live: false }}, parse_{i}, run_{i});", lit(&name), names.join(", "), max + 4096, lit(name.trim_start_matches("form ")));
        }
        if auth.signup.is_some() { self.signup(&auth, &user, &mut body, &mut routes); }

        for (t, f, _) in self.power.clone() {
            for a in self.tables[&t].allows.clone().iter().filter(|a| a.act == Act::Update && a.fields.contains(&f) && a.only.is_none() && !a.cond.as_ref().map_or(false, vouched)) {
                self.d("K104", A01, a.pos, format!("`{t}.{f}` decides what people may do, but this rule lets people change their own"), "check that someone in charge does it, like `team.owner is caller`, or tie it to one place with `only in`");
            }
        }
        // Fields that grant power must not be handed out by the person they empower.
        for (f, pos) in self.authority.clone() {
            if auth.signup.as_ref().map_or(false, |s| s.contains(&f)) {
                self.d("K104", A01, pos, format!("`{f}` decides what people may do, but anyone can pick it at signup"), format!("remove `{f}` from signup(...) and give it a default"));
            }
            for a in user.allows.iter().filter(|a| a.act == Act::Update && a.fields.contains(&f)) {
                if !a.cond.as_ref().map_or(false, |c| guarded(c, Some(&f), &self.user)) {
                    self.d("K104", A01, a.pos, format!("`{f}` decides what people may do, but this rule lets people change their own"), format!("move `{f}` to its own rule that checks `caller.{f}`, like `allow update({f}) if caller.{f} is ...`"));
                }
            }
        }
        if self.diags.is_empty() { self.prove(); }
        self.diags.sort_by_key(|d| d.pos);
        if !self.diags.is_empty() { return None; }
        Some(Out { schema: self.schema(&order), main: self.main(&auth, body, routes, &css, &ui), js: ui })
    }

    fn order(&mut self, ta: &[Table]) -> Vec<String> {
        let (mut out, mut left): (Vec<String>, Vec<String>) = (vec![], ta.iter().map(|t| t.name.clone()).collect());
        while !left.is_empty() {
            let ready: Vec<String> = left.iter().filter(|n| self.tables[*n].fields.iter().all(|f| match unopt(&f.ty) { Ty::Id(r) => r == *n || out.contains(r), _ => true })).cloned().collect();
            if ready.is_empty() { let p = self.tables[&left[0]].pos; self.d("K002", "", p, "these tables point at each other in a circle", "remove one of the links"); break; }
            left.retain(|n| !ready.contains(n));
            out.extend(ready);
        }
        out
    }

    fn parse_code(&self, t: &Ty, n: &str) -> String {
        match t {
            Ty::Opt(t) => format!("if m.has({}) {{ Some({}) }} else {{ None }}", lit(n), self.parse_code(t, n)),
            Ty::Int(Some((a, b))) => format!("m.int({}, {a}, {b})?", lit(n)),
            Ty::Money(Some((a, b))) => format!("m.money({}, {a}, {b})?", lit(n)),
            Ty::Text(Some((a, b))) => format!("m.text({}, {a}, {b})?", lit(n)),
            Ty::Secret(t) => format!("rt::Secret::new({})", self.parse_code(t, n)),
            Ty::Email => format!("m.email({})?", lit(n)), Ty::Bool => format!("m.boolean({})?", lit(n)), Ty::DateTime => format!("m.time({})?", lit(n)), Ty::Date => format!("m.date({})?", lit(n)),
            Ty::Id(_) => format!("m.id({})?", lit(n)), Ty::Enum(e) => format!("m.choice({}, E_{e}::parse)?", lit(n)), _ => "todo!()".into(),
        }
    }
    /// Largest honest request body, worked out from the declared limits.
    fn size(t: &Ty) -> i64 { match t { Ty::Opt(t) | Ty::Secret(t) => Self::size(t), Ty::Text(Some((_, b))) => b.saturating_mul(12).saturating_add(64), Ty::Email => 2048, _ => 128 } }

    fn route(&mut self, i: usize, r: &Route, seen: &mut BTreeSet<String>, body: &mut String, routes: &mut String) {
        let page = r.method == "page";
        let at = format!("{} {}", r.method, r.path);
        let get = r.method == "get" || page;
        let segs: Vec<&str> = r.path.trim_start_matches('/').split('/').collect();
        let mut url = vec![];
        let mut axum = String::new();
        for (k, s) in segs.iter().enumerate() {
            if let Some(n) = s.strip_prefix(':') { url.push((n.to_string(), format!("a{k}"))); let _ = write!(axum, "/{{a{k}}}"); }
            else {
                if !s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') || (s.is_empty() && segs.len() > 1) { self.d("K001", "", r.pos, "a path can only use small letters, digits, - and _", ""); }
                let _ = write!(axum, "/{s}");
            }
        }
        if page && (segs[0] == "api" || segs[0].starts_with('_')) { self.d("K004", "", r.pos, "pages can't start with /api or /_", "pick another path"); }
        if !page && segs[0] == "auth" { self.d("K004", "", r.pos, "paths under /auth are built in", "pick another path"); }
        if !seen.insert(format!("{} {axum}", r.method)) { self.d("K004", "", r.pos, "this endpoint already exists", ""); }
        for (n, _) in &url { if !r.params.iter().any(|p| p.name == *n) { self.d("K003", "", r.pos, format!("`:{n}` needs a type"), format!("add it to the inputs, like `({n}: Id<Thing>)`")); } }
        let mut env_hide: Vec<String> = vec![];
        let (mut vars, mut fields, mut parse, mut max) = (vec![], String::new(), String::new(), 256i64);
        for p in &r.params {
            let t = self.resolve(&p.ty, p.pos, false);
            let in_url = get || url.iter().any(|u| u.0 == p.name);
            if vars.iter().any(|v: &(String, Ty)| v.0 == p.name) { self.d("K004", "", p.pos, format!("`{}` is listed twice", p.name), ""); }
            self.bounded(&t, p.pos, &p.name);
            match unopt(&t) {
                Ty::Password => self.d("K203", A07, p.pos, "endpoints can't take passwords", "signup, login and password change are built in"),
                Ty::Secret(_) if in_url => self.d("K202", A04, p.pos, "a secret can't be sent in a URL, because URLs are saved in logs and history", "use a post endpoint and take it in the body"),
                Ty::Row(n) => self.d("K002", "", p.pos, format!("an input can't be a whole {n}"), format!("take an id, like Id<{n}>, and find the row")),
                Ty::Shape(_) | Ty::List(_) | Ty::Ok => self.d("K002", "", p.pos, format!("an input can't be {}", tname(&t)), "list the inputs one by one"),
                _ => {}
            }
            if matches!(t, Ty::Opt(_)) && url.iter().any(|u| u.0 == p.name) { self.d("K002", "", p.pos, "a path input can't be optional", ""); }
            max = max.saturating_add(Self::size(&t));
            if sealed(&t) { env_hide.push(p.name.clone()); }
            let _ = write!(fields, "v_{}: {}, ", p.name, self.rty(&t));
            let _ = write!(parse, "v_{}: {}, ", p.name, self.parse_code(&t, &p.name));
            vars.push((p.name.clone(), t));
        }
        let hide: Vec<String> = env_hide.iter().map(|n: &String| lit(n)).collect();
        let ret = self.resolve(&r.ret, r.pos, false);
        if sealed(&ret) { self.d("K201", A04, r.pos, "an endpoint can't return a secret", ""); }
        let names: Vec<String> = r.params.iter().filter(|p| !url.iter().any(|u| u.0 == p.name)).map(|p| lit(&p.name)).collect();
        let lets: String = r.params.iter().map(|p| format!("let v_{0} = p.v_{0}.clone();\n", p.name)).collect();
        let mut env = Env { from: HashMap::new(), vars, public: r.public, get, pure: false, cond: false, ret: ret.clone(), fns: self.p.funcs.len(), page, at: at.clone() };
        self.guesses = false;
        self.live = false;
        let mut b = self.block(&r.body, &mut env);
        let live = page && self.live;
        if self.guesses && r.at_most.is_none() { self.d("K304", A07, r.pos, "people can guess this secret as often as they like", "add a limit before the `{`, like `at most 5 per 15 minutes`"); }
        if page {
            if !matches!(r.body.iter().find(|s| !matches!(s.k, S::Let(..) | S::Require(..))).map(|s| &s.k), Some(S::Title(_))) { self.d("K005", "", r.pos, "this page has no title", "start it with `title \"...\"`, so screen readers and browser tabs can name it"); }
            let menu = if r.public { String::new() } else { let m = self.menu.clone(); let mut env = Env { from: HashMap::new(), vars: vec![], public: false, get: true, pure: false, cond: false, ret: Ty::Ok, fns: self.p.funcs.len(), page: true, at: at.clone() }; self.block(&m, &mut env) };
            b = format!("let mut h = rt::Html::new(cx, {});\n{menu}h.main();\n{b}return Ok(h.done());\n", !r.public);
        } else if !returns(&r.body) { if ret == Ty::Ok { b += "return Ok(rt::json!({\"ok\": true}));\n"; } else { self.d("K005", A10, r.pos, "this endpoint can end without returning", "add a return at the end"); } }
        let _ = write!(body, "struct P{i} {{ {fields} }}\nfn parse_{i}(m: &mut rt::In) -> Result<P{i}, rt::Fail> {{ Ok(P{i} {{ {parse} }}) }}\n\
            fn run_{i}<'a>(cx: &'a rt::Cx<'_>, who: Option<rt::Uuid>, p: &'a P{i}) -> rt::Fut<'a> {{ Box::pin(async move {{\n{}let cx_now = cx.now;\n{lets}{b}}}) }}\n\n",
            if r.public { "" } else { "let caller = who.ok_or_else(rt::no_login)?;\n" });
        let axum = if page { axum } else { format!("/api{axum}") };
        let u: Vec<String> = url.iter().map(|(n, a)| format!("({}, {})", lit(a), lit(n))).collect();
        let _ = writeln!(routes, "    r = rt::route(r, {}, {}, rt::Spec {{ name: {}, public: {}, write: {}, names: &[{}], url: &[{}], hide: &[], max: {}, at: {}, at_most: {:?}, live: {live} }}, parse_{i}, run_{i});",
            lit(&r.method), lit(&axum), lit(&format!("{} {}", r.method, r.path)), r.public, !get, names.join(", "), u.join(", "), max.min(10_000_000), lit(&at), r.at_most);
        self.specs.push((r.public, r.params.iter().map(|p| lit(&p.name)).collect(), max.min(10_000_000), format!("form {} {}", r.method, r.path), hide.join(", "), r.at_most));
    }

    fn signup(&mut self, a: &Auth, user: &Table, body: &mut String, routes: &mut String) {
        let extra: Vec<Field> = a.signup.iter().flatten().filter_map(|n| user.fields.iter().find(|f| f.name == *n)).cloned().collect();
        let mut env = Env { from: HashMap::new(), vars: extra.iter().map(|f| (f.name.clone(), f.ty.clone())).collect(), public: true, get: false, pure: false, cond: false, ret: Ty::Ok, fns: 0, page: false, at: String::new() };
        let (mut fields, mut parse, mut lets, mut s, mut max) = (String::new(), String::new(), String::new(), String::new(), 8192);
        let (mut cols, mut vals) = (vec!["\"id\"".to_string(), "\"email\"".into(), "\"password\"".into()], vec!["id".to_string(), "email.clone()".into(), "hash".into()]);
        let mut names = vec![lit("email"), lit("password")];
        for f in &user.fields {
            if f.name == "email" || f.name == "password" { continue; }
            let e = if extra.iter().any(|x| x.name == f.name) {
                let _ = write!(fields, "v_{}: {}, ", f.name, self.rty(&f.ty));
                let _ = write!(parse, "v_{}: {}, ", f.name, self.parse_code(&f.ty, &f.name));
                let _ = write!(lets, "let v_{0} = p.v_{0}.clone(); ", f.name);
                names.push(lit(&f.name));
                max += Self::size(&f.ty);
                Expr { k: E::Var(f.name.clone()), pos: a.pos }
            } else if let Some(d) = &f.default { d.clone() } else { continue };
            let (code, b) = self.column(&user.name, f, &e, &mut env, "id");
            s += &code;
            cols.push(format!("\"{}\"", f.name));
            vals.push(b);
        }
        let ph: Vec<String> = (1..=vals.len()).map(|i| format!("${i}")).collect();
        let sq = format!("INSERT INTO {} ({}) VALUES ({})", tbl(&user.name), cols.join(", "), ph.join(", "));
        for (i, v) in vals.iter().enumerate() { let _ = write!(s, "let b{i} = {v}; "); }
        let refs: Vec<String> = (0..vals.len()).map(|i| format!("&b{i}")).collect();
        let _ = write!(body, "struct Signup {{ email: String, password: rt::Secret, {fields} }}\n\
            fn parse_signup(m: &mut rt::In) -> Result<Signup, rt::Fail> {{ Ok(Signup {{ email: m.email(\"email\")?, password: m.password(\"password\")?, {parse} }}) }}\n\
            fn run_signup<'a>(cx: &'a rt::Cx<'_>, _who: Option<rt::Uuid>, p: &'a Signup) -> rt::Fut<'a> {{ Box::pin(async move {{\n\
            let cx_now = cx.now; let id = rt::new_id(); let email = p.email.clone(); let hash = cx.app.hash(&p.password).await?; {lets}{s}\n\
            {}cx.exec({}, &[{}]).await?; cx.audit(\"signup\", {}, id); {}\n}}) }}\n\n",
            // With email checks on, the answer is the same whether or not the address is taken.
            if self.mails() { format!("if cx.int({}, &[&email]).await? > 0 {{ cx.already(&email); return Ok(rt::json!({{\"ok\": true}})); }} cx.exec({}, &[&email]).await?; ",
                lit(&format!("SELECT count(*) FROM {} WHERE \"email\" = $1 AND \"_confirmed\"", tbl(&user.name))), lit(&format!("DELETE FROM {} WHERE \"email\" = $1 AND NOT \"_confirmed\"", tbl(&user.name)))) } else { String::new() },
            lit(&sq), refs.join(", "), lit(&user.name),
            if self.mails() { "cx.link(\"confirm\", id, &email).await?; return Ok(rt::json!({\"ok\": true}));" } else { "return Ok(rt::json!({\"id\": id}));" });
        let _ = writeln!(routes, "    r = rt::route(r, \"post\", \"/api/auth/signup\", rt::Spec {{ name: \"post /auth/signup\", public: true, write: true, names: &[{}], url: &[], hide: &[], max: {max}, at: \"signup\", at_most: None, live: false }}, parse_signup, run_signup);", names.join(", "));
        let _ = writeln!(routes, "    r = rt::form_route(r, \"/_form/signup\", rt::Spec {{ name: \"form signup\", public: true, write: true, names: &[{}], url: &[], hide: &[\"password\"{}], max: {}, at: \"signup\", at_most: None, live: false }}, parse_signup, run_signup);", names.join(", "), extra.iter().filter(|f| sealed(&f.ty)).map(|f| format!(", {}", lit(&f.name))).collect::<String>(), max + 4096);
    }

    fn main(&self, a: &Auth, body: String, routes: String, css: &str, js: &str) -> String {
        let mut o = String::from("// Generated by kaval. Do not edit: change the .kv file and build again.\n#![forbid(unsafe_code)]\n#![allow(warnings)]\nuse kaval_rt as rt;\n\n");
        for (n, v) in self.enums.iter().collect::<BTreeMap<_, _>>() {
            let _ = write!(o, "#[derive(Clone, Copy, PartialEq)]\nenum E_{n} {{ {} }}\nimpl E_{n} {{\n  fn as_str(self) -> &'static str {{ match self {{ {} }} }}\n  fn parse(s: &str) -> Option<Self> {{ match s {{ {}, _ => None }} }}\n}}\n\n",
                v.iter().map(|x| format!("V_{x}")).collect::<Vec<_>>().join(", "), v.iter().map(|x| format!("Self::V_{x} => {}", lit(x))).collect::<Vec<_>>().join(", "),
                v.iter().map(|x| format!("{} => Some(Self::V_{x})", lit(x))).collect::<Vec<_>>().join(", "));
        }
        for (n, v) in self.shapes.iter().collect::<BTreeMap<_, _>>() {
            let _ = write!(o, "#[derive(Clone)]\nstruct S_{n} {{ {} }}\nimpl S_{n} {{ fn json(&self) -> rt::Value {{ rt::json!({{ {} }}) }} }}\n\n",
                v.iter().map(|f| format!("f_{}: {}", f.name, self.rty(&f.ty))).collect::<Vec<_>>().join(", "),
                v.iter().map(|f| format!("{}: {}", lit(&f.name), self.json(&f.ty, &format!("self.f_{}", f.name)))).collect::<Vec<_>>().join(", "));
        }
        for (n, t) in &self.tables {
            let fs: Vec<&Field> = t.fields.iter().filter(|f| f.ty != Ty::Password).collect();
            let _ = write!(o, "#[derive(Clone)]\nstruct T_{n} {{ f_id: rt::Uuid, f_created_at: rt::DateTime, {} }}\nimpl T_{n} {{\n  fn from_row(r: &rt::Row) -> Result<Self, rt::Fail> {{ let id: rt::Uuid = r.try_get(0)?; Ok(Self {{ f_id: id, f_created_at: r.try_get(1)?, {} }}) }}\n  fn json(&self) -> rt::Value {{ rt::json!({{ \"id\": self.f_id, \"created_at\": rt::iso(self.f_created_at), {} }}) }}\n}}\n\n",
                fs.iter().map(|f| format!("f_{}: {}", f.name, self.rty(&f.ty))).collect::<Vec<_>>().join(", "),
                fs.iter().enumerate().map(|(i, f)| { let i = i + 2; let l = lit(&format!("{n}.{}", f.name)); format!("f_{}: {}", f.name, match &f.ty {
                    Ty::Enum(e) => format!("rt::en(r.try_get(\"{}\")?, E_{e}::parse)?", f.name),
                    Ty::Secret(_) => format!("rt::open(r.try_get({i})?, {l}, id)?"),
                    Ty::Opt(t) => match &**t { Ty::Enum(e) => format!("match r.try_get::<_, Option<String>>({i})? {{ Some(x) => Some(rt::en(x, E_{e}::parse)?), None => None }}"),
                        Ty::Secret(_) => format!("match r.try_get::<_, Option<Vec<u8>>>({i})? {{ Some(x) => Some(rt::open(x, {l}, id)?), None => None }}"), _ => format!("r.try_get({i})?") },
                    _ => format!("r.try_get({i})?") }) }).collect::<Vec<_>>().join(", "),
                fs.iter().filter(|f| !sealed(&f.ty)).map(|f| format!("{}: {}", lit(&f.name), self.json(&f.ty, &format!("self.f_{}", f.name)))).collect::<Vec<_>>().join(", "));
        }
        let (r, at) = (self.p.rate.unwrap(), a.attempts.unwrap());
        let secrets = self.tables.values().any(|t| t.fields.iter().any(|f| matches!(unopt(&f.ty), Ty::Secret(_))));
        let _ = write!(o, "{body}static CONF: rt::Conf = rt::Conf {{ app: {}, user_table: {}, rate: ({}, {}), timeout: {}, session: {}, attempts: ({}, {}), pw_min: {}, needs_key: {}, email_from: {:?}, link_secs: {}, two_step: {}, alerts: {:?}, login_page: {}, accent: {}, css: {}, js: {}, schema: include_str!(\"schema.sql\"), user_fields: &[{}] }};\n\nfn main() {{\n    rt::start(&CONF, |mut r| {{\n{routes}    r }});\n}}\n",
            lit(self.p.name.as_ref().unwrap()), lit(&tbl(&self.user)), r.0, r.1, self.p.timeout.unwrap(), a.session_secs.unwrap(), at.0, at.1, a.pw_min.unwrap(), secrets || a.two_step, a.email_from, a.link_secs.unwrap_or(0), a.two_step, self.p.alerts, lit(self.login_page.as_deref().unwrap_or("/")), lit(self.p.accent.as_deref().unwrap_or("#0b6b5c")), lit(css), lit(js),
            self.tables[&self.user].fields.iter().filter_map(|f| match &f.ty { Ty::Bool => Some(format!("({}, \"true, false\")", lit(&f.name))), Ty::Enum(e) => Some(format!("({}, {})", lit(&f.name), lit(&self.enums[e].join(", ")))), _ => None }).collect::<Vec<_>>().join(", "));
        o
    }

    /// Safe to run again and again: adds what is new, refuses what would lose data, and never deletes a column.
    fn schema(&self, order: &[String]) -> String {
        let mut o = String::from("-- Generated by kaval.\n");
        for n in order { let _ = writeln!(o, "CREATE TABLE IF NOT EXISTS {} (\"id\" uuid PRIMARY KEY, \"created_at\" timestamptz NOT NULL DEFAULT now());", tbl(n)); }
        // Rules on columns are rebuilt each time, so changed limits take effect and old rows are checked against them.
        for n in order {
            let _ = writeln!(o, "DO $$ DECLARE c record; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = '{}'::regclass AND contype IN ('c', 'u', 'f') LOOP EXECUTE format('ALTER TABLE {} DROP CONSTRAINT %I', c.conname); END LOOP; END $$;", tbl(n), tbl(n));
        }
        for n in order {
            let t = &self.tables[n];
            let (mut names, mut types): (Vec<String>, Vec<String>) = (vec!["'id'".to_string(), "'created_at'".into(), "'_confirmed'".into()], vec![]);
            types.extend(t.fields.iter().map(|f| format!("('{}', '{}')", f.name, Self::cast(&f.ty))));
            // A column that changed type is refused.
            if !types.is_empty() { let _ = writeln!(o, "DO $$ DECLARE c record; BEGIN FOR c IN SELECT w.n, w.t, format_type(a.atttypid, NULL) AS had FROM (VALUES {}) w(n, t) JOIN pg_attribute a ON a.attrelid = '{}'::regclass AND a.attname = w.n WHERE a.atttypid <> w.t::regtype LOOP RAISE EXCEPTION '{n}.% changed type. Give the new field a new name, so no data is lost', c.n; END LOOP; END $$;", types.join(", "), tbl(n)); }
            for f in &t.fields {
                let (c, ty) = (&f.name, Self::cast(&f.ty));
                names.push(format!("'{c}'"));
                let def = match &f.default { None => None, Some(d) => match &d.k { E::Int(n) => Some(n.to_string()), E::Bool(b) => Some(b.to_string()), E::Str(s) => Some(format!("'{}'", s.replace('\'', "''"))),
                    E::Field(_, v) => Some(format!("'{v}'")), E::Call(n, _) => Some(if n == "now" { "now()" } else { "(now() AT TIME ZONE 'UTC')::date" }.into()), _ => None } };
                let _ = writeln!(o, "ALTER TABLE {} ADD COLUMN IF NOT EXISTS \"{c}\" {ty}{};", tbl(n), def.map_or(String::new(), |d| format!(" DEFAULT {d}")));
                let _ = writeln!(o, "ALTER TABLE {0} ALTER COLUMN \"{c}\" DROP DEFAULT, ALTER COLUMN \"{c}\" {1} NOT NULL;", tbl(n), if matches!(f.ty, Ty::Opt(_)) { "DROP" } else { "SET" });
                let ck = match unopt(&f.ty) {
                    Ty::Id(r) => { let _ = writeln!(o, "CREATE INDEX IF NOT EXISTS \"kv_{n}_{c}\" ON {} (\"{c}\");", tbl(n)); format!("FOREIGN KEY (\"{c}\") REFERENCES {} (\"id\")", tbl(r)) }
                    Ty::Int(Some((a, b))) | Ty::Money(Some((a, b))) => format!("CHECK (\"{c}\" BETWEEN {a} AND {b})"),
                    Ty::Text(Some((a, b))) => format!("CHECK (char_length(\"{c}\") BETWEEN {a} AND {b})"),
                    Ty::Enum(e) => format!("CHECK (\"{c}\" IN ({}))", self.enums[e].iter().map(|v| format!("'{v}'")).collect::<Vec<_>>().join(", ")),
                    _ => String::new(),
                };
                if !ck.is_empty() { let _ = writeln!(o, "ALTER TABLE {} ADD {ck};", tbl(n)); }
                if matches!(unopt(&f.ty), Ty::Text(_) | Ty::Email) { let _ = writeln!(o, "DROP INDEX IF EXISTS \"kv_{n}_{c}_any_case\";"); }
                if f.any_case { let _ = writeln!(o, "CREATE UNIQUE INDEX \"kv_{n}_{c}_any_case\" ON {} (lower(\"{c}\"));", tbl(n)); }
                else if f.unique { let _ = writeln!(o, "ALTER TABLE {} ADD UNIQUE (\"{c}\");", tbl(n)); }
            }
            // Promises are proven when the program is built. This is a second lock, and it checks rows from before the promise.
            for (i, p) in t.promises.iter().enumerate() { if let Keep::Always(e) = &p.k { let _ = writeln!(o, "ALTER TABLE {} ADD CONSTRAINT \"promise {i}: {}\" CHECK ({});", tbl(n), p.src.chars().filter(|c| *c != '"').take(40).collect::<String>().replace('\\', ""), self.promise_sql(e)); } }
            for u in &t.uniques { let _ = writeln!(o, "ALTER TABLE {} ADD UNIQUE ({});", tbl(n), u.iter().map(|x| format!("\"{x}\"")).collect::<Vec<_>>().join(", ")); }
            // A column that is no longer used stays, but stops being required.
            let _ = writeln!(o, "DO $$ DECLARE c record; BEGIN FOR c IN SELECT attname FROM pg_attribute WHERE attrelid = '{}'::regclass AND attnum > 0 AND NOT attisdropped AND attnotnull AND attname NOT IN ({}) LOOP EXECUTE format('ALTER TABLE {} ALTER COLUMN %I DROP NOT NULL', c.attname); END LOOP; END $$;", tbl(n), names.join(", "), tbl(n));
        }
        if self.mails() { let _ = writeln!(o, "ALTER TABLE {} ADD COLUMN IF NOT EXISTS \"_confirmed\" boolean NOT NULL DEFAULT false;", tbl(&self.user)); }
        let u = format!("uuid NOT NULL REFERENCES {} (\"id\") ON DELETE CASCADE", tbl(&self.user));
        for x in [
            format!("TABLE IF NOT EXISTS \"_kv_session\" (\"token\" bytea PRIMARY KEY, \"user\" {u}, \"expires\" timestamptz NOT NULL)"),
            "TABLE IF NOT EXISTS \"_kv_attempt\" (\"id\" bigserial PRIMARY KEY, \"who\" bytea NOT NULL, \"at\" timestamptz NOT NULL DEFAULT now())".into(),
            "INDEX IF NOT EXISTS \"_kv_attempt_who\" ON \"_kv_attempt\" (\"who\", \"at\")".into(),
            "TABLE IF NOT EXISTS \"_kv_seen\" (\"who\" bytea PRIMARY KEY, \"at\" timestamptz NOT NULL DEFAULT now())".into(),
            "UNLOGGED TABLE IF NOT EXISTS \"_kv_hit\" (\"who\" bytea NOT NULL, \"until\" timestamptz NOT NULL, \"n\" bigint NOT NULL, PRIMARY KEY (\"who\", \"until\"))".into(),
            format!("TABLE IF NOT EXISTS \"_kv_link\" (\"token\" bytea PRIMARY KEY, \"kind\" text NOT NULL, \"user\" {u}, \"expires\" timestamptz NOT NULL)"),
            format!("TABLE IF NOT EXISTS \"_kv_two_step\" (\"user\" uuid PRIMARY KEY REFERENCES {} (\"id\") ON DELETE CASCADE, \"secret\" bytea NOT NULL, \"on\" boolean NOT NULL DEFAULT false, \"last\" bigint NOT NULL DEFAULT 0)", tbl(&self.user)),
            format!("TABLE IF NOT EXISTS \"_kv_recovery\" (\"code\" bytea PRIMARY KEY, \"user\" {u})"),
            "TABLE IF NOT EXISTS \"_kv_version\" (\"schema\" bytea NOT NULL, \"source\" text)".into(),
        ] { let _ = writeln!(o, "CREATE {x};"); }
        o
    }
}
