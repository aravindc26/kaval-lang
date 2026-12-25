//! Components: checked with the same types as the rest of the program, then written out as plain JavaScript.
//! The output only calls the functions in runtime/src/app.js. It never contains HTML.
use crate::ast::*;
use crate::check::*;
use std::fmt::Write as _;

pub struct Comp { pub params: Vec<(String, Ty)>, pub sends: Vec<(String, Option<Ty>)>, pub login: Option<Pos> }
#[derive(Clone, PartialEq)]
enum Kind { State, Fixed }
#[derive(Clone)]
struct Ui { vars: Vec<(String, Ty, String, Kind)>, sends: Vec<(String, Option<Ty>)>, login: Option<Pos>, fns: usize, site: usize, full: Vec<(String, Ty)>, waits: usize }
impl Ui {
    /// While the program waits for the server, anything that can change may have become `none` again.
    fn waited(&mut self) { self.waits += 1; for v in &mut self.vars { if let Some(f) = self.full.iter().find(|f| f.0 == v.0 && v.2.starts_with("x.")) { v.1 = f.1.clone(); } } }
    fn joined(&mut self, a: &Ui, b: &Ui) { self.login = self.login.or(a.login).or(b.login); if a.waits + b.waits > 2 * self.waits { self.waited(); } }
}

pub fn js(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() { match c { '"' => o += "\\\"", '\\' => o += "\\\\", ' '..='~' if c != '<' && c != '>' => o.push(c), c => { let _ = write!(o, "\\u{{{:x}}}", c as u32); } } }
    o + "\""
}
const NOT_HERE: &str = "the browser can't touch the database, so ask the app for it";

impl C {
    fn no(&mut self, pos: Pos, m: &str, h: &str) -> (Ty, String) { self.d("K801", "A01 Broken Access Control", pos, m, h); (Ty::Err, "null".into()) }
    fn k2(&mut self, pos: Pos, m: String, h: &str) -> (Ty, String) { self.d("K002", "", pos, m, h); (Ty::Err, "null".into()) }

    // ---------- values ----------
    fn jx(&mut self, e: &Expr, u: &mut Ui) -> (Ty, String) {
        let none = (Ty::Err, "null".to_string());
        match &e.k {
            E::Int(n) => (Ty::Int(Some((*n, *n))), format!("({n})")), E::Str(s) => (Ty::Text(None), js(s)), E::Bool(b) => (Ty::Bool, b.to_string()), E::None => (Ty::None, "null".into()), E::OkVal => (Ty::Ok, "null".into()),
            E::Caller => self.no(e.pos, "a component doesn't know who is logged in", "pass in what it needs, like `show Hello (name: caller.name)`"),
            E::FindId(..) | E::FindWhere(..) | E::All { .. } | E::Count(..) | E::Sum(..) | E::Exists(..) => self.no(e.pos, NOT_HERE, "write a `get` endpoint and use `let notes = call get /notes`, or pass the data in from the page"),
            E::Insert(..) | E::Update(..) => self.no(e.pos, NOT_HERE, "write an endpoint and use `call post /notes (title)`"),
            E::Ask(..) => self.k2(e.pos, "`call` can only be used on its own line, inside a button or `on start`".into(), "like `let note = call post /notes (title)`"),
            E::ElseFail(a, ..) => { self.jx(a, u); self.k2(e.pos, "a component can't fail like an endpoint".into(), "give another value, like `else \"nothing\"`") }
            E::Var(n) => match u.vars.iter().rev().find(|v| v.0 == *n) { Some(v) => (v.1.clone(), v.2.clone()), None => { self.d("K003", "", e.pos, format!("unknown name `{n}`"), ""); none } },
            E::Dot(f) => self.k2(e.pos, format!("`.{f}` only makes sense in a database search"), "write the row's name first, like `note.title`"),
            E::List(v) => {
                let mut t: Option<Ty> = None;
                let mut o = vec![];
                for x in v { let (tx, c) = self.jx(x, u); if let Some(t) = &t { self.fit(t, &tx, x, String::new()); } else if tx != Ty::Err { t = Some(base(&tx)); } o.push(c); }
                (Ty::List(Box::new(t.unwrap_or(Ty::None))), format!("[{}]", o.join(", ")))
            }
            E::Field(b, f) => {
                if let E::Var(n) = &b.k { if let Some(v) = self.enums.get(n) { if v.contains(f) { return (Ty::Enum(n.clone()), js(f)); } self.d("K003", "", e.pos, format!("`{n}` has no value `{f}`"), ""); return none; } }
                let (t, c) = self.jx(b, u);
                let ft = match &t { Ty::Err => return none, Ty::Row(t) => self.field(t, f), Ty::Shape(s) => self.shapes[s].iter().find(|p| p.name == *f).map(|p| p.ty.clone()),
                    Ty::Opt(_) => { self.d("K401", "A10 Mishandling of Exceptional Conditions", e.pos, "this may be missing, and that case is not handled", "check it with `if x is not none`, or add `else <value>`"); return none }
                    t => return self.k2(e.pos, format!("{} has no field `{f}`", tname(t)), "") };
                match ft { None => { self.d("K003", "", e.pos, format!("`{}` has no field `{f}`", tname(&t)), ""); none }
                    Some(x) if sealed(&x) => { self.d("K201", "A04 Cryptographic Failures", e.pos, "secrets are never sent to the browser", "check it in an endpoint with matches(secret, input)"); none }
                    Some(x) => (x, format!("{c}.{f}")) }
            }
            E::Not(a) => { let (t, c) = self.jx(a, u); self.want_bool(&t, a); (Ty::Bool, format!("(!{c})")) }
            E::Neg(a) => { let (t, c) = self.jx(a, u); if !matches!(t, Ty::Int(_) | Ty::Money(_) | Ty::Err) { return self.k2(e.pos, format!("can't negate {}", tname(&t)), ""); } (base(&t), format!("(-{c})")) }
            E::Bin(op @ (Op::And | Op::Or), a, b) => { let ((ta, ca), (tb, cb)) = (self.jx(a, u), self.jx(b, u)); self.want_bool(&ta, a); self.want_bool(&tb, b); (Ty::Bool, format!("({ca} {} {cb})", if *op == Op::And { "&&" } else { "||" })) }
            E::Bin(op, a, b) => {
                let ((ta, ca), (tb, cb)) = (self.jx(a, u), self.jx(b, u));
                if ta == Ty::Err || tb == Ty::Err { return none; }
                if ta == Ty::None || tb == Ty::None {
                    let (t, c) = if ta == Ty::None { (tb, cb) } else { (ta, ca) };
                    if !matches!(t, Ty::Opt(_)) { return self.k2(e.pos, format!("{} is never none", tname(&t)), ""); }
                    return match op { Op::Eq => (Ty::Bool, format!("({c} == null)")), Op::Ne => (Ty::Bool, format!("({c} != null)")), _ => self.k2(e.pos, "none can only be compared with `is` or `is not`".into(), "") };
                }
                if matches!(ta, Ty::Opt(_)) || matches!(tb, Ty::Opt(_)) { self.d("K401", "A10 Mishandling of Exceptional Conditions", e.pos, "one side may be missing, and that case is not handled", "add `else <value>` first"); return none; }
                if matches!(op, Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge) {
                    self.comparable(*op, &ta, a, &tb, b, e.pos);
                    let w = |c: String| if ta == Ty::DateTime { format!("K.t({c})") } else { c };
                    return (Ty::Bool, format!("({} {} {})", w(ca), match op { Op::Eq => "===", Op::Ne => "!==", Op::Lt => "<", Op::Le => "<=", Op::Gt => ">", _ => ">=" }, w(cb)));
                }
                if sealed(&ta) || sealed(&tb) { self.d("K201", "A04 Cryptographic Failures", e.pos, "a secret can't be combined with other values", "send it to an endpoint and check it there"); return none; }
                match (base(&ta), base(&tb), op) {
                    (Ty::Text(_), Ty::Text(_), Op::Add) => (Ty::Text(None), format!("({ca} + {cb})")),
                    (Ty::List(x), Ty::List(y), Op::Add) if base(&x) == base(&y) || *y == Ty::None || *x == Ty::None => (Ty::List(if *x == Ty::None { y } else { x }), format!("[...{ca}, ...{cb}]")),
                    (Ty::Int(_), Ty::Int(_), _) => (Ty::Int(None), Self::sum(op, &ca, &cb)),
                    (Ty::Money(_), Ty::Money(_), Op::Add | Op::Sub) | (Ty::Money(_), Ty::Int(_), Op::Mul | Op::Div) | (Ty::Int(_), Ty::Money(_), Op::Mul) => (Ty::Money(None), Self::sum(op, &ca, &cb)),
                    _ => self.k2(e.pos, format!("this doesn't work on {} and {}", tname(&ta), tname(&tb)), ""),
                }
            }
            E::ElseVal(a, b) => { let ((t, c), (tb, cb)) = (self.jx(a, u), self.jx(b, u)); match t { Ty::Opt(t) => { self.fit(&t, &tb, b, String::new()); (base(&t), format!("({c} ?? {cb})")) } Ty::Err => none, _ => self.k2(e.pos, "this value is never missing, so `else` does nothing".into(), "remove the `else`") } }
            E::Shape(n, fs) => {
                let Some(def) = self.shapes.get(n).cloned() else { self.d("K003", "", e.pos, format!("unknown shape `{n}`"), ""); return none };
                let mut o = vec![];
                for (f, x, p) in fs { let (t, c) = self.jx(x, u); match def.iter().find(|d| d.name == *f) { Some(d) => { self.fit(&d.ty, &t, x, String::new()); o.push(format!("{f}: {c}")); } None => self.d("K003", "", *p, format!("`{n}` has no field `{f}`"), "") } }
                for d in &def { if fs.iter().filter(|f| f.0 == d.name).count() != 1 { self.k2(e.pos, format!("`{}` must be given exactly once", d.name), ""); } }
                (Ty::Shape(n.clone()), format!("({{ {} }})", o.join(", ")))
            }
            E::Call(n, args) => {
                let v: Vec<(Ty, String)> = args.iter().map(|a| self.jx(a, u)).collect();
                if v.iter().any(|x| x.0 == Ty::Err) { return none; }
                let need = match n.as_str() { "now" | "today" => 0, "len" | "lower" => 1, "contains" | "add" | "remove" | "replace" | "matches" => 2, _ => v.len() };
                if v.len() != need { return self.k2(e.pos, format!("`{n}` takes {need} value(s)"), ""); }
                match n.as_str() {
                    "now" => (Ty::DateTime, "K.now()".into()), "today" => (Ty::Date, "K.today()".into()),
                    "len" => { if !matches!(v[0].0, Ty::List(_)) { self.fit(&Ty::Text(None), &v[0].0, &args[0], String::new()); } (Ty::Int(None), format!("[...{}].length", v[0].1)) }
                    "lower" => { self.fit(&Ty::Text(None), &v[0].0, &args[0], String::new()); (Ty::Text(None), format!("{}.toLowerCase()", v[0].1)) }
                    "contains" => { for i in 0..2 { self.fit(&Ty::Text(None), &v[i].0, &args[i], String::new()); } (Ty::Bool, format!("{}.toLowerCase().includes({}.toLowerCase())", v[0].1, v[1].1)) }
                    "add" | "remove" | "replace" => {
                        let Ty::List(t) = v[0].0.clone() else { return self.k2(e.pos, format!("`{n}` starts with a list"), &format!("like `notes = {n}(notes, note)`")) };
                        if n != "add" && !matches!(*t, Ty::Row(_) | Ty::None) { return self.k2(e.pos, format!("`{n}` works on lists of rows"), ""); }
                        if *t != Ty::None { self.fit(&t, &v[1].0, &args[1], String::new()); }
                        (Ty::List(if *t == Ty::None { Box::new(base(&v[1].0)) } else { t }), format!("K.{n}({}, {})", v[0].1, v[1].1))
                    }
                    "matches" => self.no(e.pos, "secrets can't be checked in the browser, because people can read and change what runs there", "send it to an endpoint and use matches(secret, input) there"),
                    _ => {
                        let Some(i) = self.funcs.iter().position(|f| f.0 == *n).filter(|i| *i < u.fns) else { self.d("K003", "", e.pos, format!("unknown function `{n}`"), "built in: now(), today(), len(x), lower(text), contains(text, part), add(list, x), remove(list, row), replace(list, row)"); return none };
                        if !self.js_fns.contains(n) { return self.no(e.pos, &format!("`{n}` checks secrets, so it can't run in the browser"), "use it in an endpoint"); }
                        let (_, ps, r) = self.funcs[i].clone();
                        if ps.len() != v.len() { return self.k2(e.pos, format!("`{n}` takes {} value(s)", ps.len()), ""); }
                        for ((p, x), a) in ps.iter().zip(&v).zip(args) { self.fit(p, &x.0, a, String::new()); }
                        (r, format!("f_{n}({})", v.iter().map(|x| x.1.clone()).collect::<Vec<_>>().join(", ")))
                    }
                }
            }
        }
    }
    fn sum(op: &Op, a: &str, b: &str) -> String { match op { Op::Div => format!("K.div({a}, {b})"), Op::Mod => format!("K.rem({a}, {b})"), Op::Add => format!("K.n({a} + {b})"), Op::Sub => format!("K.n({a} - {b})"), _ => format!("K.n({a} * {b})") } }
    fn jshow(&mut self, t: &Ty, c: &str, pos: Pos) -> String {
        match t {
            Ty::Text(_) | Ty::Email => c.into(), Ty::Int(_) | Ty::Id(_) => format!("String({c})"), Ty::Money(_) => format!("K.cash({c})"), Ty::Bool => format!("({c} ? \"Yes\" : \"No\")"), Ty::DateTime => format!("K.when({c})"), Ty::Date => format!("K.day({c})"), Ty::Enum(_) => format!("K.nice({c})"), Ty::Err => "\"\"".into(),
            t if sealed(t) => { self.d("K201", "A04 Cryptographic Failures", pos, "a secret can't be shown", "remove it"); "\"\"".into() }
            Ty::Opt(i) => { let x = self.jshow(i, "x", pos); format!("K.or({c}, (x) => {x})") }
            t => { self.k2(pos, format!("a whole {} can't be shown at once", tname(t)), "show its fields one by one, or use `for` on a list"); "\"\"".into() }
        }
    }
    fn jwords(&mut self, v: &[Expr], u: &mut Ui) -> String { let p: Vec<String> = v.iter().map(|e| { let (t, c) = self.jx(e, u); self.jshow(&t, &c, e.pos) }).collect(); format!("[{}].join(\" \")", p.join(", ")) }
    fn jurl(&mut self, path: &str, args: &Fields, u: &mut Ui, pos: Pos) -> String {
        let Some(page) = self.page_at(path, pos) else { return "\"/\"".into() };
        let mut o = vec![];
        for (n, e, p) in args {
            let (t, c) = self.jx(e, u);
            let Some(par) = page.params.iter().find(|x| x.name == *n) else { self.d("K003", "", *p, format!("`{path}` has no input `{n}`"), ""); continue };
            if sealed(&t) { self.d("K202", "A04 Cryptographic Failures", *p, "a secret can't be put in a link, because addresses are saved in logs and history", "remove it"); continue; }
            let want = self.resolve(&par.ty, par.pos, false);
            self.fit(&want, &t, e, String::new());
            o.push(format!("{n}: {c}"));
        }
        for p in &page.params { if !matches!(p.ty, Ty::Opt(_)) && !args.iter().any(|a| a.0 == p.name) { self.k2(pos, format!("the link needs `{}`", p.name), &format!("write `to {path} ({}: ...)`", p.name)); } }
        format!("K.url({}, {{ {} }})", js(path), o.join(", "))
    }
    /// Class names are fixed text from the program, switched on or off by yes/no values.
    fn jclass(&mut self, first: &str, st: &[(String, Option<Expr>)], u: &mut Ui, pos: Pos) -> String {
        let mut o = vec![js(first)];
        for (n, c) in st { self.style_ok(n, pos); let n = js(&format!("s_{n}")); o.push(match c { None => n, Some(c) => { let (t, x) = self.jx(c, u); self.want_bool(&t, c); format!("{x} && {n}") } }); }
        format!("K.c({})", o.join(", "))
    }
    pub fn style_ok(&mut self, n: &str, pos: Pos) {
        if crate::css::ALL.iter().any(|a| a.0 == n) { self.d("K002", "", pos, format!("`{n}` already applies to every element of that kind"), "remove it here, or make a style with another name"); }
        else if !self.p.styles.iter().any(|s| s.name == n && !s.motion) { self.d("K003", "", pos, format!("there is no style `{n}`"), format!("add `style {n} {{ ... }}`")); }
    }

    // ---------- what is on the screen ----------
    fn jview(&mut self, b: &[Stmt], u: &mut Ui, o: &str, pre: &str) -> String {
        let keep = u.vars.len();
        let mut c = String::new();
        for s in b { self.jitem(s, &[], u, o, pre, &mut c); }
        u.vars.truncate(keep);
        c
    }
    fn jitem(&mut self, s: &Stmt, st: &[(String, Option<Expr>)], u: &mut Ui, o: &str, pre: &str, c: &mut String) {
        u.site += 1;
        let n = u.site;
        let key = format!("{pre} + \"{n}\"");
        match &s.k {
            S::Styled(v, i) => self.jitem(i, v, u, o, pre, c),
            S::State(..) | S::OnStart(_) | S::Every(..) => { self.k2(s.pos, "this belongs at the top of the component, not inside something else".into(), "move it up"); }
            S::Let(x, e) => { let (t, v) = self.jx(e, u); self.fresh(x, u, s.pos); let _ = writeln!(c, "const v_{x} = {v};"); u.vars.push((x.clone(), t, format!("v_{x}"), Kind::Fixed)); }
            S::Title(v) | S::Heading(v) | S::Text(v) => { let w = self.jwords(v, u); let k = self.jclass("", st, u, s.pos); let _ = writeln!(c, "{o}.push(K.h({}, {key}, {{ c: {k} }}, [{w}]));", match &s.k { S::Title(_) => "\"h1\"", S::Heading(_) => "\"h2\"", _ => "\"p\"" }); }
            S::Box(f, b) => { let k = self.jclass(f, st, u, s.pos); let i = self.jview(b, u, &format!("o{n}"), pre); let _ = writeln!(c, "{{ const o{n} = [];\n{i}{o}.push(K.h(\"div\", {key}, {{ c: {k} }}, o{n})); }}"); }
            S::Link(v, to) => {
                let w = self.jwords(v, u);
                let k = self.jclass("", st, u, s.pos);
                let _ = match to { Goto::Web(a) => writeln!(c, "{o}.push(K.h(\"a\", {key}, {{ c: {k}, href: {}, rel: \"noopener noreferrer\" }}, [{w}]));", js(a)), Goto::Page(p, a) => { let l = self.jurl(p, a, u, s.pos); writeln!(c, "{o}.push(K.h(\"a\", {key}, {{ c: {k}, href: {l} }}, [{w}]));") } };
            }
            S::If(e, a, b) => { let (t, x) = self.jx(e, u); self.want_bool(&t, e); let (narrow, wide) = self.narrow(e, u); let mut ua = narrow; let ca = self.jview(a, &mut ua, o, pre); let mut ub = wide; ub.site = ua.site; let cb = self.jview(b, &mut ub, o, pre); u.site = ub.site; u.login = u.login.or(ub.login).or(ua.login); let _ = writeln!(c, "if ({x}) {{\n{ca}}} else {{\n{cb}}}"); }
            S::For(x, e, b, none) => {
                let (t, l) = self.jx(e, u);
                let t = match t { Ty::List(t) => *t, Ty::Err => Ty::Err, t => self.k2(e.pos, format!("{} is not a list", tname(&t)), "").0 };
                self.fresh(x, u, s.pos);
                let e2 = self.jview(none, u, o, pre);
                u.vars.push((x.clone(), t, format!("v_{x}"), Kind::Fixed));
                let b = self.jview(b, u, o, &format!("p{n}"));
                u.vars.pop();
                let _ = writeln!(c, "{{ const l{n} = {l}; if (!l{n}.length) {{\n{e2}}}\nl{n}.forEach((v_{x}, i{n}) => {{ const p{n} = {pre} + \"{n}:\" + K.id(v_{x}, i{n}) + \"/\";\n{b}}}); }}");
            }
            S::Button(v, a) => { let w = self.jwords(v, u); let k = self.jclass("", st, u, s.pos); let mut v = u.clone(); let a = self.jacts(a, &mut v); u.login = v.login; let _ = writeln!(c, "{o}.push(K.button(x, {key}, {k}, {w}, async () => {{\n{a}}}));"); }
            S::Input(it, a) => {
                let Some((t, code)) = u.vars.iter().rev().find(|v| v.0 == it.name && v.3 == Kind::State).and_then(|v| Some((u.full.iter().find(|f| f.0 == v.0)?.1.clone(), v.2.clone()))) else { self.k2(it.pos, format!("`{}` is not a state", it.name), &format!("add `state {} = \"\"` at the top of the component", it.name)); return };
                let label = it.label.clone().unwrap_or_else(|| { let s = it.name.replace('_', " "); s[..1].to_uppercase() + &s[1..] });
                let need = !matches!(t, Ty::Opt(_));
                let mut list = String::new();
                let (kind, a1, b1) = match unopt(&t) {
                    Ty::Id(want) => match &it.pick {
                        Some((e, by)) => { let (lt, l) = self.jx(e, u); if !matches!(&lt, Ty::List(r) if matches!(&**r, Ty::Row(x) if x == want)) && lt != Ty::Err { self.k2(e.pos, format!("`{}` can't be picked from {}", it.name, tname(&lt)), ""); }
                            match self.field(want, by) { Some(ft) => { let w = self.jshow(&ft, &format!("r.{by}"), e.pos); list = format!(", list: {l}.map((r) => [r.id, {w}])"); } None => self.d("K003", "", e.pos, format!("`{want}` has no field `{by}`"), "") } ("choice", 0, 0) }
                        None => { self.k2(it.pos, format!("people can't type the id of a `{want}`"), &format!("offer a list, like `input {} pick from things by name`", it.name)); return }
                    },
                    Ty::Enum(e) => { list = format!(", list: [{}]", self.enums[e].iter().map(|v| format!("[{0}, K.nice({0})]", js(v))).collect::<Vec<_>>().join(", ")); ("choice", 0, 0) }
                    Ty::Bool => (if need { "tick" } else { "yesno" }, 0, 0),
                    Ty::Text(r) => { let r = r.unwrap_or((0, 100_000)); (if r.1 > 200 && r.1 < 100_000 { "long" } else { "text" }, r.0, r.1) }
                    Ty::Secret(i) => match **i { Ty::Text(Some(r)) => ("password", r.0, r.1), _ => ("password", 0, 1000) },
                    Ty::Int(r) => { let r = r.unwrap_or((-9_007_199_254_740_991, 9_007_199_254_740_991)); ("number", r.0, r.1) } Ty::Money(r) => { let r = r.unwrap_or((-9_007_199_254_740_991, 9_007_199_254_740_991)); ("money", r.0, r.1) }
                    Ty::Email => ("email", 3, 254), Ty::Date => ("date", 0, 0), Ty::DateTime => ("datetime-local", 0, 0), Ty::Err => return, t => { self.k2(it.pos, format!("people can't type a {}", tname(t)), ""); return }
                };
                let k = self.jclass("", st, u, s.pos);
                let a = if a.is_empty() { "null".into() } else { format!("async () => {{\n{}}}", self.jlater(a, u)) };
                let _ = writeln!(c, "K.input(x, {o}, {key}, {{ c: {k}, label: {}, kind: \"{kind}\", a: {a1}, b: {b1}, need: {need}, name: {}, value: {code}, set: (v) => {{ {code} = v; }}, then: {a}{list} }});", js(&label), js(&it.name));
            }
            S::Show(name, args, on, pos) => {
                if !st.is_empty() { self.k2(s.pos, "a component can't take a style".into(), "put it in a `box` with that style"); }
                let Some((ps, sends)) = self.comps.get(name).map(|c| (c.params.clone(), c.sends.clone())) else { self.no_comp(name, *pos); return };
                u.login = u.login.or(self.comps[name].login);
                let mut p = vec![];
                for (f, e, fp) in args { let (t, x) = self.jx(e, u); match ps.iter().find(|p| p.0 == *f) { Some(w) => { self.fit(&w.1, &t, e, String::new()); p.push(format!("{f}: {x}")); } None => self.d("K003", "", *fp, format!("`{name}` has no input `{f}`"), "") } }
                for w in &ps { if !matches!(w.1, Ty::Opt(_)) && !args.iter().any(|a| a.0 == w.0) { self.k2(*pos, format!("`{name}` needs `{}`", w.0), ""); } else if !args.iter().any(|a| a.0 == w.0) { p.push(format!("{}: null", w.0)); } }
                let mut h = vec![];
                for (ev, var, acts) in on {
                    let Some((_, t)) = sends.iter().find(|x| x.0 == *ev).cloned() else { self.d("K003", "", *pos, format!("`{name}` never sends `{ev}`"), format!("add `sends {ev}` after its inputs")); continue };
                    let k = u.vars.len();
                    match (var, t) { (Some(v), Some(t)) => { let t = self.resolve(&t, *pos, false); u.vars.push((v.clone(), t, format!("v_{v}"), Kind::Fixed)); } (Some(_), None) => { self.k2(*pos, format!("`{ev}` comes without a value"), ""); } _ => {} }
                    let a = self.jlater(acts, u);
                    u.vars.truncate(k);
                    h.push(format!("{ev}: async ({}) => {{\n{a}}}", var.as_ref().map_or(String::new(), |v| format!("v_{v}"))));
                }
                let _ = writeln!(c, "{o}.push({{ comp: C.{name}, k: {key}, p: {{ {} }}, on: {{ {} }}, up: x }});", p.join(", "), h.join(", "));
            }
            _ => { self.k2(s.pos, "this doesn't belong in a component's view".into(), "put actions inside a button, like `button \"Save\" { ... }`"); }
        }
    }
    pub fn no_comp(&mut self, n: &str, pos: Pos) { let later = self.p.components.iter().any(|c| c.name == n); self.d("K003", "", pos, format!("there is no component `{n}`{}", if later { " yet" } else { "" }), if later { "write it above the place where it is shown" } else { "" }); }
    /// After `if x is not none`, x is known to be there.
    fn narrow(&self, e: &Expr, u: &Ui) -> (Ui, Ui) {
        let (mut a, mut b) = (u.clone(), u.clone());
        fn go(e: &Expr, a: &mut Ui, b: &mut Ui) {
            let strip = |u: &mut Ui, n: &str| if let Some(v) = u.vars.iter_mut().rev().find(|v| v.0 == n) { if let Ty::Opt(t) = v.1.clone() { v.1 = *t; } };
            match &e.k {
                E::Bin(op @ (Op::Eq | Op::Ne), x, y) => if let (E::Var(n), E::None) | (E::None, E::Var(n)) = (&x.k, &y.k) { if *op == Op::Ne { strip(a, n) } else { strip(b, n) } },
                E::Bin(Op::And, x, y) => { let mut no = b.clone(); go(x, a, &mut no); go(y, a, &mut no); }
                _ => {}
            }
        }
        go(e, &mut a, &mut b);
        (a, b)
    }
    fn fresh(&mut self, n: &str, u: &Ui, pos: Pos) { if u.vars.iter().any(|v| v.0 == *n) { self.d("K004", "", pos, format!("`{n}` already exists"), "pick another name"); } }

    // ---------- what happens ----------
    /// Actions that run some time after the screen was drawn.
    fn jlater(&mut self, b: &[Stmt], u: &mut Ui) -> String { let mut v = u.clone(); v.waited(); let c = self.jacts(b, &mut v); u.login = v.login; c }
    fn jacts(&mut self, b: &[Stmt], u: &mut Ui) -> String {
        let keep = u.vars.len();
        let mut c = String::new();
        for (i, s) in b.iter().enumerate() {
            match &s.k {
                S::Let(x, e) => { let (t, v) = self.jx(e, u); self.fresh(x, u, s.pos); let _ = writeln!(c, "const v_{x} = {v};"); u.vars.push((x.clone(), t, format!("v_{x}"), Kind::Fixed)); }
                S::Set(n, e) => {
                    let (t, v) = self.jx(e, u);
                    match u.vars.iter().rev().find(|x| x.0 == *n).cloned() {
                        Some((_, _, code, Kind::State)) => { let want = u.full.iter().find(|f| f.0 == *n).map_or(Ty::Err, |f| f.1.clone()); if let Some(v) = u.vars.iter_mut().rev().find(|v| v.0 == *n) { v.1 = want.clone(); } u.waits += 1; if !(matches!(want, Ty::List(_)) && t == Ty::List(Box::new(Ty::None))) { self.fit(&want, &t, e, String::new()); } let _ = writeln!(c, "{code} = {v}; x.draw();"); }
                        Some(_) => { self.k2(s.pos, format!("`{n}` can't be changed"), "only a `state` can change"); }
                        None => self.d("K003", "", s.pos, format!("unknown name `{n}`"), format!("add `state {n} = ...` at the top of the component")),
                    }
                }
                S::If(e, a, d) => { let (t, x) = self.jx(e, u); self.want_bool(&t, e); let (mut ua, mut ub) = self.narrow(e, u); let ca = self.jacts(a, &mut ua); ub.site = ua.site; let cb = self.jacts(d, &mut ub); u.joined(&ua, &ub); let _ = writeln!(c, "if ({x}) {{\n{ca}}} else {{\n{cb}}}"); }
                S::Require(e, _, m) => { let (t, x) = self.jx(e, u); self.want_bool(&t, e); let _ = writeln!(c, "if (!{x}) throw K.fail({});", js(m)); }
                S::Fail(_, m) => { let _ = writeln!(c, "throw K.fail({});", js(m)); }
                S::Call(x, e, other) => {
                    let E::Ask(m, p, args) = &e.k else { continue };
                    let Some(r) = self.p.routes.iter().position(|r| r.method == *m && r.path == *p) else { self.d("K003", "", e.pos, format!("there is no endpoint `{m} {p}`"), "write the endpoint first, exactly as it is declared"); continue };
                    self.asks.insert(r);
                    let route = self.p.routes[r].clone();
                    if !route.public { u.login = u.login.or(Some(e.pos)); }
                    let mut o = vec![];
                    for (n, v, ap) in args {
                        let (t, code) = self.jx(v, u);
                        let Some(par) = route.params.iter().find(|x| x.name == *n) else { self.d("K003", "", *ap, format!("`{m} {p}` has no input `{n}`"), ""); continue };
                        let want = self.resolve(&par.ty, par.pos, false);
                        self.fit(&want, &t, v, String::new());
                        o.push(format!("{n}: {code}"));
                    }
                    for x in &route.params { if !matches!(x.ty, Ty::Opt(_)) && !args.iter().any(|a| a.0 == x.name) { self.k2(e.pos, format!("`{}` is missing", x.name), &format!("add it, like `({}: ...)`", x.name)); } }
                    let sent = o.join(", ");
                    // What was typed wrong is never sent, and never silently replaced by the last good value.
                    let used: Vec<String> = u.vars.iter().filter(|v| v.3 == Kind::State && sent.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')).any(|w| w == v.2 || w.starts_with(&format!("{}.", v.2)))).map(|v| js(&v.0)).collect();
                    let ask = format!("await K.ask({r}, {}{{ {sent} }})", if used.is_empty() { String::new() } else { format!("x.good([{}]) && ", used.join(", ")) });
                    let ret = self.resolve(&route.ret, route.pos, false);
                    if let Some(n) = x { self.fresh(n, u, s.pos); if ret == Ty::Ok { self.k2(s.pos, format!("`{m} {p}` returns nothing"), "use `call` without `let`"); } let _ = writeln!(c, "let v_{n};"); }
                    u.waited();
                    let into = x.as_ref().map_or(String::new(), |n| format!("v_{n} = "));
                    let _ = match other {
                        None => writeln!(c, "{into}{ask};"),
                        Some(b) => { let k = u.vars.len(); u.vars.push(("error".into(), Ty::Text(None), "v_error".into(), Kind::Fixed)); let b = self.jacts(b, u); u.vars.truncate(k); writeln!(c, "try {{ {into}{ask}; }} catch (e) {{ const v_error = K.why(e);\n{b}return; }}") }
                    };
                    if let Some(n) = x { u.vars.push((n.clone(), ret, format!("v_{n}"), Kind::Fixed)); }
                }
                S::Go(p, a) => { let l = self.jurl(p, a, u, s.pos); let _ = writeln!(c, "return K.go({l});"); if i + 1 < b.len() { self.d("K005", "", b[i + 1].pos, "this line can never run", "remove it"); break; } }
                S::Send(n, v) => {
                    let val = v.as_ref().map(|e| (self.jx(e, u), e));
                    match u.sends.iter().find(|x| x.0 == *n).cloned() {
                        None => self.d("K003", "", s.pos, format!("this component doesn't declare `{n}`"), format!("add `sends {n}` after its inputs")),
                        Some((_, want)) => match (want, &val) { (Some(w), Some(((t, _), e))) => { let w = self.resolve(&w, s.pos, false); self.fit(&w, t, e, String::new()); } (None, None) => {} (Some(_), None) => { self.k2(s.pos, format!("`{n}` needs a value"), &format!("like `send {n}(note)`")); } (None, Some(_)) => { self.k2(s.pos, format!("`{n}` takes no value"), ""); } },
                    }
                    u.waited();
                    let _ = writeln!(c, "await x.send({}, {});", js(n), val.map_or("null".into(), |v| v.0 .1));
                }
                S::Do(e) => { self.jx(e, u); }
                _ => { self.k2(s.pos, "this can't happen inside an action".into(), "actions can set state, use `call`, `send`, `go to`, `if` and `let`"); }
            }
        }
        u.vars.truncate(keep);
        c
    }

    // ---------- whole program ----------
    fn jpure(&mut self, b: &[Stmt], u: &mut Ui) -> String {
        let keep = u.vars.len();
        let mut c = String::new();
        for s in b { match &s.k {
            S::Let(x, e) => { let (t, v) = self.jx(e, u); let _ = writeln!(c, "const v_{x} = {v};"); u.vars.push((x.clone(), t, format!("v_{x}"), Kind::Fixed)); }
            S::If(e, a, d) => { let (_, x) = self.jx(e, u); let (a, d) = (self.jpure(a, u), self.jpure(d, u)); let _ = writeln!(c, "if ({x}) {{\n{a}}} else {{\n{d}}}"); }
            S::Require(e, _, m) => { let (_, x) = self.jx(e, u); let _ = writeln!(c, "if (!{x}) throw K.fail({});", js(m)); }
            S::Fail(_, m) => { let _ = writeln!(c, "throw K.fail({});", js(m)); }
            S::Return(e) => { let (_, x) = self.jx(e, u); let _ = writeln!(c, "return {x};"); }
            _ => {}
        } }
        u.vars.truncate(keep);
        c
    }
    pub fn components(&mut self) -> String {
        let mut o = String::new();
        // Functions are shared with the server. One that can't run in the browser is only a problem if a component uses it.
        for (i, f) in self.p.funcs.clone().iter().enumerate() {
            let ps = self.funcs[i].1.clone();
            let mut u = Ui { vars: f.params.iter().zip(&ps).map(|(p, t)| (p.name.clone(), t.clone(), format!("v_{}", p.name), Kind::Fixed)).collect(), sends: vec![], login: None, fns: i, site: 0, full: vec![], waits: 0 };
            let before = self.diags.clone();
            let b = self.jpure(&f.body, &mut u);
            let clean = self.diags.len() == before.len();
            self.diags = before;
            if clean && !ps.iter().any(sealed) && !sealed(&self.funcs[i].2) { self.js_fns.insert(f.name.clone()); let _ = writeln!(o, "const f_{} = ({}) => {{\n{b}}};", f.name, f.params.iter().map(|p| format!("v_{}", p.name)).collect::<Vec<_>>().join(", ")); }
        }
        for c in self.p.components.clone() {
            if self.comps.contains_key(&c.name) { self.d("K004", "", c.pos, format!("`{}` is already defined", c.name), ""); }
            let mut u = Ui { vars: vec![], sends: c.sends.clone(), login: None, fns: self.funcs.len(), site: 0, full: vec![], waits: 0 };
            let mut params = vec![];
            for p in &c.params {
                let t = self.resolve(&p.ty, p.pos, false);
                if sealed(&t) { self.d("K201", "A04 Cryptographic Failures", p.pos, "a component runs in the browser, so it can't be given a secret", "keep secrets in endpoints"); }
                self.fresh(&p.name, &u, p.pos);
                u.full.push((p.name.clone(), t.clone()));
                u.vars.push((p.name.clone(), t.clone(), format!("x.p.{}", p.name), Kind::Fixed));
                params.push((p.name.clone(), t));
            }
            for (n, t) in &c.sends { if let Some(t) = t { let t = self.resolve(t, c.pos, false); if sealed(&t) { self.d("K201", "A04 Cryptographic Failures", c.pos, format!("`{n}` can't carry a secret"), ""); } } }
            let (mut init, mut start, mut every, mut view) = (String::new(), String::new(), String::new(), vec![]);
            for s in &c.body {
                match &s.k {
                    S::State(n, t, e) => {
                        let (got, v) = self.jx(e, &mut u);
                        self.fresh(n, &u, s.pos);
                        let t = match t { Some(t) => { let t = self.resolve(t, s.pos, false); if got != Ty::List(Box::new(Ty::None)) || !matches!(t, Ty::List(_)) { self.fit(&t, &got, e, String::new()); } t }
                            None => { if got == Ty::None || got == Ty::List(Box::new(Ty::None)) { self.k2(s.pos, format!("say what `{n}` will hold"), &format!("like `state {n}: [Note] = []` or `state {n}: Text(0..80)? = none`")); } base_keep(&got) } };
                        let _ = writeln!(init, "x.s.{n} = {v};");
                        u.full.push((n.clone(), t.clone()));
                        u.vars.push((n.clone(), t, format!("x.s.{n}"), Kind::State));
                    }
                    S::OnStart(a) => start += &self.jacts(a, &mut u),
                    S::Every(t, a) => { let a = self.jacts(a, &mut u); let _ = write!(every, "[{}, async () => {{\n{a}}}], ", t.min(&86_400) * 1000); }
                    _ => view.push(s.clone()),
                }
            }
            // States may be used above the line where they are written in the view, but not in each other.
            let v = self.jview(&view, &mut u, "o", "\"\"");
            let _ = writeln!(o, "C.{} = {{\ninit: (x) => {{\n{init}}},\nstart: {},\nevery: (x) => [{every}],\nview: (x) => {{ const o = [];\n{v}return o; }} }};", c.name, if start.is_empty() { "null".into() } else { format!("async (x) => {{\n{start}}}") });
            self.comps.insert(c.name.clone(), Comp { params, sends: c.sends.clone(), login: u.login });
        }
        if self.p.components.is_empty() { String::new() } else { format!("\"use strict\";\n(() => {{\nconst C = {{}};\n{o}\nK.boot(C);\n}})();\n") }
    }
}
fn base_keep(t: &Ty) -> Ty { match t { Ty::Opt(t) => Ty::Opt(Box::new(base(t))), t => base(t) } }
