use crate::ast::*;

#[derive(Clone, Debug, PartialEq)]
pub enum T { Id(String), Int(i64), Str(String), Path(String), Css(String), Sym(&'static str), Eof }

const SYMS: &[&str] = &["->", "==", "!=", "<=", ">=", "..", "(", ")", "{", "}", "[", "]", "<", ">", ",", ":", "=", "+", "-", "*", "/", "%", "?", "."];
const METHODS: &[&str] = &["get", "post", "put", "patch", "delete"];
const BEFORE_PATH: &[&str] = &["get", "post", "put", "patch", "delete", "page", "to", "then"];

pub fn err(pos: Pos, msg: impl Into<String>, help: impl Into<String>) -> Diag {
    Diag { code: "K001", owasp: "", pos, msg: msg.into(), help: help.into() }
}

pub fn is_email(s: &str) -> bool { matches!(s.split('@').collect::<Vec<_>>()[..], [a, d] if !a.is_empty() && d.contains('.')) && s.chars().all(|c| c.is_ascii_alphanumeric() || "@.-_+".contains(c)) }

pub fn lex(src: &str) -> Result<Vec<(T, Pos)>, Diag> {
    let c: Vec<char> = src.chars().collect();
    let (mut i, mut line, mut col) = (0, 1, 1);
    let mut out: Vec<(T, Pos)> = vec![];
    let mut deep = 0i32;
    while i < c.len() {
        let pos = Pos { line, col };
        let ch = c[i];
        if ch == '\n' { line += 1; col = 1; i += 1; continue; }
        if ch.is_whitespace() { i += 1; col += 1; continue; }
        // A path comes straight after a method name: get /things/:id
        if ch == '/' && c.get(i + 1) != Some(&'/') {
            if let Some((T::Id(m), _)) = out.last() {
                if BEFORE_PATH.contains(&m.as_str()) {
                    let s = i;
                    while i < c.len() && !c[i].is_whitespace() && c[i] != '(' && c[i] != '{' { i += 1; }
                    col += i - s;
                    out.push((T::Path(c[s..i].iter().collect()), pos));
                    continue;
                }
            }
        }
        // `style Name {` at the top level holds CSS, which has its own rules: take it whole.
        if ch == '{' && deep == 0 && out.len() >= 2 && matches!(&out[out.len() - 2].0, T::Id(w) if w == "style" || w == "animation") {
            let (s, mut d) = (i + 1, 0);
            loop {
                match c.get(i) { None => return Err(err(pos, "this { is never closed", "")), Some('{') => d += 1, Some('}') => { d -= 1; } Some('\n') => { line += 1; col = 0; } _ => {} }
                i += 1; col += 1;
                if d == 0 { break; }
            }
            out.push((T::Css(c[s..i - 1].iter().collect()), pos));
            continue;
        }
        if ch == '{' { deep += 1; }
        if ch == '}' { deep -= 1; }
        if ch == '#' || (ch == '/' && c.get(i + 1) == Some(&'/')) {
            while i < c.len() && c[i] != '\n' { i += 1; }
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let s = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_') { i += 1; }
            col += i - s;
            out.push((T::Id(c[s..i].iter().collect()), pos));
            continue;
        }
        if ch.is_ascii_digit() {
            let s = i;
            while i < c.len() && (c[i].is_ascii_digit() || c[i] == '_') { i += 1; }
            col += i - s;
            let t: String = c[s..i].iter().filter(|x| **x != '_').collect();
            out.push((T::Int(t.parse().map_err(|_| err(pos, "this number is too big", ""))?), pos));
            continue;
        }
        if ch == '"' {
            let mut s = String::new();
            i += 1; col += 1;
            loop {
                match c.get(i) {
                    None | Some('\n') => return Err(err(pos, "this text is never closed", "add a closing \"")),
                    Some('"') => { i += 1; col += 1; break; }
                    Some('\\') => {
                        let e = c.get(i + 1).copied().unwrap_or(' ');
                        s.push(match e { 'n' => '\n', 't' => '\t', '"' => '"', '\\' => '\\',
                            _ => return Err(err(Pos { line, col }, "unknown escape in text", "use \\n, \\t, \\\" or \\\\")) });
                        i += 2; col += 2;
                    }
                    Some(x) => { s.push(*x); i += 1; col += 1; }
                }
            }
            out.push((T::Str(s), pos));
            continue;
        }
        let two: String = c[i..(i + 2).min(c.len())].iter().collect();
        let one = ch.to_string();
        let hit = SYMS.iter().find(|s| **s == two).or_else(|| SYMS.iter().find(|s| **s == one));
        match hit {
            Some(s) => { i += s.len(); col += s.len(); out.push((T::Sym(s), pos)); }
            None => return Err(err(pos, format!("unexpected character `{}`", ch.escape_default()), "")),
        }
    }
    out.push((T::Eof, Pos { line, col }));
    Ok(out)
}

pub struct P { t: Vec<(T, Pos)>, i: usize, depth: usize, page: bool, comp: bool, act: bool, lines: Vec<String> }
type R<X> = Result<X, Diag>;

fn show(t: &T) -> String {
    match t { T::Id(s) => format!("`{s}`"), T::Int(n) => format!("`{n}`"), T::Str(_) => "text".into(), T::Css(_) => "a style".into(),
        T::Path(p) => format!("`{p}`"), T::Sym(s) => format!("`{s}`"), T::Eof => "end of file".into() }
}

const RESERVED: &[&str] = &["caller", "find", "all", "count", "sum", "insert", "update", "delete", "exists", "where", "let", "if", "else",
    "return", "fail", "require", "log", "and", "or", "not", "true", "false", "none", "ok", "limit", "order", "is", "for", "in", "to", "then", "page"];

pub fn parse(src: &str) -> R<Program> {
    let mut p = P { t: lex(src)?, i: 0, depth: 0, page: false, comp: false, act: false, lines: src.lines().map(|s| s.to_string()).collect() };
    p.program()
}

impl P {
    fn peek(&self) -> &T { &self.t[self.i].0 }
    fn peek2(&self) -> &T { &self.t[(self.i + 1).min(self.t.len() - 1)].0 }
    fn pos(&self) -> Pos { self.t[self.i].1 }
    fn next(&mut self) -> T { let t = self.t[self.i].0.clone(); if self.i + 1 < self.t.len() { self.i += 1; } t }
    fn is(&self, s: &str) -> bool { matches!(self.peek(), T::Sym(x) if *x == s) }
    fn kw(&self, s: &str) -> bool { matches!(self.peek(), T::Id(x) if x == s) }
    fn eat(&mut self, s: &str) -> bool { if self.is(s) { self.next(); true } else { false } }
    fn eat_kw(&mut self, s: &str) -> bool { if self.kw(s) { self.next(); true } else { false } }
    fn want(&mut self, s: &str) -> R<()> {
        if self.eat(s) { Ok(()) } else { Err(err(self.pos(), format!("expected `{s}`, found {}", show(self.peek())), "")) }
    }
    fn want_kw(&mut self, s: &str) -> R<()> {
        if self.eat_kw(s) { Ok(()) } else { Err(err(self.pos(), format!("expected `{s}`, found {}", show(self.peek())), "")) }
    }
    fn ident(&mut self) -> R<String> {
        let pos = self.pos();
        match self.next() { T::Id(s) => Ok(s), t => Err(err(pos, format!("expected a name, found {}", show(&t)), "")) }
    }
    fn new_name(&mut self) -> R<String> {
        let pos = self.pos();
        let n = self.ident()?;
        if RESERVED.contains(&n.as_str()) { return Err(err(pos, format!("`{n}` is a reserved word"), "pick another name")); }
        if n.contains("__") || n.starts_with('_') || n.len() > 40 {
            return Err(err(pos, format!("`{n}` is not an allowed name"), "names must be 40 letters or fewer, not start with _, and not contain __"));
        }
        Ok(n)
    }
    fn type_name(&mut self) -> R<String> {
        let pos = self.pos();
        let n = self.new_name()?;
        if !n.starts_with(|c: char| c.is_ascii_uppercase()) { return Err(err(pos, format!("`{n}` must start with a capital letter"), "")); }
        if ["Int", "Money", "Text", "Email", "Bool", "DateTime", "Date", "Password", "Secret", "Id", "Ok"].contains(&n.as_str()) {
            return Err(err(pos, format!("`{n}` is a built-in type"), "pick another name"));
        }
        Ok(n)
    }
    fn var_name(&mut self) -> R<String> {
        let pos = self.pos();
        let n = self.new_name()?;
        if !n.starts_with(|c: char| c.is_ascii_lowercase()) { return Err(err(pos, format!("`{n}` must start with a small letter"), "")); }
        Ok(n)
    }
    fn int(&mut self) -> R<i64> {
        let neg = self.eat("-");
        let pos = self.pos();
        match self.next() { T::Int(n) => Ok(if neg { -n } else { n }), t => Err(err(pos, format!("expected a number, found {}", show(&t)), "")) }
    }
    fn text(&mut self) -> R<String> {
        let pos = self.pos();
        match self.next() { T::Str(s) => Ok(s), t => Err(err(pos, format!("expected text in quotes, found {}", show(&t)),
            "messages must be fixed text, so user data can never slip into them")) }
    }
    fn secs(&mut self, n: i64) -> R<i64> {
        let pos = self.pos();
        let u = self.ident()?;
        let k = match u.trim_end_matches('s') { "second" => 1, "minute" => 60, "hour" => 3600, "day" => 86400,
            _ => return Err(err(pos, "expected seconds, minutes, hours or days", "")) };
        n.checked_mul(k).filter(|x| *x > 0).ok_or_else(|| err(pos, "this time must be above zero and not enormous", ""))
    }
    fn n_per(&mut self) -> R<(i64, i64)> {
        let pos = self.pos();
        let n = self.int()?;
        if n < 1 || n > 1_000_000 { return Err(err(pos, "this must be between 1 and 1000000", "")); }
        self.want_kw("per")?;
        let k = if matches!(self.peek(), T::Int(_)) { self.int()? } else { 1 };
        Ok((n, self.secs(k)?))
    }

    fn program(&mut self) -> R<Program> {
        let mut g = Program::default();
        loop {
            let pos = self.pos();
            match self.peek().clone() {
                T::Eof => return Ok(g),
                T::Id(s) => match s.as_str() {
                    "app" => { self.next(); g.name = Some(self.text()?); }
                    "rate" => { self.next(); g.rate = Some(self.n_per()?); }
                    "timeout" => { self.next(); let n = self.int()?; g.timeout = Some(self.secs(n)?); }
                    "enum" => {
                        self.next();
                        let n = self.type_name()?;
                        self.want("{")?;
                        let mut v = vec![];
                        while !self.is("}") { v.push(self.new_name()?); if !self.eat(",") { break; } }
                        self.want("}")?;
                        if v.is_empty() { return Err(err(pos, "an enum needs at least one value", "")); }
                        g.enums.push((n, v, pos));
                    }
                    "shape" => {
                        self.next();
                        let n = self.type_name()?;
                        self.want("{")?;
                        let ps = self.params("}")?;
                        g.shapes.push((n, ps, pos));
                    }
                    "auth" => { let a = self.auth()?; if g.auth.is_some() { return Err(err(pos, "there can be only one auth block", "")); } g.auth = Some(a); }
                    "table" => { let t = self.table()?; g.tables.push(t); }
                    "fn" => {
                        self.next();
                        let name = self.var_name()?;
                        self.want("(")?;
                        let params = self.params(")")?;
                        self.want("->")?;
                        let ret = self.ty()?;
                        let body = self.block()?;
                        g.funcs.push(Func { name, params, ret, body, pos });
                    }
                    "accent" => {
                        self.next();
                        let c = self.text()?;
                        if c.len() != 7 || !c.starts_with('#') || !c[1..].chars().all(|x| x.is_ascii_hexdigit()) { return Err(err(pos, "accent must be a colour like \"#0b6b5c\"", "")); }
                        g.accent = Some(c);
                    }
                    "alerts_to" => { self.next(); let t = self.text()?; if !is_email(&t) { return Err(err(pos, "alerts_to must be an email address", "")); } g.alerts = Some(t); }
                    "style" | "animation" => {
                        self.next();
                        let name = self.type_name()?;
                        match self.next() { T::Css(raw) => g.styles.push(Style { name, motion: s == "animation", raw, pos }), _ => return Err(err(pos, "expected { after the name", "like `style Big { font-size: 24px }`")) }
                    }
                    "component" => {
                        self.next();
                        let name = self.type_name()?;
                        let params = if self.eat("(") { self.params(")")? } else { vec![] };
                        let mut sends = vec![];
                        while self.eat_kw("sends") { loop { let n = self.var_name()?; let t = if self.eat("(") { let t = self.ty()?; self.want(")")?; Some(t) } else { None }; sends.push((n, t)); if !self.eat(",") { break; } } }
                        self.comp = true;
                        let body = self.block();
                        self.comp = false;
                        g.components.push(Component { name, params, sends, body: body?, pos });
                    }
                    "menu" => { self.next(); self.page = true; g.menu = self.block()?; self.page = false; }
                    "public" => { self.next(); let r = self.route(true)?; g.routes.push(r); }
                    m if METHODS.contains(&m) || m == "page" => { let r = self.route(false)?; g.routes.push(r); }
                    _ => return Err(err(pos, format!("unexpected `{s}`"), "expected app, rate, timeout, auth, enum, shape, table, fn, menu, style, component, a page like `page /things`, or an endpoint like `get /things`")),
                },
                t => return Err(err(pos, format!("unexpected {}", show(&t)), "")),
            }
        }
    }

    fn auth(&mut self) -> R<Auth> {
        let pos = self.pos();
        self.next();
        let table = self.type_name()?;
        self.want("{")?;
        let mut a = Auth { table, signup: None, session_secs: None, attempts: None, pw_min: None, email_from: None, link_secs: None, two_step: false, pos };
        while !self.eat("}") {
            let p = self.pos();
            match self.ident()?.as_str() {
                "signup" => {
                    self.want("(")?;
                    let mut v = vec![];
                    while !self.is(")") { v.push(self.ident()?); if !self.eat(",") { break; } }
                    self.want(")")?;
                    a.signup = Some(v);
                }
                "session" => { let n = self.int()?; a.session_secs = Some(self.secs(n)?); }
                "login_attempts" => a.attempts = Some(self.n_per()?),
                "email_from" => { let t = self.text()?; if !is_email(&t) { return Err(err(p, "email_from must be an email address", "like \"no-reply@example.com\"")); } a.email_from = Some(t); }
                "link_expiry" => { let n = self.int()?; a.link_secs = Some(self.secs(n)?); }
                "two_step" => a.two_step = true,
                "password_min" => a.pw_min = Some(self.int()?),
                x => return Err(err(p, format!("unknown auth setting `{x}`"), "use signup(...), session, login_attempts, password_min, two_step, email_from or link_expiry")),
            }
        }
        Ok(a)
    }

    fn table(&mut self) -> R<Table> {
        let pos = self.pos();
        self.next();
        let name = self.type_name()?;
        self.want("{")?;
        let mut t = Table { name, fields: vec![], allows: vec![], uniques: vec![], promises: vec![], pos };
        while !self.eat("}") {
            let p = self.pos();
            if self.kw("allow") && !matches!(self.peek2(), T::Sym(":")) {
                self.next();
                let act = match self.ident()?.as_str() { "read" => Act::Read, "create" => Act::Create, "update" => Act::Update, "delete" => Act::Delete,
                    x => return Err(err(p, format!("unknown action `{x}`"), "use read, create, update or delete")) };
                let mut fields = vec![];
                if act == Act::Update {
                    if !self.is("(") {
                        return Err(Diag { code: "K105", owasp: "A01 Broken Access Control", pos: p, msg: "an update rule must list the fields it opens".into(),
                            help: "write `allow update(title, amount) if owner is caller` so nobody can change a field you forgot about".into() });
                    }
                    self.want("(")?;
                    while !self.is(")") { fields.push(self.ident()?); if !self.eat(",") { break; } }
                    self.want(")")?;
                }
                let who = if self.eat_kw("for") {
                    if self.eat_kw("everyone") { Who::Public }
                    else if self.eat_kw("any") { self.want_kw("login")?; Who::SignedIn }
                    else { return Err(err(self.pos(), "expected `everyone` or `any login`", "`for everyone` means the whole internet, `for any login` means every signed-in user")); }
                } else { Who::Rule };
                let mut only = self.only_in()?;
                let cond = if self.eat_kw("if") { Some(self.expr()?) } else { None };
                if only.is_none() { only = self.only_in()?; }
                let end = self.t[self.i - 1].1.line;
                let src = self.lines[p.line - 1..end].iter().map(|s| s.trim()).collect::<Vec<_>>().join(" ");
                t.allows.push(Allow { act, fields, who, only, cond, pos: p, src });
            } else if self.kw("promise") && !matches!(self.peek2(), T::Sym(":")) {
                self.next();
                let k = if self.kw("locked") && matches!(self.peek2(), T::Id(s) if s == "once") { self.next(); self.next(); Keep::Locked(self.bin(0)?) }
                    else if matches!(self.peek2(), T::Id(s) if s == "goes") {
                        let f = self.ident()?;
                        self.next();
                        let mut v = vec![self.ident()?];
                        while self.eat(",") { v.push(self.ident()?); }
                        Keep::Goes(f, v)
                    } else { Keep::Always(self.bin(0)?) };
                let end = self.t[self.i - 1].1;
                let src = if end.line == p.line { self.lines[p.line - 1].chars().skip(p.col - 1).collect::<String>() } else { self.lines[p.line - 1..end.line].iter().map(|s| s.trim()).collect::<Vec<_>>().join(" ") };
                let src = src.trim_start().trim_start_matches("promise").split("//").next().unwrap_or("").trim().trim_end_matches('}').trim().to_string();
                t.promises.push(Promise { k, pos: p, src });
            } else if self.kw("unique") && matches!(self.peek2(), T::Sym("(")) {
                self.next(); self.next();
                let mut v = vec![];
                while !self.is(")") { v.push(self.ident()?); if !self.eat(",") { break; } }
                self.want(")")?;
                t.uniques.push(v);
            } else {
                let name = self.var_name()?;
                self.want(":")?;
                let ty = self.ty()?;
                let unique = !matches!(self.peek2(), T::Sym("(")) && self.eat_kw("unique");
                let any_case = unique && self.eat_kw("any") && { self.want_kw("case")?; true };
                let default = if self.eat("=") { Some(self.expr()?) } else { None };
                let late = !unique && !matches!(self.peek2(), T::Sym("(")) && self.eat_kw("unique");
                let any_case = any_case || late && self.eat_kw("any") && { self.want_kw("case")?; true };
                let unique = unique || late;
                t.fields.push(Field { name, ty, unique, any_case, default, pos: p });
                self.eat(",");
            }
        }
        Ok(t)
    }

    fn only_in(&mut self) -> R<Option<String>> {
        if !self.eat_kw("only") { return Ok(None); }
        self.want_kw("in")?;
        let pos = self.pos();
        let m = self.ident()?;
        match self.next() { T::Path(p) if METHODS.contains(&m.as_str()) || m == "page" => Ok(Some(format!("{m} {p}"))),
            _ => Err(err(pos, "expected one endpoint or page after `only in`", "like `only in post /orders`")) }
    }

    fn params(&mut self, end: &str) -> R<Vec<Param>> {
        let mut v = vec![];
        while !self.is(end) {
            let pos = self.pos();
            let name = self.var_name()?;
            self.want(":")?;
            v.push(Param { name, ty: self.ty()?, pos });
            let comma = self.eat(",");
            // On separate lines the comma is optional.
            if !comma && self.pos().line == self.t[self.i - 1].1.line { break; }
        }
        self.want(end)?;
        Ok(v)
    }

    fn route(&mut self, public: bool) -> R<Route> {
        let pos = self.pos();
        let method = self.ident()?;
        if !METHODS.contains(&method.as_str()) && method != "page" { return Err(err(pos, "expected get, post, put, patch or delete", "")); }
        let pp = self.pos();
        let path = match self.next() { T::Path(p) => p, t => return Err(err(pp, format!("expected a path like /things/:id, found {}", show(&t)), "")) };
        let params = if self.eat("(") { self.params(")")? } else { vec![] };
        let ret = if self.eat("->") { self.ty()? } else { Ty::Ok };
        let at_most = if self.eat_kw("at") { self.want_kw("most")?; Some(self.n_per()?) } else { None };
        self.page = method == "page";
        let body = self.block();
        self.page = false;
        let body = body?;
        Ok(Route { at_most, public, method, path, params, ret, body, pos })
    }

    fn range(&mut self) -> R<Range> {
        if !self.eat("(") { return Ok(None); }
        let pos = self.pos();
        let a = self.int()?;
        self.want("..")?;
        let b = self.int()?;
        self.want(")")?;
        if a > b { return Err(err(pos, "the range is backwards", "")); }
        Ok(Some((a, b)))
    }

    fn ty(&mut self) -> R<Ty> {
        let pos = self.pos();
        self.depth += 1;
        if self.depth > 40 { return Err(err(pos, "this is nested too deeply", "")); }
        let t = if self.eat("[") { let t = self.ty()?; self.want("]")?; Ty::List(Box::new(t)) } else {
            match self.ident()?.as_str() {
                "Int" => Ty::Int(self.range()?), "Money" => Ty::Money(self.range()?), "Text" => Ty::Text(self.range()?),
                "Email" => Ty::Email, "Bool" => Ty::Bool, "DateTime" => Ty::DateTime, "Date" => Ty::Date, "Password" => Ty::Password, "Ok" => Ty::Ok,
                "Secret" => { self.want("<")?; let t = self.ty()?; self.want(">")?; Ty::Secret(Box::new(t)) }
                "Id" => { self.want("<")?; let t = self.ident()?; self.want(">")?; Ty::Id(t) }
                x if x.starts_with(|c: char| c.is_ascii_uppercase()) => Ty::Named(x.into()),
                x => return Err(err(pos, format!("unknown type `{x}`"), "types start with a capital letter")),
            }
        };
        self.depth -= 1;
        Ok(if self.eat("?") { Ty::Opt(Box::new(t)) } else { t })
    }

    fn block(&mut self) -> R<Vec<Stmt>> {
        self.depth += 1;
        if self.depth > 40 { return Err(err(self.pos(), "this is nested too deeply", "")); }
        self.want("{")?;
        let mut v = vec![];
        while !self.eat("}") { v.push(self.stmt()?); }
        self.depth -= 1;
        Ok(v)
    }

    fn status(&mut self) -> R<(i64, String)> {
        let pos = self.pos();
        let n = self.int()?;
        if ![400, 403, 404, 409, 422].contains(&n) { return Err(err(pos, format!("{n} is not an allowed error status"), "use 400, 403, 404, 409 or 422")); }
        let m = if matches!(self.peek(), T::Str(_)) { self.text()? } else {
            match n { 400 => "Bad request", 403 => "Not allowed", 404 => "Not found", 409 => "Conflict", _ => "Not valid" }.into() };
        Ok((n, m))
    }

    fn stmt(&mut self) -> R<Stmt> {
        let pos = self.pos();
        let w = match self.peek() { T::Id(s) => s.clone(), t => return Err(err(pos, format!("expected a statement, found {}", show(t)), "")) };
        let k = match w.as_str() {
            "let" => { self.next(); let n = self.var_name()?; self.want("=")?; if self.act && self.kw("call") { let e = self.atom()?; S::Call(Some(n), e, self.otherwise()?) } else { S::Let(n, self.expr()?) } }
            "if" => {
                self.next();
                let c = self.expr()?;
                let a = self.block()?;
                let b = if self.eat_kw("else") { if self.kw("if") { vec![self.stmt()?] } else { self.block()? } } else { vec![] };
                S::If(c, a, b)
            }
            "require" => { self.next(); let c = self.bin(0)?; self.want_kw("else")?; self.want_kw("fail")?; let (n, m) = self.status()?; S::Require(c, n, m) }
            "fail" => { self.next(); let (n, m) = self.status()?; S::Fail(n, m) }
            "return" => { self.next(); S::Return(self.expr()?) }
            "delete" => { self.next(); S::Delete(self.ident()?) }
            "log" => {
                self.next();
                let pm = self.pos();
                let m = match self.next() { T::Str(s) => s, _ => return Err(err(pm, "a log line starts with fixed text", "write `log \"what happened\", value`")) };
                let mut v = vec![];
                while self.eat(",") { v.push(self.expr()?); }
                S::Log(m, v)
            }
            "insert" | "update" => S::Do(self.expr()?),
            "title" | "heading" | "text" if self.see() => { self.next(); let v = self.list()?; let k = match w.as_str() { "title" => S::Title(v), "heading" => S::Heading(v), _ => S::Text(v) }; self.styled(pos, k)? }
            "card" | "row" | "box" if self.see() => {
                self.next();
                let st = self.styles()?;
                let k = S::Box(match w.as_str() { "card" => "card", "row" => "row", _ => "" }, self.block()?);
                if st.is_empty() { k } else { S::Styled(st, Box::new(Stmt { k, pos })) }
            }
            "show" if self.see() => {
                self.next();
                let n = self.type_name()?;
                let a = if self.eat("(") { self.args()? } else { vec![] };
                let mut on = vec![];
                while self.kw("on") && matches!(self.peek2(), T::Id(x) if x != "start") && self.comp {
                    self.next();
                    let ev = self.ident()?;
                    let v = if matches!(self.peek(), T::Id(_)) { Some(self.var_name()?) } else { None };
                    on.push((ev, v, self.actions()?));
                }
                S::Show(n, a, on, pos)
            }
            "state" if self.comp && !self.act => { self.next(); let n = self.var_name()?; let t = if self.eat(":") { Some(self.ty()?) } else { None }; self.want("=")?; S::State(n, t, self.expr()?) }
            "on" if self.comp && !self.act => { self.next(); self.want_kw("start")?; S::OnStart(self.actions()?) }
            "every" if self.comp && !self.act => { self.next(); let n = self.int()?; let t = self.secs(n)?; S::Every(t, self.actions()?) }
            "button" if self.comp && !self.act => {
                self.next();
                let v = self.list()?;
                let st = self.styles()?;
                let k = S::Button(v, self.actions()?);
                if st.is_empty() { k } else { S::Styled(st, Box::new(Stmt { k, pos })) }
            }
            "input" if self.comp && !self.act => {
                self.next();
                let p = self.pos();
                let mut it = Item { name: self.ident()?, fixed: None, label: None, start: None, pick: None, pos: p };
                if self.eat_kw("as") { it.label = Some(self.text()?); }
                if self.eat_kw("pick") { self.want_kw("from")?; let e = self.bin(0)?; self.want_kw("by")?; it.pick = Some((e, self.ident()?)); }
                let st = self.styles()?;
                let k = S::Input(it, if self.is("{") { self.actions()? } else { vec![] });
                if st.is_empty() { k } else { S::Styled(st, Box::new(Stmt { k, pos })) }
            }
            "call" if self.act => { let e = self.atom()?; S::Call(None, e, self.otherwise()?) }
            "go" if self.act => {
                self.next();
                self.want_kw("to")?;
                let p = match self.next() { T::Path(p) => p, _ => return Err(Diag { code: "K701", owasp: "A05 Injection", pos, msg: "`go to` needs one of your own pages".into(), help: "like `go to /notes/:id (id: note.id)`".into() }) };
                S::Go(p, if self.eat("(") { self.args()? } else { vec![] })
            }
            "send" if self.act => { self.next(); let n = self.ident()?; let v = if self.eat("(") { let e = self.expr()?; self.want(")")?; Some(e) } else { None }; S::Send(n, v) }
            _ if self.act && matches!(self.peek2(), T::Sym("=")) => { self.next(); self.next(); S::Set(w, self.expr()?) }
            "for" if self.see() => {
                self.next();
                let n = self.var_name()?;
                self.want_kw("in")?;
                let e = self.expr()?;
                let only = if self.eat_kw("where") { Some(self.expr()?) } else { None };
                let mut b = self.block()?;
                if let Some(c) = only { b = vec![Stmt { k: S::If(c, b, vec![]), pos }]; }
                let none = if self.eat_kw("empty") { self.block()? } else { vec![] };
                S::For(n, e, b, none)
            }
            "link" if self.see() => {
                self.next();
                let v = self.list()?;
                self.want_kw("to")?;
                let p = self.pos();
                match self.next() {
                    T::Path(path) => { let args = if self.eat("(") { self.args()? } else { vec![] }; let k = S::Link(v, Goto::Page(path, args)); self.styled(pos, k)? }
                    T::Str(s) if s.starts_with("https://") || s.starts_with("mailto:") => { let k = S::Link(v, Goto::Web(s)); self.styled(pos, k)? }
                    _ => return Err(Diag { code: "K701", owasp: "A05 Injection", pos: p, msg: "a link must go to a page, or to a fixed https:// or mailto: address".into(),
                        help: "addresses that come from data could run scripts or send people to a fake site".into() }),
                }
            }
            "form" if self.page => {
                self.next();
                let kind = self.ident()?;
                let path = if METHODS.contains(&kind.as_str()) { match self.next() { T::Path(p) => p, _ => return Err(err(pos, "expected an endpoint like `form post /things`", "")) } }
                    else if ["login", "signup", "logout"].contains(&kind.as_str()) { String::new() }
                    else { return Err(err(pos, format!("unknown form `{kind}`"), "use an endpoint like `form post /things`, or `form login`, `form signup`, `form logout`")) };
                let mut items = vec![];
                if self.eat("{") {
                    while !self.eat("}") {
                        let p = self.pos();
                        let name = self.ident()?;
                        let mut it = Item { name, fixed: None, label: None, start: None, pick: None, pos: p };
                        if self.eat(":") { it.fixed = Some(self.expr()?); } else {
                            if self.eat_kw("as") { it.label = Some(self.text()?); }
                            if self.eat_kw("from") { it.start = Some(self.expr()?); }
                            if self.eat_kw("pick") { self.want_kw("from")?; let e = self.bin(0)?; self.want_kw("by")?; it.pick = Some((e, self.ident()?)); }
                        }
                        self.eat(",");
                        items.push(it);
                    }
                }
                let button = if self.eat_kw("button") { Some(self.text()?) } else { None };
                let then = if self.eat_kw("then") { match self.next() { T::Path(p) => Some(p), _ => return Err(err(pos, "expected a page after `then`", "")) } } else { None };
                S::Form { kind, path, items, button, then }
            }
            _ => return Err(err(pos, format!("`{w}` does not start a statement"), "use let, if, require, fail, insert, update, delete, log or return")),
        };
        Ok(Stmt { k, pos })
    }

    pub fn expr(&mut self) -> R<Expr> {
        self.depth += 1;
        if self.depth > 40 { return Err(err(self.pos(), "this is nested too deeply", "")); }
        let mut e = self.bin(0)?;
        // `else` right after a value handles "nothing found". A `require` line keeps its own `else fail`.
        while self.kw("else") && Self::may_be_missing(&e) {
            let pos = self.pos();
            self.next();
            e = if self.eat_kw("fail") { let (n, m) = self.status()?; Expr { k: E::ElseFail(Box::new(e), n, m), pos } }
                else { let v = self.bin(0)?; Expr { k: E::ElseVal(Box::new(e), Box::new(v)), pos } };
        }
        self.depth -= 1;
        Ok(e)
    }
    fn may_be_missing(e: &Expr) -> bool { !matches!(e.k, E::Bin(..) | E::Not(_) | E::Bool(_) | E::Call(..) | E::Exists(..)) }

    fn op(&self) -> Option<(Op, u8)> {
        Some(match self.peek() {
            T::Id(s) if s == "or" => (Op::Or, 1), T::Id(s) if s == "and" => (Op::And, 2),
            T::Id(s) if s == "is" => (if matches!(self.peek2(), T::Id(n) if n == "not") { Op::Ne } else { Op::Eq }, 4),
            T::Sym("==") => (Op::Eq, 4), T::Sym("!=") => (Op::Ne, 4), T::Sym("<") => (Op::Lt, 4), T::Sym("<=") => (Op::Le, 4),
            T::Sym(">") => (Op::Gt, 4), T::Sym(">=") => (Op::Ge, 4), T::Sym("+") => (Op::Add, 5), T::Sym("-") => (Op::Sub, 5),
            T::Sym("*") => (Op::Mul, 6), T::Sym("/") => (Op::Div, 6), T::Sym("%") => (Op::Mod, 6), _ => return None,
        })
    }
    fn bin(&mut self, min: u8) -> R<Expr> {
        let mut l = self.unary()?;
        while let Some((op, p)) = self.op() {
            if p < min { break; }
            let pos = self.pos();
            // `is` and `is not` read better than == and !=. Both spellings work.
            let word = self.kw("is");
            self.next();
            if word && op == Op::Ne { self.next(); }
            let r = self.bin(p + 1)?;
            if p == 4 && matches!(self.op(), Some((_, 4))) { return Err(err(self.pos(), "comparisons can't be chained", "join them with `and`")); }
            l = Expr { k: E::Bin(op, Box::new(l), Box::new(r)), pos };
        }
        Ok(l)
    }
    fn unary(&mut self) -> R<Expr> {
        let pos = self.pos();
        self.depth += 1;
        if self.depth > 40 { return Err(err(pos, "this is nested too deeply", "")); }
        let r = if self.eat_kw("not") { Expr { k: E::Not(Box::new(self.bin(4)?)), pos } }
            else if self.eat("-") { let e = self.unary()?; Expr { k: match e.k { E::Int(n) => E::Int(-n), _ => E::Neg(Box::new(e)) }, pos } }
            else { self.postfix()? };
        self.depth -= 1;
        Ok(r)
    }
    fn postfix(&mut self) -> R<Expr> {
        let mut e = self.atom()?;
        while self.is(".") && self.t[self.i].1.line == self.t[self.i - 1].1.line {
            let pos = self.pos();
            self.next();
            e = Expr { k: E::Field(Box::new(e), self.ident()?), pos };
        }
        Ok(e)
    }
    fn fields(&mut self) -> R<Fields> {
        self.want("{")?;
        let mut v = vec![];
        while !self.is("}") {
            let p = self.pos();
            let n = self.ident()?;
            let e = if self.eat(":") { self.expr()? } else { Expr { k: E::Var(n.clone()), pos: p } };
            v.push((n, e, p));
            let comma = self.eat(",");
            if !comma && self.pos().line == self.t[self.i - 1].1.line { break; }
        }
        self.want("}")?;
        Ok(v)
    }
    fn list(&mut self) -> R<Vec<Expr>> { let mut v = vec![self.expr()?]; while self.eat(",") { v.push(self.expr()?); } Ok(v) }
    fn see(&self) -> bool { self.page || self.comp && !self.act }
    fn actions(&mut self) -> R<Vec<Stmt>> { let old = std::mem::replace(&mut self.act, true); let b = self.block(); self.act = old; b }
    fn otherwise(&mut self) -> R<Option<Vec<Stmt>>> { Ok(if self.eat_kw("else") { Some(self.block()?) } else { None }) }
    fn styles(&mut self) -> R<Vec<(String, Option<Expr>)>> {
        let mut v = vec![];
        if self.eat_kw("style") { loop { let n = self.type_name()?; let c = if self.eat_kw("if") { Some(self.expr()?) } else { None }; v.push((n, c)); if !self.eat(",") { break; } } }
        Ok(v)
    }
    fn styled(&mut self, pos: Pos, k: S) -> R<S> { let v = self.styles()?; Ok(if v.is_empty() { k } else { S::Styled(v, Box::new(Stmt { k, pos })) }) }
    fn args(&mut self) -> R<Fields> {
        let mut v = vec![];
        while !self.is(")") { let p = self.pos(); let n = self.ident()?; let e = if self.eat(":") { self.expr()? } else { Expr { k: E::Var(n.clone()), pos: p } }; v.push((n, e, p)); let comma = self.eat(","); if !comma && self.pos().line == self.t[self.i - 1].1.line { break; } }
        self.want(")")?;
        Ok(v)
    }
    fn wher(&mut self) -> R<Option<Box<Expr>>> { Ok(if self.eat_kw("where") { Some(Box::new(self.bin(0)?)) } else { None }) }

    fn atom(&mut self) -> R<Expr> {
        let pos = self.pos();
        let k = match self.next() {
            T::Int(n) => E::Int(n), T::Str(s) => E::Str(s),
            T::Sym("(") => { let e = self.expr()?; self.want(")")?; return Ok(e); }
            T::Sym(".") => E::Dot(self.ident()?),
            T::Sym("[") => { let mut v = vec![]; while !self.is("]") { v.push(self.expr()?); if !self.eat(",") { break; } } self.want("]")?; E::List(v) }
            T::Id(s) if s == "call" => {
                let m = self.ident()?;
                match self.next() { T::Path(p) if METHODS.contains(&m.as_str()) => E::Ask(m, p, if self.eat("(") { self.args()? } else { vec![] }), _ => return Err(err(pos, "expected an endpoint after `call`", "like `call post /notes (title)`")) }
            }
            T::Id(s) => match s.as_str() {
                "true" => E::Bool(true), "false" => E::Bool(false), "none" => E::None, "ok" => E::OkVal, "caller" => E::Caller,
                "exists" => { let t = self.type_name()?; self.want_kw("where")?; E::Exists(t, Box::new(self.bin(3)?.into_and(self)?)) }
                "find" => { let t = self.type_name()?;
                    if self.eat("(") { let e = self.expr()?; self.want(")")?; E::FindId(t, Box::new(e)) }
                    else { self.want_kw("where")?; E::FindWhere(t, Box::new(self.bin(0)?)) } }
                "all" => {
                    let table = self.type_name()?;
                    let cond = self.wher()?;
                    let order = if self.eat_kw("order") { self.want_kw("by")?; self.eat("."); let f = self.ident()?; let d = self.eat_kw("desc"); if !d { self.eat_kw("asc"); } Some((f, d)) } else { None };
                    let limit = if self.eat_kw("limit") { Some(Box::new(self.bin(5)?)) } else { None };
                    let page = if limit.is_some() && self.eat_kw("page") { Some(Box::new(self.bin(5)?)) } else { None };
                    E::All { table, cond, order, limit, page }
                }
                "count" => { let t = self.type_name()?; E::Count(t, self.wher()?) }
                "sum" => { let t = self.type_name()?; self.want(".")?; let f = self.ident()?; E::Sum(t, f, self.wher()?) }
                "insert" => { let t = self.type_name()?; E::Insert(t, self.fields()?) }
                "update" => { let t = self.ident()?; E::Update(t, self.fields()?) }
                _ if self.is("(") => { self.next(); let mut v = vec![]; while !self.is(")") { v.push(self.expr()?); if !self.eat(",") { break; } } self.want(")")?; E::Call(s, v) }
                _ if self.is("{") && s.starts_with(|c: char| c.is_ascii_uppercase()) => E::Shape(s, self.fields()?),
                _ => E::Var(s),
            },
            t => return Err(err(pos, format!("expected a value, found {}", show(&t)), "")),
        };
        Ok(Expr { k, pos })
    }
}

impl Expr {
    /// `exists T where a and b` takes the whole `and` chain, but stops at `or`.
    fn into_and(self, p: &mut P) -> R<Expr> {
        let mut l = self;
        while p.kw("and") {
            let pos = p.pos();
            p.next();
            let r = p.bin(3)?;
            l = Expr { k: E::Bin(Op::And, Box::new(l), Box::new(r)), pos };
        }
        Ok(l)
    }
}
