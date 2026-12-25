#![forbid(unsafe_code)]
#![allow(clippy::all)]
//! Fixed runtime linked into every app. Small on purpose: this is the part to audit.
mod engine;
use argon2::{password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString}, Argon2};
use axum::{body::Body, extract::{ConnectInfo, Request, State}, http::{header, HeaderMap, HeaderValue, Method, StatusCode}, response::Response, routing, Router};
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, XChaCha20Poly1305, XNonce};
use rand::RngCore;
pub use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, future::Future, net::{IpAddr, SocketAddr}, pin::Pin, sync::{Arc, Mutex}, time::{Duration, Instant}};
use subtle::ConstantTimeEq;
use tokio_postgres::{error::SqlState, types::ToSql, IsolationLevel};
pub use tokio_postgres::Row;
pub use uuid::Uuid;
pub type DateTime = jiff::Timestamp;
pub type Date = jiff::civil::Date;
/// Whole microseconds, the same as the database keeps.
pub fn clock() -> DateTime { let t = DateTime::now(); DateTime::from_microsecond(t.as_microsecond()).unwrap_or(t) }
pub fn iso(t: impl std::borrow::Borrow<DateTime>) -> String { t.borrow().to_string() }
pub fn day_of(t: DateTime) -> Date { t.to_zoned(jiff::tz::TimeZone::UTC).date() }
pub type Fut<'a> = Pin<Box<dyn Future<Output = Result<Value, Fail>> + Send + 'a>>;
type Args<'a> = &'a [&'a (dyn ToSql + Sync)];

pub struct Conf {
    pub app: &'static str, pub user_table: &'static str, pub rate: (i64, i64), pub timeout: i64, pub session: i64,
    pub attempts: (i64, i64), pub pw_min: i64, pub needs_key: bool, pub email_from: Option<&'static str>, pub link_secs: i64, pub two_step: bool, pub alerts: Option<&'static str>, pub login_page: &'static str, pub accent: &'static str, pub css: &'static str, pub js: &'static str, pub schema: &'static str,
    /// Yes/no and choice fields on accounts, for the `user` command.
    pub user_fields: &'static [(&'static str, &'static str)],
}
pub struct Spec { pub name: &'static str, pub public: bool, pub write: bool, pub names: &'static [&'static str], pub url: &'static [(&'static str, &'static str)], pub hide: &'static [&'static str], pub max: i64, pub at: &'static str, pub at_most: Option<(i64, i64)>, pub live: bool }

// ---------- errors: the client sees a fixed message, the log gets the cause ----------
pub struct Fail { status: u16, msg: String, cause: Option<String>, retry: bool }
pub fn fail(status: u16, msg: &str) -> Fail { Fail { status, msg: msg.into(), cause: None, retry: false } }
pub fn denied() -> Fail { fail(403, "Not allowed") }
pub fn no_login() -> Fail { fail(401, "Please log in") }
fn broken(cause: impl Into<String>) -> Fail { Fail { status: 500, msg: "Something went wrong".into(), cause: Some(cause.into()), retry: false } }
impl From<tokio_postgres::Error> for Fail {
    fn from(e: tokio_postgres::Error) -> Fail {
        // Only the error code is kept. Database messages can contain user data.
        match e.code() {
            Some(c) if *c == SqlState::T_R_SERIALIZATION_FAILURE || *c == SqlState::T_R_DEADLOCK_DETECTED => Fail { retry: true, ..fail(503, "Busy, please try again") },
            Some(c) if *c == SqlState::UNIQUE_VIOLATION => fail(409, "This already exists"),
            Some(c) if *c == SqlState::CHECK_VIOLATION => fail(409, "This would break a rule of this app"),
            Some(c) if *c == SqlState::FOREIGN_KEY_VIOLATION => fail(409, "This is linked to something else"),
            Some(c) => broken(format!("database error {}", c.code())),
            None => broken("database connection or data error"),
        }
    }
}

// ---------- secrets: no Debug, no Display, no JSON. Rust itself refuses to print one ----------
#[derive(Clone)]
pub struct Secret(String);
impl Secret { pub fn new(s: String) -> Secret { Secret(s) } pub fn expose(&self) -> &str { &self.0 } }
fn sha(b: &[u8]) -> Vec<u8> { Sha256::digest(b).to_vec() }
pub fn matches(a: &Secret, b: &Secret) -> bool { sha(a.0.as_bytes()).ct_eq(&sha(b.0.as_bytes())).into() }
static KEY: std::sync::OnceLock<XChaCha20Poly1305> = std::sync::OnceLock::new();
/// Encrypted for one exact column of one exact row, so a stolen value can't be pasted into another row.
pub fn seal(s: &Secret, place: &str, id: Uuid) -> Result<Vec<u8>, Fail> {
    let mut n = [0u8; 24];
    OsRng.fill_bytes(&mut n);
    let aad = format!("{place}:{id}");
    let c = KEY.get().ok_or_else(|| broken("no key"))?.encrypt(XNonce::from_slice(&n), Payload { msg: s.0.as_bytes(), aad: aad.as_bytes() }).map_err(|_| broken("encryption failed"))?;
    Ok([&n[..], &c].concat())
}
pub fn open(b: Vec<u8>, place: &str, id: Uuid) -> Result<Secret, Fail> {
    if b.len() < 24 { return Err(broken("damaged secret")); }
    let aad = format!("{place}:{id}");
    let p = KEY.get().ok_or_else(|| broken("no key"))?.decrypt(XNonce::from_slice(&b[..24]), Payload { msg: &b[24..], aad: aad.as_bytes() }).map_err(|_| broken("a stored secret was changed or the key is wrong"))?;
    String::from_utf8(p).map(Secret).map_err(|_| broken("damaged secret"))
}

// ---------- small helpers used by generated code ----------
pub fn new_id() -> Uuid { Uuid::new_v4() }
pub fn some<T>(v: Option<T>, st: u16, m: &str) -> Result<T, Fail> { v.ok_or_else(|| fail(st, m)) }
pub fn en<T>(s: String, f: fn(&str) -> Option<T>) -> Result<T, Fail> { f(&s).ok_or_else(|| broken("unknown value in database")) }
fn math() -> Fail { fail(422, "A number is out of range") }
pub fn add(a: i64, b: i64) -> Result<i64, Fail> { a.checked_add(b).ok_or_else(math) }
pub fn sub(a: i64, b: i64) -> Result<i64, Fail> { a.checked_sub(b).ok_or_else(math) }
pub fn mul(a: i64, b: i64) -> Result<i64, Fail> { a.checked_mul(b).ok_or_else(math) }
pub fn div(a: i64, b: i64) -> Result<i64, Fail> { a.checked_div(b).ok_or_else(math) }
pub fn rem(a: i64, b: i64) -> Result<i64, Fail> { a.checked_rem(b).ok_or_else(math) }
pub fn cat(a: String, b: String) -> Result<String, Fail> { if a.len() + b.len() > 1_000_000 { Err(fail(422, "Text is too long")) } else { Ok(a + &b) } }
pub fn ck_int(n: i64, a: i64, b: i64, f: &str) -> Result<(), Fail> { if n < a || n > b { Err(fail(422, &format!("`{f}` must be between {a} and {b}"))) } else { Ok(()) } }
pub fn ck_text(s: &str, a: i64, b: i64, f: &str) -> Result<(), Fail> {
    let n = s.chars().count() as i64;
    if n < a || n > b { return Err(fail(422, &format!("`{f}` must be {a} to {b} letters long"))); }
    if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') { return Err(fail(422, &format!("`{f}` has letters that are not allowed"))); }
    Ok(())
}

// ---------- input ----------
pub struct In { v: HashMap<String, Value>, url: Vec<String>, pw_min: i64, form: bool }
impl In {
    pub fn has(&self, n: &str) -> bool { self.v.get(n).map_or(false, |v| !v.is_null()) }
    fn str(&self, n: &str) -> Result<String, Fail> { match self.v.get(n) { Some(Value::Null) if self.form => Ok(String::new()), Some(Value::String(s)) => Ok(s.clone()), None => Err(fail(422, &format!("`{n}` is missing"))), _ => Err(fail(422, &format!("`{n}` must be text"))) } }
    pub fn text(&mut self, n: &str, a: i64, b: i64) -> Result<String, Fail> { let s = self.str(n)?; ck_text(&s, a, b, n)?; Ok(s) }
    pub fn int(&mut self, n: &str, a: i64, b: i64) -> Result<i64, Fail> {
        let bad = || fail(422, &format!("`{n}` must be a whole number"));
        let v = if self.url.iter().any(|u| u == n) { self.str(n)?.parse().map_err(|_| bad())? } else { self.v.get(n).ok_or_else(|| fail(422, &format!("`{n}` is missing")))?.as_i64().ok_or_else(bad)? };
        ck_int(v, a, b, n)?;
        Ok(v)
    }
    /// JSON uses whole paise or cents. A form uses normal amounts like 49.50.
    pub fn money(&mut self, n: &str, a: i64, b: i64) -> Result<i64, Fail> {
        if !self.form { return self.int(n, a, b); }
        let bad = || fail(422, &format!("`{n}` must be an amount like 49.50"));
        let s = self.str(n)?;
        let (neg, t) = match s.strip_prefix('-') { Some(t) => (true, t), None => (false, s.as_str()) };
        let (w, c) = t.split_once('.').unwrap_or((t, "0"));
        if w.is_empty() || c.is_empty() || c.len() > 2 || !w.bytes().chain(c.bytes()).all(|x| x.is_ascii_digit()) { return Err(bad()); }
        let c: i64 = c.parse::<i64>().map_err(|_| bad())? * if c.len() == 1 { 10 } else { 1 };
        let v = w.parse::<i64>().ok().and_then(|w| w.checked_mul(100)).and_then(|w| w.checked_add(c)).ok_or_else(bad)?;
        let v = if neg { -v } else { v };
        if v < a || v > b { return Err(fail(422, &format!("`{n}` must be between {} and {}", plain_cash(a), plain_cash(b)))); }
        Ok(v)
    }
    pub fn boolean(&mut self, n: &str) -> Result<bool, Fail> {
        match self.v.get(n) { None if self.form => Ok(false), Some(Value::Bool(b)) => Ok(*b), Some(Value::String(s)) if self.url.iter().any(|u| u == n) && (s == "true" || s == "false") => Ok(s == "true"),
            _ => Err(fail(422, &format!("`{n}` must be true or false"))) }
    }
    pub fn email(&mut self, n: &str) -> Result<String, Fail> {
        let s = self.str(n)?.to_lowercase();
        let ok = s.len() <= 254 && s.chars().all(|c| c.is_ascii_graphic()) && !s.contains(['<', '>', '"', ',', ';', '\\', '(', ')'])
            && matches!(s.split('@').collect::<Vec<_>>()[..], [a, d] if !a.is_empty() && d.contains('.') && d.split('.').all(|x| !x.is_empty()));
        if ok { Ok(s) } else { Err(fail(422, &format!("`{n}` must be an email address"))) }
    }
    pub fn id(&mut self, n: &str) -> Result<Uuid, Fail> { Uuid::parse_str(&self.str(n)?).map_err(|_| fail(422, &format!("`{n}` must be an id"))) }
    pub fn time(&mut self, n: &str) -> Result<DateTime, Fail> { let mut s = self.str(n)?; if self.form && s.len() == 16 { s += ":00Z"; } s.parse::<DateTime>().map_err(|_| fail(422, &format!("`{n}` must be a date and time"))) }
    /// Exactly 2030-01-31. A date with a time is refused, so one day has one spelling.
    pub fn date(&mut self, n: &str) -> Result<Date, Fail> { let s = self.str(n)?; Date::strptime("%Y-%m-%d", &s).ok().filter(|d| d.to_string() == s).ok_or_else(|| fail(422, &format!("`{n}` must be a date like 2030-01-31"))) }
    pub fn choice<T>(&mut self, n: &str, f: fn(&str) -> Option<T>) -> Result<T, Fail> { f(&self.str(n)?).ok_or_else(|| fail(422, &format!("`{n}` is not one of the allowed values"))) }
    pub fn password(&mut self, n: &str) -> Result<Secret, Fail> {
        let s = self.str(n)?;
        let k = s.chars().count() as i64;
        if k < self.pw_min || k > 256 { return Err(fail(422, &format!("the password must be {} to 256 letters long", self.pw_min))); }
        let kinds = s.chars().collect::<std::collections::HashSet<_>>().len();
        let mail = self.v.get("email").and_then(|v| v.as_str()).and_then(|e| e.split('@').next()).unwrap_or("").to_lowercase();
        if kinds < 5 || (mail.len() > 3 && s.to_lowercase().contains(&mail)) { return Err(fail(422, "this password is too easy to guess")); }
        Ok(Secret(s))
    }
}

// ---------- database: SQL is always a fixed string from the compiler, values always travel separately ----------
pub struct Cx<'a> { tx: deadpool_postgres::Transaction<'a>, pub app: &'a App, pub now: DateTime, pub here: String, csrf: String, note: Option<Note>, logs: Mutex<Vec<Value>>, mails: Mutex<Vec<Mail>> }
impl<'a> Cx<'a> {
    pub async fn maybe(&self, sql: &'static str, a: Args<'_>) -> Result<Option<Row>, Fail> { let s = self.tx.prepare_cached(sql).await?; Ok(self.tx.query_opt(&s, a).await?) }
    pub async fn one(&self, sql: &'static str, a: Args<'_>) -> Result<Row, Fail> { self.maybe(sql, a).await?.ok_or_else(|| broken("a row is missing")) }
    pub async fn many(&self, sql: &'static str, a: Args<'_>) -> Result<Vec<Row>, Fail> { let s = self.tx.prepare_cached(sql).await?; Ok(self.tx.query(&s, a).await?) }
    pub async fn int(&self, sql: &'static str, a: Args<'_>) -> Result<i64, Fail> { Ok(self.one(sql, a).await?.try_get(0)?) }
    pub async fn exec(&self, sql: &'static str, a: Args<'_>) -> Result<(), Fail> { let s = self.tx.prepare_cached(sql).await?; self.tx.execute(&s, a).await?; Ok(()) }
    /// Make a one-time link, remember only its fingerprint, and email it once everything is saved.
    pub async fn link(&self, kind: &'static str, user: Uuid, to: &str) -> Result<(), Fail> {
        let t = secret_text();
        self.exec("DELETE FROM \"_kv_link\" WHERE \"user\" = $1 AND \"kind\" = $2 OR \"expires\" < now()", &[&user, &kind]).await?;
        self.exec("INSERT INTO \"_kv_link\" (\"token\", \"kind\", \"user\", \"expires\") VALUES ($1, $2, $3, now() + make_interval(secs => $4::bigint::double precision))", &[&sha(t.as_bytes()), &kind, &user, &self.app.conf.link_secs]).await?;
        self.mail(Mail { to: to.into(), about: "Confirm your email", text: format!("To finish making your {} account, open this link and type your password:\n\n{}/_confirm?t={t}\n\nIf this wasn't you, ignore this email.", self.app.conf.app, self.app.site) });
        Ok(())
    }
    pub fn already(&self, to: &str) { self.mail(Mail { to: to.into(), about: "You already have an account", text: format!("Someone tried to sign up to {} with this address, but you already have an account.\n\nForgot your password? {}/_forgot\n\nIf this wasn't you, ignore this email.", self.app.conf.app, self.app.site) }); }
    fn mail(&self, m: Mail) { if let Ok(mut l) = self.mails.lock() { l.push(m); } }
    pub fn log(&self, msg: &'static str, v: Vec<Value>) { self.push(json!({"event": "log", "message": msg, "values": v})); }
    pub fn audit(&self, act: &'static str, table: &'static str, id: Uuid) { self.push(json!({"event": act, "table": table, "row": id})); }
    fn push(&self, v: Value) { if let Ok(mut l) = self.logs.lock() { l.push(v); } }
}

pub struct App { pool: deadpool_postgres::Pool, conf: &'static Conf, hits: Mutex<HashMap<String, (Instant, i64)>>, hashing: tokio::sync::Semaphore, proxy: Option<IpAddr>, dummy: String, site: String, post: Option<Post>, warned: Mutex<Option<Instant>> }
type Shared = Arc<App>;
type Post = lettre::AsyncSmtpTransport<lettre::Tokio1Executor>;
pub struct Mail { to: String, about: &'static str, text: String }
fn secret_text() -> String { let mut b = [0u8; 32]; OsRng.fill_bytes(&mut b); b.iter().map(|x| format!("{x:02x}")).collect() }
impl App {
    pub async fn hash(&self, p: &Secret) -> Result<String, Fail> {
        let _one = self.hashing.acquire().await.map_err(|_| broken("closing"))?;
        let p = p.clone();
        tokio::task::spawn_blocking(move || hash_now(&p)).await.map_err(|_| broken("hashing failed"))?
    }
    async fn verify(&self, p: &Secret, h: String) -> Result<bool, Fail> {
        let _one = self.hashing.acquire().await.map_err(|_| broken("closing"))?;
        let p = p.clone();
        tokio::task::spawn_blocking(move || PasswordHash::new(&h).map_or(false, |h| Argon2::default().verify_password(p.0.as_bytes(), &h).is_ok())).await.map_err(|_| broken("hashing failed"))
    }
    /// Counted here first, which is cheap, and then in the database, which every copy of the app shares.
    async fn allow(&self, who: String, (n, secs): (i64, i64)) -> Result<(), Fail> {
        let slow = || fail(429, "Too many requests, please slow down");
        {
            let mut m = self.hits.lock().map_err(|_| broken("lock"))?;
            let now = Instant::now();
            if m.len() > 100_000 { m.retain(|_, v| now < v.0); }
            let e = m.entry(who.clone()).or_insert((now, 0));
            if now >= e.0 { *e = (now + Duration::from_secs(secs as u64), 0); }
            e.1 += 1;
            if e.1 > n { return Err(slow()); }
        }
        let c = self.pool.get().await.map_err(|_| broken("no database connection"))?;
        if rand::random::<u8>() == 0 { c.execute("DELETE FROM \"_kv_hit\" WHERE \"until\" < now()", &[]).await?; }
        let s = c.prepare_cached("INSERT INTO \"_kv_hit\" (\"who\", \"until\", \"n\") VALUES ($1, to_timestamp((floor(extract(epoch FROM now())::bigint / $2::bigint) + 1) * $2::bigint), 1) ON CONFLICT (\"who\", \"until\") DO UPDATE SET \"n\" = \"_kv_hit\".\"n\" + 1 RETURNING \"n\"").await?;
        let used: i64 = c.query_one(&s, &[&sha(who.as_bytes()), &secs]).await?.get(0);
        if used > n { Err(slow()) } else { Ok(()) }
    }
    /// Sent in the background, so how long it takes never shows whether an address exists.
    fn send(&self, m: Mail) {
        if self.post.is_none() && self.conf.email_from.is_some() { eprintln!("\n--- email to {} ---\n{}\n\n{}\n---\n", m.to, m.about, m.text); return; }
        let (Some(post), Some(from)) = (self.post.clone(), self.conf.email_from) else { return };
        let app = self.conf.app;
        tokio::spawn(async move {
            use lettre::{message::{header::ContentType, Mailbox}, AsyncTransport, Message};
            let r = async {
                let to: Mailbox = m.to.parse().ok()?;
                let msg = Message::builder().from(Mailbox::new(Some(app.into()), from.parse().ok()?)).to(to).subject(format!("{}: {app}", m.about)).header(ContentType::TEXT_PLAIN).body(m.text).ok()?;
                post.send(msg).await.ok()
            }.await;
            if r.is_none() { println!("{}", json!({"event": "error", "cause": "an email could not be sent", "about": m.about, "time": iso(clock())})); }
        });
    }
    /// At most one alert an hour, so an attacker can't flood the inbox.
    fn alert(&self, why: &str) {
        let Some(to) = self.conf.alerts else { return };
        if let Ok(mut w) = self.warned.lock() { if w.map_or(false, |t| t.elapsed() < Duration::from_secs(3600)) { return; } *w = Some(Instant::now()); }
        self.send(Mail { to: to.into(), about: "Alert", text: format!("{why}.\n\nCheck the logs. You won't get another alert for an hour.") });
    }
}
fn hash_now(p: &Secret) -> Result<String, Fail> { Argon2::default().hash_password(p.0.as_bytes(), &SaltString::generate(&mut OsRng)).map(|h| h.to_string()).map_err(|_| broken("hashing failed")) }

// ---------- one path for every request ----------
fn one(ip: IpAddr) -> String { match ip.to_canonical() { IpAddr::V6(v) => { let s = v.segments(); format!("{:x}:{:x}:{:x}:{:x}", s[0], s[1], s[2], s[3]) } v => v.to_string() } }
fn client(app: &App, h: &HeaderMap, peer: IpAddr) -> String {
    if app.proxy == Some(peer) {
        if let Some(ip) = h.get_all("x-forwarded-for").iter().last().and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).and_then(|v| v.trim().parse::<IpAddr>().ok()) { return one(ip); }
    }
    one(peer)
}
fn line(mut v: Value, rid: Uuid, user: Option<Uuid>, name: &str) {
    if let Some(o) = v.as_object_mut() { o.insert("time".into(), json!(iso(clock()))); o.insert("request".into(), json!(rid)); o.insert("user".into(), json!(user)); o.insert("endpoint".into(), json!(name)); }
    println!("{v}");
}
fn reply(st: u16, v: &Value, rid: Uuid) -> Response {
    let mut r = Response::new(Body::from(v.to_string()));
    *r.status_mut() = StatusCode::from_u16(st).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = r.headers_mut();
    for (k, v) in [("content-type", "application/json; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store"),
        ("content-security-policy", "default-src 'none'; frame-ancestors 'none'"), ("x-frame-options", "DENY"), ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"), ("strict-transport-security", "max-age=31536000")] { h.insert(k, HeaderValue::from_static(v)); }
    if let Ok(v) = HeaderValue::from_str(&rid.to_string()) { h.insert("x-request-id", v); }
    r
}
fn token(h: &HeaderMap) -> Option<Vec<u8>> { let t = h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?; if t.len() == 64 { Some(sha(t.as_bytes())) } else { None } }
async fn who(app: &App, t: Option<Vec<u8>>) -> Result<Option<Uuid>, Fail> {
    let Some(t) = t else { return Ok(None) };
    let c = app.pool.get().await.map_err(|_| broken("no database connection"))?;
    let s = c.prepare_cached("SELECT \"user\" FROM \"_kv_session\" WHERE \"token\" = $1 AND \"expires\" > now()").await?;
    Ok(c.query_opt(&s, &[&t]).await?.map(|r| r.get(0)))
}
fn unhex(s: &str) -> Result<String, Fail> {
    let bad = || fail(400, "The address is not valid");
    let (b, mut o, mut i) = (s.as_bytes(), vec![], 0);
    while i < b.len() {
        if b[i] == b'%' { o.push(s.get(i + 1..i + 3).filter(|x| x.bytes().all(|c| c.is_ascii_hexdigit())).and_then(|x| u8::from_str_radix(x, 16).ok()).ok_or_else(bad)?); i += 3; }
        else { o.push(if b[i] == b'+' { b' ' } else { b[i] }); i += 1; }
    }
    String::from_utf8(o).map_err(|_| bad())
}
async fn input(app: &App, spec: &Spec, path: HashMap<String, String>, req: Request) -> Result<In, Fail> {
    let mut m = In { v: HashMap::new(), url: vec![], pw_min: app.conf.pw_min, form: false };
    for (slot, name) in spec.url { if let Some(v) = path.get(*slot) { m.v.insert(name.to_string(), json!(v)); m.url.push(name.to_string()); } }
    let mut put = |m: &mut In, k: String, v: Value| -> Result<(), Fail> {
        if !spec.names.contains(&k.as_str()) { return Err(fail(422, "The request has a field this endpoint doesn't know")); }
        if m.v.insert(k, v).is_some() { return Err(fail(422, "The request has the same field twice")); }
        Ok(())
    };
    let query = req.uri().query().unwrap_or("").to_string();
    if !spec.write {
        for kv in query.split('&').filter(|x| !x.is_empty()) { let (k, v) = kv.split_once('=').unwrap_or((kv, "")); let k = unhex(k)?; m.url.push(k.clone()); put(&mut m, k, json!(unhex(v)?))?; }
        return Ok(m);
    }
    if !query.is_empty() { return Err(fail(400, "Send data in the body, not in the address")); }
    let json_type = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map_or(false, |v| v.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"));
    let b = axum::body::to_bytes(req.into_body(), spec.max as usize).await.map_err(|_| fail(413, "The request is too big"))?;
    if b.is_empty() { return Ok(m); }
    if !json_type { return Err(fail(415, "Send application/json")); }
    match serde_json::from_slice(&b) { Ok(Value::Object(o)) => for (k, v) in o { put(&mut m, k, v)?; }, _ => return Err(fail(400, "The body must be a JSON object")) }
    Ok(m)
}
#[derive(Default)]
struct View { here: String, csrf: String, note: Option<Note> }
/// What to say after a form was sent, and what was typed, so nobody has to type it twice. Never holds secrets.
#[derive(Clone)]
pub struct Note { good: bool, msg: String, form: String, v: HashMap<String, String> }
pub type Run<P> = for<'a, 'b> fn(&'a Cx<'b>, Option<Uuid>, &'a P) -> Fut<'a>;

/// Each request is one all-or-nothing transaction. The strictest isolation level means two requests can't race each other.
async fn work<P: Send + Sync>(app: &App, spec: &Spec, user: Option<Uuid>, p: &P, run: Run<P>, v: &View) -> Result<(Value, Vec<Value>), Fail> {
    for turn in 0u32..6 {
        let mut c = app.pool.get().await.map_err(|_| broken("no database connection"))?;
        let level = if spec.write { IsolationLevel::Serializable } else { IsolationLevel::RepeatableRead };
        let tx = c.build_transaction().isolation_level(level).read_only(!spec.write).start().await?;
        let cx = Cx { tx, app, now: clock(), here: v.here.clone(), csrf: v.csrf.clone(), note: v.note.clone(), logs: Mutex::new(vec![]), mails: Mutex::new(vec![]) };
        let r = run(&cx, user, p).await;
        let Cx { tx, logs, mails, .. } = cx;
        let e = match r { Ok(v) => match tx.commit().await { Ok(()) => { for m in mails.into_inner().unwrap_or_default() { app.send(m); } return Ok((v, logs.into_inner().unwrap_or_default())) } Err(e) => Fail::from(e) }, Err(e) => { let _ = tx.rollback().await; e } };
        if !e.retry { return Err(e); }
        tokio::time::sleep(Duration::from_millis((rand::random::<u64>() % 20 + 5) << turn)).await;
    }
    Err(fail(503, "Busy, please try again"))
}
async fn enter(app: &App, h: &HeaderMap, t: Option<Vec<u8>>, peer: IpAddr, public: bool, at: &str, most: Option<(i64, i64)>) -> Result<Option<Uuid>, Fail> {
    let ip = client(app, h, peer);
    let user = who(app, t).await?;
    let me = match user { Some(u) => format!("u{u}"), None => format!("i{ip}") };
    app.allow(me.clone(), app.conf.rate).await?;
    if let Some(l) = most { app.allow(format!("e{at}|{me}"), l).await?; }
    if user.is_none() && !public { return Err(no_login()); }
    Ok(user)
}
async fn finish(name: &'static str, app: &App, rid: Uuid, f: impl Future<Output = (Option<Uuid>, Result<(Value, Vec<Value>), Fail>)>) -> Response {
    let (user, r) = match tokio::time::timeout(Duration::from_secs(app.conf.timeout as u64), f).await { Ok(x) => x, Err(_) => (None, Err(fail(503, "This took too long"))) };
    match r {
        Ok((v, logs)) => { for l in logs { line(l, rid, user, name); } reply(200, &v, rid) }
        Err(e) => {
            note(app, &e, rid, user, name);
            reply(e.status, &json!({"error": e.msg, "request": rid}), rid)
        }
    }
}
/// A bug that panics becomes a plain 500 instead of a dropped connection or a leaked message.
async fn safe(f: impl Future<Output = Response> + Send + 'static) -> Response {
    let rid = new_id();
    match tokio::spawn(f).await { Ok(r) => r, Err(_) => { line(json!({"event": "error", "cause": "panic"}), rid, None, "?"); reply(500, &json!({"error": "Something went wrong", "request": rid}), rid) } }
}
type Peer = ConnectInfo<SocketAddr>;
pub fn route<P: Send + Sync + 'static>(r: Router<Shared>, method: &str, path: &str, spec: Spec, parse: fn(&mut In) -> Result<P, Fail>, run: Run<P>) -> Router<Shared> {
    if method == "page" { return page_route(r, path, spec, parse, run); }
    let spec: &'static Spec = Box::leak(Box::new(spec));
    let h = move |State(app): State<Shared>, ConnectInfo(peer): Peer, axum::extract::Path(path): axum::extract::Path<HashMap<String, String>>, req: Request| safe(async move {
        let rid = new_id();
        let a = app.clone();
        finish(spec.name, &a, rid, async move {
            let user = match enter(&app, req.headers(), token(req.headers()), peer.ip(), spec.public, spec.at, spec.at_most).await { Ok(u) => u, Err(e) => return (None, Err(e)) };
            let r = async { let mut m = input(&app, spec, path, req).await?; let p = parse(&mut m)?; work(&app, spec, if spec.public { None } else { user }, &p, run, &View::default()).await }.await;
            (user, r)
        }).await
    });
    r.route(path, match method { "get" => routing::on(routing::MethodFilter::GET, h), "post" => routing::post(h), "put" => routing::put(h), "patch" => routing::patch(h), _ => routing::delete(h) })
}

// ---------- built-in accounts ----------
const fn act(at: &'static str, public: bool, names: &'static [&'static str]) -> Spec { Spec { name: at, public, write: true, names, url: &[], hide: &["password", "current", "code", "token"], max: 12288, at, at_most: None, live: false } }
static ACTS: [Spec; 10] = [act("login", true, &["email", "password", "code"]), act("logout", false, &[]), act("password", false, &["current", "password"]),
    act("confirm", true, &["token", "password"]), act("forgot", true, &["email"]), act("reset", true, &["token", "password"]),
    act("two-step-start", false, &[]), act("two-step-on", false, &["code"]), act("two-step-off", false, &["password", "code"]), act("logout-everywhere", false, &[])];
fn enabled(c: &Conf, at: &str) -> bool { match at { "confirm" | "forgot" | "reset" => c.email_from.is_some(), a if a.starts_with("two-step") => c.two_step, _ => true } }
type Done = Result<(Value, Vec<Value>), Fail>;
struct Who { user: Option<Uuid>, token: Option<Vec<u8>>, ip: String }
async fn db(app: &App) -> Result<deadpool_postgres::Object, Fail> { app.pool.get().await.map_err(|_| broken("no database connection")) }

/// Counts the attempt before checking it, so parallel guesses can't slip past the limit.
/// Each place gets its own count, so guessing from one place can't lock the owner out of another.
/// Places the owner has logged in from before are never affected by guessing done elsewhere.
async fn guess(app: &App, what: &str, ip: &str) -> Result<(), Fail> {
    let (n, secs) = app.conf.attempts;
    let c = db(app).await?;
    c.execute("DELETE FROM \"_kv_attempt\" WHERE \"at\" < now() - make_interval(secs => $1::bigint::double precision)", &[&secs]).await?;
    let known: bool = c.query_one("SELECT EXISTS (SELECT 1 FROM \"_kv_seen\" WHERE \"who\" = $1)", &[&sha(format!("seen|{what}|{ip}").as_bytes())]).await?.get(0);
    for (key, max) in [(format!("one|{what}|{ip}"), n), (format!("all|{what}"), n.saturating_mul(20))] {
        if known && max != n { continue; }
        let key = sha(key.as_bytes());
        let id: i64 = c.query_one("INSERT INTO \"_kv_attempt\" (\"who\") VALUES ($1) RETURNING \"id\"", &[&key]).await?.get(0);
        let used: i64 = c.query_one("SELECT count(*) FROM \"_kv_attempt\" WHERE \"who\" = $1 AND \"id\" <= $2", &[&key, &id]).await?.get(0);
        if used > max {
            c.execute("DELETE FROM \"_kv_attempt\" WHERE \"id\" = $1", &[&id]).await?;
            if max != n { app.alert(&format!("Someone is guessing a password on {} from many places", app.conf.app)); }
            return Err(fail(429, "Too many attempts, please try later"));
        }
    }
    Ok(())
}
async fn right(app: &App, what: &str, ip: &str) -> Result<(), Fail> {
    let c = db(app).await?;
    c.execute("DELETE FROM \"_kv_attempt\" WHERE \"who\" = $1", &[&sha(format!("one|{what}|{ip}").as_bytes())]).await?;
    c.execute("DELETE FROM \"_kv_seen\" WHERE \"at\" < now() - interval '90 days'", &[]).await?;
    c.execute("INSERT INTO \"_kv_seen\" (\"who\") VALUES ($1) ON CONFLICT (\"who\") DO UPDATE SET \"at\" = now()", &[&sha(format!("seen|{what}|{ip}").as_bytes())]).await?;
    Ok(())
}
fn old_password(m: &In, n: &str) -> Result<Secret, Fail> { let p = Secret(m.str(n)?); if p.0.len() > 1024 { Err(fail(401, "Wrong password")) } else { Ok(p) } }
async fn check_me(app: &App, m: &In, n: &str, user: Uuid, ip: &str) -> Result<(), Fail> {
    let what = format!("me|{user}");
    guess(app, &what, ip).await?;
    let old: String = db(app).await?.query_one(&format!("SELECT \"password\" FROM {} WHERE \"id\" = $1", app.conf.user_table), &[&user]).await?.get(0);
    if !app.verify(&old_password(m, n)?, old).await? { return Err(fail(401, "Wrong password")); }
    right(app, &what, ip).await
}

async fn login(app: &App, mut m: In, ip: &str) -> Done {
    let email = m.email("email")?;
    let wrong = || fail(401, "Wrong email or password");
    let pw = old_password(&m, "password").map_err(|e| if e.status == 401 { wrong() } else { e })?;
    let what = format!("login|{email}");
    guess(app, &what, ip).await?;
    let row = db(app).await?.query_opt(&format!("SELECT \"id\", \"password\", {} FROM {} WHERE \"email\" = $1", if app.conf.email_from.is_some() { "\"_confirmed\"" } else { "true" }, app.conf.user_table), &[&email]).await?;
    // An unknown email costs the same time as a wrong password.
    let good = app.verify(&pw, row.as_ref().map_or(app.dummy.clone(), |r| r.get(1))).await?;
    let (Some(row), true) = (row, good) else { return Err(wrong()) };
    if !row.get::<_, bool>(2) { return Err(fail(403, "Please open the link we emailed you first")); }
    let id: Uuid = row.get(0);
    if app.conf.two_step && db(app).await?.query_opt("SELECT 1 FROM \"_kv_two_step\" WHERE \"user\" = $1 AND \"on\"", &[&id]).await?.is_some() {
        if !m.has("code") { return Err(fail(401, "Now type the code from your authenticator app too")); }
        if !code_ok(app, id, &m.str("code")?, true).await? { return Err(fail(401, "Wrong or already used code")); }
    }
    right(app, &what, ip).await?;
    let t = secret_text();
    let c = db(app).await?;
    c.execute("DELETE FROM \"_kv_session\" WHERE \"expires\" < now()", &[]).await?;
    c.execute("INSERT INTO \"_kv_session\" (\"token\", \"user\", \"expires\") VALUES ($1, $2, now() + make_interval(secs => $3::bigint::double precision))", &[&sha(t.as_bytes()), &id, &app.conf.session]).await?;
    Ok((json!({"token": t, "expires_in": app.conf.session}), vec![json!({"event": "login", "row": id})]))
}

/// The 6 digits an authenticator app shows for one 30 second step (RFC 6238).
fn six(secret: &[u8], step: i64) -> String {
    use hmac::Mac;
    let mut h = <hmac::Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).unwrap_or_else(|_| stop("two-step failed"));
    h.update(&step.to_be_bytes());
    let d = h.finalize().into_bytes();
    let o = (d[19] & 15) as usize;
    format!("{:06}", (u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) & 0x7fff_ffff) % 1_000_000)
}
/// Each code works once. Recovery codes are used up too.
async fn code_ok(app: &App, user: Uuid, code: &str, recovery: bool) -> Result<bool, Fail> {
    let code: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase();
    let c = db(app).await?;
    if recovery && code.len() == 16 { return Ok(c.execute("DELETE FROM \"_kv_recovery\" WHERE \"user\" = $1 AND \"code\" = $2", &[&user, &sha(format!("{user}{code}").as_bytes())]).await? == 1); }
    let Some(r) = c.query_opt("SELECT \"secret\" FROM \"_kv_two_step\" WHERE \"user\" = $1", &[&user]).await? else { return Ok(false) };
    let key = b32(open(r.get(0), "two-step", user)?.expose());
    let now = clock().as_second() / 30;
    let Some(step) = [now, now - 1, now + 1].into_iter().find(|s| bool::from(six(&key, *s).as_bytes().ct_eq(code.as_bytes()))) else { return Ok(false) };
    Ok(c.execute("UPDATE \"_kv_two_step\" SET \"last\" = $2 WHERE \"user\" = $1 AND \"last\" < $2", &[&user, &step]).await? == 1)
}
const B32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
fn b32(s: &str) -> Vec<u8> { let (mut o, mut a, mut n) = (vec![], 0u32, 0); for c in s.bytes() { if let Some(i) = B32.iter().position(|x| *x == c) { a = (a << 5 | i as u32) & 0xffff; n += 5; if n >= 8 { n -= 8; o.push((a >> n) as u8); } } } o }
async fn two_step_state(app: &App, user: Uuid) -> Result<(bool, Option<Secret>), Fail> {
    Ok(match db(app).await?.query_opt("SELECT \"on\", \"secret\" FROM \"_kv_two_step\" WHERE \"user\" = $1", &[&user]).await? { None => (false, None), Some(r) => if r.get(0) { (true, None) } else { (false, Some(open(r.get(1), "two-step", user)?)) } })
}
fn app_link(app: &App, s: &Secret) -> String { format!("otpauth://totp/{0}?secret={1}&issuer={0}", enc(app.conf.app), s.expose()) }

async fn perform(app: &Shared, what: &str, mut m: In, me: &Who) -> Done {
    let user = me.user.ok_or_else(no_login);
    let ok = |event: &str, user: Uuid| Ok((json!({"ok": true}), vec![json!({"event": event, "row": user})]));
    match what {
        "login" => login(app, m, &me.ip).await,
        "logout" => { db(app).await?.execute("DELETE FROM \"_kv_session\" WHERE \"token\" = $1", &[&me.token]).await?; ok("logout", user?) }
        "logout-everywhere" => { let u = user?; db(app).await?.execute("DELETE FROM \"_kv_session\" WHERE \"user\" = $1", &[&u]).await?; ok("logout_everywhere", u) }
        "password" => {
            let u = user?;
            let new = m.password("password")?;
            check_me(app, &m, "current", u, &me.ip).await?;
            let h = app.hash(&new).await?;
            let mut c = db(app).await?;
            let tx = c.transaction().await?;
            tx.execute(&format!("UPDATE {} SET \"password\" = $2 WHERE \"id\" = $1", app.conf.user_table), &[&u, &h]).await?;
            tx.execute("DELETE FROM \"_kv_session\" WHERE \"user\" = $1 AND \"token\" <> $2", &[&u, &me.token]).await?;
            tx.execute("DELETE FROM \"_kv_link\" WHERE \"user\" = $1", &[&u]).await?;
            tx.commit().await?;
            ok("password_changed", u)
        }
        // The password is asked again here, so nobody can finish an account that someone else started with their address.
        "confirm" => {
            let t = sha(m.str("token")?.as_bytes());
            guess(app, &format!("link|{t:?}"), &me.ip).await?;
            let row = db(app).await?.query_opt(&format!("SELECT u.\"id\", u.\"password\" FROM \"_kv_link\" l JOIN {} u ON u.\"id\" = l.\"user\" WHERE l.\"token\" = $1 AND l.\"kind\" = 'confirm' AND l.\"expires\" > now()", app.conf.user_table), &[&t]).await?.ok_or_else(|| fail(404, "This link has been used or is too old"))?;
            let u: Uuid = row.get(0);
            if !app.verify(&old_password(&m, "password")?, row.get(1)).await? { return Err(fail(401, "Wrong password")); }
            let c = db(app).await?;
            c.execute(&format!("UPDATE {} SET \"_confirmed\" = true WHERE \"id\" = $1", app.conf.user_table), &[&u]).await?;
            c.execute("DELETE FROM \"_kv_link\" WHERE \"token\" = $1", &[&t]).await?;
            ok("email_confirmed", u)
        }
        // Always the same answer at the same speed. The work happens afterwards.
        "forgot" => {
            let email = m.email("email")?;
            let (app, ip) = (app.clone(), me.ip.clone());
            tokio::spawn(async move {
                if guess(&app, &format!("forgot|{email}"), &ip).await.is_err() { return; }
                let r: Result<(), Fail> = async {
                    let c = db(&app).await?;
                    let Some(row) = c.query_opt(&format!("SELECT \"id\" FROM {} WHERE \"email\" = $1", app.conf.user_table), &[&email]).await? else { return Ok(()) };
                    let (u, t): (Uuid, String) = (row.get(0), secret_text());
                    c.execute("DELETE FROM \"_kv_link\" WHERE \"user\" = $1 AND \"kind\" = 'reset'", &[&u]).await?;
                    c.execute("INSERT INTO \"_kv_link\" (\"token\", \"kind\", \"user\", \"expires\") VALUES ($1, 'reset', $2, now() + make_interval(secs => $3::bigint::double precision))", &[&sha(t.as_bytes()), &u, &app.conf.link_secs]).await?;
                    app.send(Mail { to: email, about: "Choose a new password", text: format!("To choose a new password for {}, open this link:\n\n{}/_reset?t={t}\n\nIf this wasn't you, ignore this email. Your password stays the same.", app.conf.app, app.site) });
                    Ok(())
                }.await;
                if let Err(e) = r { note(&app, &e, new_id(), None, "forgot"); }
            });
            Ok((json!({"ok": true}), vec![json!({"event": "reset_asked"})]))
        }
        "reset" => {
            let (t, new) = (sha(m.str("token")?.as_bytes()), m.password("password")?);
            let h = app.hash(&new).await?;
            let mut c = db(app).await?;
            let tx = c.transaction().await?;
            let u: Uuid = tx.query_opt("DELETE FROM \"_kv_link\" WHERE \"token\" = $1 AND \"kind\" = 'reset' AND \"expires\" > now() RETURNING \"user\"", &[&t]).await?.ok_or_else(|| fail(404, "This link has been used or is too old"))?.get(0);
            tx.execute(&format!("UPDATE {} SET \"password\" = $2, \"_confirmed\" = true WHERE \"id\" = $1", app.conf.user_table), &[&u, &h]).await?;
            tx.execute("DELETE FROM \"_kv_session\" WHERE \"user\" = $1", &[&u]).await?;
            tx.execute("DELETE FROM \"_kv_link\" WHERE \"user\" = $1", &[&u]).await?;
            tx.commit().await?;
            ok("password_reset", u)
        }
        "two-step-start" => {
            let u = user?;
            if two_step_state(app, u).await?.0 { return Err(fail(409, "Two-step login is already on")); }
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            let s = Secret(b.iter().map(|x| B32[(x % 32) as usize] as char).collect());
            let sealed = seal(&s, "two-step", u)?;
            db(app).await?.execute("INSERT INTO \"_kv_two_step\" (\"user\", \"secret\") VALUES ($1, $2) ON CONFLICT (\"user\") DO UPDATE SET \"secret\" = $2, \"last\" = 0 WHERE NOT \"_kv_two_step\".\"on\"", &[&u, &sealed]).await?;
            Ok((json!({"secret": s.expose(), "link": app_link(app, &s)}), vec![json!({"event": "two_step_started", "row": u})]))
        }
        "two-step-on" => {
            let u = user?;
            guess(app, &format!("code|{u}"), &me.ip).await?;
            if two_step_state(app, u).await?.0 { return Err(fail(409, "Two-step login is already on")); }
            if !code_ok(app, u, &m.str("code")?, false).await? { return Err(fail(401, "Wrong code, please try the next one")); }
            let mut c = db(app).await?;
            let tx = c.transaction().await?;
            tx.execute("UPDATE \"_kv_two_step\" SET \"on\" = true WHERE \"user\" = $1", &[&u]).await?;
            tx.execute("DELETE FROM \"_kv_recovery\" WHERE \"user\" = $1", &[&u]).await?;
            let codes: Vec<String> = (0..8).map(|_| secret_text()[..16].to_string()).collect();
            for x in &codes { tx.execute("INSERT INTO \"_kv_recovery\" (\"code\", \"user\") VALUES ($1, $2)", &[&sha(format!("{u}{x}").as_bytes()), &u]).await?; }
            tx.commit().await?;
            Ok((json!({"recovery": codes}), vec![json!({"event": "two_step_on", "row": u})]))
        }
        _ => {
            let u = user?;
            check_me(app, &m, "password", u, &me.ip).await?;
            guess(app, &format!("code|{u}"), &me.ip).await?;
            if !code_ok(app, u, &m.str("code")?, true).await? { return Err(fail(401, "Wrong or already used code")); }
            let c = db(app).await?;
            c.execute("DELETE FROM \"_kv_two_step\" WHERE \"user\" = $1", &[&u]).await?;
            c.execute("DELETE FROM \"_kv_recovery\" WHERE \"user\" = $1", &[&u]).await?;
            ok("two_step_off", u)
        }
    }
}
fn account_api(mut r: Router<Shared>, conf: &Conf) -> Router<Shared> {
    for spec in ACTS.iter().filter(|s| enabled(conf, s.at)) {
        r = r.route(&format!("/api/auth/{}", spec.at), routing::post(move |State(app): State<Shared>, ConnectInfo(peer): Peer, req: Request| safe(async move {
            let a = app.clone();
            finish(spec.name, &a, new_id(), async move {
                let me = Who { token: token(req.headers()), ip: client(&app, req.headers(), peer.ip()), user: None };
                let user = match enter(&app, req.headers(), me.token.clone(), peer.ip(), spec.public, spec.at, None).await { Ok(u) => u, Err(e) => return (None, Err(e)) };
                (user, async { perform(&app, spec.at, input(&app, spec, HashMap::new(), req).await?, &Who { user, ..me }).await }.await)
            }).await
        })));
    }
    r
}

// ---------- pages: plain HTML made on the server, no scripts at all ----------
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() { match c { '&' => o += "&amp;", '<' => o += "&lt;", '>' => o += "&gt;", '"' => o += "&quot;", '\'' => o += "&#39;", c => o.push(c) } }
    o
}
fn enc(s: &str) -> String { s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect() }
pub fn plain_cash(n: i64) -> String { format!("{}{}.{:02}", if n < 0 { "-" } else { "" }, n.unsigned_abs() / 100, n.unsigned_abs() % 100) }
pub fn cash(n: i64) -> String { let p = plain_cash(n); let (w, c) = p.split_once('.').unwrap_or((&p, "00")); let d = w.trim_start_matches('-'); let mut o = String::new();
    for (i, x) in d.chars().enumerate() { if i > 0 && (d.len() - i) % 3 == 0 { o.push(','); } o.push(x); } format!("{}{o}.{c}", if n < 0 { "-" } else { "" }) }
pub fn yes(b: bool) -> String { if b { "Yes" } else { "No" }.into() }
pub fn when(t: DateTime) -> String { t.strftime("%-d %b %Y, %H:%M UTC").to_string() }
pub fn day(t: Date) -> String { t.strftime("%-d %b %Y").to_string() }
pub fn for_input(t: DateTime) -> String { t.strftime("%Y-%m-%dT%H:%M").to_string() }
pub fn nice(s: &str) -> String { let s = s.replace('_', " "); let mut c = s.chars(); match c.next() { Some(f) => f.to_uppercase().collect::<String>() + c.as_str(), None => s } }
pub struct Url { p: String, q: Vec<String> }
impl Url {
    pub fn new() -> Url { Url { p: String::new(), q: vec![] } }
    pub fn fixed(&mut self, s: &'static str) { self.p += "/"; self.p += s; }
    pub fn seg(&mut self, s: Option<String>) { self.p += "/"; self.p += &enc(&s.unwrap_or_default()); }
    pub fn query(&mut self, n: &'static str, s: Option<String>) { if let Some(s) = s { self.q.push(format!("{n}={}", enc(&s))); } }
    pub fn done(self) -> String { if self.q.is_empty() { self.p } else { format!("{}?{}", self.p, self.q.join("&")) } }
}
/// Tags and attributes are fixed text in this file. Everything else goes through `esc`.
pub struct Html { title: String, menu: String, b: String, app: &'static str, bar: bool, n: usize, csrf: String, note: Option<Note>, mine: bool, live: bool, class: String }
impl Html {
    pub fn new(cx: &Cx<'_>, bar: bool) -> Html { Html { title: String::new(), menu: String::new(), b: String::new(), app: cx.app.conf.app, bar, n: 0, csrf: cx.csrf.clone(), note: cx.note.clone(), mine: false, live: false, class: String::new() } }
    fn plain(app: &App, v: View) -> Html { Html { title: String::new(), menu: String::new(), b: String::new(), app: app.conf.app, bar: false, n: 0, csrf: v.csrf, note: v.note, mine: false, live: false, class: String::new() } }
    pub fn main(&mut self) { self.menu = std::mem::take(&mut self.b); }
    /// Class names come from the program text, never from data.
    pub fn look(&mut self, l: &[(&'static str, bool)]) { self.class = l.iter().filter(|x| x.1).map(|x| x.0).collect::<Vec<_>>().join(" "); }
    fn cls(&mut self, first: &str) -> String { let c = std::mem::take(&mut self.class); let c = [first, &c].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" "); if c.is_empty() { c } else { format!(" class=\"{}\"", esc(&c)) } }
    /// A place for a component. Its data is plain JSON inside an escaped attribute.
    pub fn island(&mut self, name: &'static str, v: &Value) { self.live = true; self.b += &format!("<div data-kaval=\"{name}\" data-with=\"{}\"><noscript><p>This part needs JavaScript.</p></noscript></div>\n", esc(&v.to_string())); }
    fn el(&mut self, tag: &'static str, s: &str) { let c = self.cls(""); self.b += &format!("<{tag}{c}>{}</{tag}>\n", esc(s)); }
    pub fn title(&mut self, s: &str) { self.el("h1", s); if self.title.is_empty() { self.title = s.into(); if let Some(n) = &self.note { self.b += &format!("<p class=\"note {}\" role=\"{}\">{}</p>\n", if n.good { "good" } else { "bad" }, if n.good { "status" } else { "alert" }, esc(&nice(&n.msg.replace('`', "")))); } } }
    pub fn heading(&mut self, s: &str) { self.el("h2", s) }
    pub fn text(&mut self, s: &str) { self.el("p", s) }
    pub fn open(&mut self, class: &'static str) { let c = self.cls(class); self.b += &format!("<div{c}>\n"); }
    pub fn close(&mut self) { self.b += "</div>\n"; }
    pub fn link(&mut self, s: &str, to: &str) { let c = self.cls(""); self.b += &format!("<a{c} href=\"{}\">{}</a>\n", esc(to), esc(s)); }
    pub fn web_link(&mut self, s: &str, to: &'static str) { let c = self.cls(""); self.b += &format!("<a{c} href=\"{}\" rel=\"noopener noreferrer\">{}</a>\n", esc(to), esc(s)); }
    pub fn form(&mut self, _: &Cx<'_>, to: &'static str, back: &str) { self.start(to, back) }
    fn start(&mut self, to: &str, back: &str) {
        self.mine = self.note.as_ref().map_or(false, |n| n.form == to);
        let c = self.csrf.clone();
        self.b += &format!("<form method=\"post\" action=\"/_form/{to}\">\n");
        self.hidden("_check", Some(c));
        self.hidden("_back", Some(back.into()));
    }
    /// What the person typed before the form was refused.
    fn typed(&self, n: &str) -> Option<String> { if self.mine { self.note.as_ref()?.v.get(n).cloned() } else { None } }
    pub fn hidden(&mut self, n: &'static str, v: Option<String>) { if self.mine && !n.starts_with('_') && self.typed(n) != v { self.mine = false; } if let Some(v) = v { self.b += &format!("<input type=\"hidden\" name=\"{n}\" value=\"{}\">\n", esc(&v)); } }
    fn label(&mut self, l: &str, need: bool) -> usize { self.n += 1; self.b += &format!("<label for=\"q{}\">{}{}</label>\n", self.n, esc(l), if need { "" } else { " <small>optional</small>" }); self.n }
    pub fn ask(&mut self, n: &'static str, l: &str, need: bool, kind: &'static str, a: i64, b: i64, v: Option<String>) {
        let i = self.label(l, need || v.is_some());
        let v = if self.mine { self.typed(n) } else { v };
        let v = esc(&v.unwrap_or_default());
        let req = if need && a != 0 || need && !matches!(kind, "text" | "long") { " required" } else { "" };
        self.b += &match kind {
            "long" => format!("<textarea id=\"q{i}\" name=\"{n}\" rows=\"4\" minlength=\"{a}\" maxlength=\"{b}\"{req}>\n{v}</textarea>\n"),
            "number" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"number\" inputmode=\"numeric\" min=\"{a}\" max=\"{b}\" step=\"1\" value=\"{v}\"{req}>\n"),
            "money" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"number\" inputmode=\"decimal\" min=\"{}\" max=\"{}\" step=\"0.01\" value=\"{v}\"{req}>\n", plain_cash(a), plain_cash(b)),
            "datetime-local" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"datetime-local\" value=\"{v}\"{req}><small>UTC time</small>\n"),
            "date" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"date\" value=\"{v}\"{req}>\n"),
            "email" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"email\" autocomplete=\"email\" maxlength=\"{b}\" value=\"{v}\"{req}>\n"),
            "login" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"password\" autocomplete=\"current-password\" maxlength=\"{b}\"{req}>\n"),
            "new" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"password\" autocomplete=\"new-password\" minlength=\"{a}\" maxlength=\"{b}\"{req}><small>At least {a} characters</small>\n"),
            "password" => format!("<input id=\"q{i}\" name=\"{n}\" type=\"password\" autocomplete=\"off\" minlength=\"{a}\" maxlength=\"{b}\"{req}>\n"),
            _ => format!("<input id=\"q{i}\" name=\"{n}\" type=\"text\" minlength=\"{a}\" maxlength=\"{b}\" value=\"{v}\"{req}>\n"),
        };
    }
    pub fn choice(&mut self, n: &'static str, l: &str, need: bool, list: Vec<(String, String)>, v: Option<String>) {
        let i = self.label(l, need || v.is_some());
        let v = if self.mine { self.typed(n) } else { v };
        self.b += &format!("<select id=\"q{i}\" name=\"{n}\"{}>\n", if need { " required" } else { "" });
        if !need { self.b += "<option value=\"\"></option>\n"; }
        for (k, t) in list { self.b += &format!("<option value=\"{}\"{}>{}</option>\n", esc(&k), if v.as_deref() == Some(&k) { " selected" } else { "" }, esc(&t)); }
        self.b += "</select>\n";
    }
    pub fn tick(&mut self, n: &'static str, l: &str, v: Option<String>) { let v = if self.mine { self.typed(n) } else { v }; self.n += 1; self.b += &format!("<label class=\"tick\"><input name=\"{n}\" type=\"checkbox\" value=\"true\"{}> {}</label>\n", if v.as_deref() == Some("true") { " checked" } else { "" }, esc(l)); }
    /// Drawn as plain shapes from numbers, so no text can end up in the markup.
    fn qr(&mut self, s: &str) {
        let Ok(q) = qrcode::QrCode::new(s.as_bytes()) else { return };
        let w = q.width();
        let d: String = q.to_colors().iter().enumerate().filter(|(_, c)| **c == qrcode::Color::Dark).map(|(i, _)| format!("M{} {}h1v1h-1z", i % w + 4, i / w + 4)).collect();
        self.b += &format!("<svg class=\"qr\" role=\"img\" aria-label=\"Code to scan\" viewBox=\"0 0 {0} {0}\"><rect width=\"{0}\" height=\"{0}\" fill=\"#fff\"/><path d=\"{d}\" fill=\"#000\"/></svg>\n", w + 8);
    }
    pub fn end_form(&mut self, l: &str, small: bool) { self.b += &format!("<button{}>{}</button>\n</form>\n", if small { " class=\"quiet\"" } else { "" }, esc(l)); }
    pub fn done(self) -> Value { Value::String(shell(self.app, &self.title, if self.bar { &self.menu } else { "" }, &self.b, self.live.then_some(self.csrf.as_str()))) }
}
static FILES: std::sync::OnceLock<(String, String, String, String)> = std::sync::OnceLock::new();
fn files(c: &Conf) -> &'static (String, String, String, String) {
    FILES.get_or_init(|| {
        let css = format!(":root {{ --accent: {}; }}\n{}\n{}", c.accent, include_str!("style.css"), c.css);
        let js = format!("{}\n{}", include_str!("app.js"), c.js);
        let id = |s: &str| sha(s.as_bytes()).iter().take(8).map(|x| format!("{x:02x}")).collect::<String>();
        (id(&css), css, id(&js), js)
    })
}
fn shell(app: &str, title: &str, menu: &str, body: &str, live: Option<&str>) -> String {
    let f = FILES.get();
    let script = live.map_or(String::new(), |c| format!("<meta name=\"kaval\" content=\"{}\">\n<script src=\"/_app.js?{}\" defer></script>\n", esc(c), f.map_or("", |f| f.2.as_str())));
    format!("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{0} - {1}</title>\n<link rel=\"stylesheet\" href=\"/_style.css?{2}\">\n{3}</head>\n<body>\n<header><a class=\"brand\" href=\"/\">{1}</a><nav>{menu}</nav></header>\n<main>\n{body}</main>\n</body>\n</html>\n", esc(title), esc(app), f.map_or("", |f| f.0.as_str()), script)
}
fn html(st: u16, s: String, rid: Uuid) -> Response {
    let mut r = reply(st, &Value::Null, rid);
    *r.body_mut() = Body::from(s);
    for (k, v) in [("content-type", "text/html; charset=utf-8"), ("content-security-policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"), ("referrer-policy", "same-origin")] { r.headers_mut().insert(k, HeaderValue::from_static(v)); }
    r
}
/// Only ever goes to a path on this site, whatever the browser sent.
fn safe_path(to: &str) -> &str { if to.starts_with('/') && !to.starts_with("//") && to.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_~%?=&.".contains(&b)) { to } else { "/" } }
fn go(to: &str, cookies: Vec<String>, rid: Uuid) -> Response {
    let mut r = html(303, String::new(), rid);
    if let Ok(v) = HeaderValue::from_str(safe_path(to)) { r.headers_mut().insert(header::LOCATION, v); }
    for c in cookies { if let Ok(v) = HeaderValue::from_str(&c) { r.headers_mut().append(header::SET_COOKIE, v); } }
    r
}
fn read_cookie(h: &HeaderMap, name: &str) -> Option<String> { h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|v| v.trim().strip_prefix(name)?.strip_prefix('=').map(|s| s.to_string())) }
const NOTE: &str = "__Host-note";
fn say(good: bool, status: u16, msg: &str, form: &str, typed: &HashMap<String, String>) -> String {
    use base64::Engine;
    let make = |v: &HashMap<String, String>| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json!({"good": good, "status": status, "msg": msg, "form": form, "v": v}).to_string());
    let mut b = make(typed);
    if b.len() > 3500 { b = make(&HashMap::new()); } // browsers drop bigger cookies
    format!("{NOTE}={b}; Path=/; Max-Age=120; Secure; HttpOnly; SameSite=Lax")
}
fn heard(h: &HeaderMap) -> Option<Note> {
    use base64::Engine;
    let v: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(read_cookie(h, NOTE)?).ok()?).ok()?;
    Some(Note { good: v["good"].as_bool()?, msg: v["msg"].as_str()?.into(), form: v["form"].as_str()?.into(), v: v["v"].as_object()?.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).collect() })
}
/// A message is shown once.
fn page(st: u16, s: String, rid: Uuid, had: bool, live: bool) -> Response { let mut r = html(st, s, rid);
    // Only pages with components get a script, and only our own. Text can't become a script even if our own code tried.
    if live { r.headers_mut().insert("content-security-policy", HeaderValue::from_static("default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")); }
    if had { if let Ok(v) = HeaderValue::from_str(&format!("{NOTE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")) { r.headers_mut().append(header::SET_COOKIE, v); } } r }
const COOKIE: &str = "__Host-login";
fn cookie(h: &HeaderMap) -> Option<String> { read_cookie(h, COOKIE).filter(|t| t.len() == 64) }
fn check_code(t: &Option<String>) -> String { t.as_ref().map_or(String::new(), |t| sha(format!("form:{t}").as_bytes()).iter().map(|x| format!("{x:02x}")).collect()) }
/// The browser must say the form was sent from this site. No answer counts as no.
fn from_here(h: &HeaderMap) -> bool {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok());
    if let Some(s) = get("sec-fetch-site") { return s == "same-origin"; }
    match (get("origin").and_then(|o| o.split_once("://")), get("host")) { (Some((_, o)), Some(h)) => o.eq_ignore_ascii_case(h), _ => false }
}
fn trouble(app: &App, st: u16, msg: &str, rid: Uuid, back: &str) -> Response {
    html(st, shell(app.conf.app, "Problem", "", &format!("<h1>That didn't work</h1>\n<p>{}</p>\n<p><a href=\"{}\">Go back</a></p>\n<p><small>Reference: {rid}</small></p>\n", esc(msg), esc(back)), None), rid)
}
fn note(app: &App, e: &Fail, rid: Uuid, user: Option<Uuid>, name: &str) {
    if !matches!(e.status, 401 | 403 | 429 | 500..) { return; }
    line(json!({"event": if e.status >= 500 { "error" } else { "refused" }, "status": e.status, "cause": e.cause}), rid, user, name);
    if e.status == 500 { app.alert(&format!("{} had an error in {name}", app.conf.app)); }
}
async fn timed<T>(app: &App, f: impl Future<Output = Result<T, Fail>>) -> Result<T, Fail> { tokio::time::timeout(Duration::from_secs(app.conf.timeout as u64), f).await.unwrap_or_else(|_| Err(fail(503, "This took too long"))) }
fn page_route<P: Send + Sync + 'static>(r: Router<Shared>, path: &str, spec: Spec, parse: fn(&mut In) -> Result<P, Fail>, run: Run<P>) -> Router<Shared> {
    let spec: &'static Spec = Box::leak(Box::new(spec));
    r.route(path, routing::on(routing::MethodFilter::GET, move |State(app): State<Shared>, ConnectInfo(peer): Peer, axum::extract::Path(path): axum::extract::Path<HashMap<String, String>>, req: Request| safe(async move {
        let rid = new_id();
        let t = cookie(req.headers());
        let said = heard(req.headers());
        let had = said.is_some();
        let here = req.uri().path_and_query().map_or("/".to_string(), |p| p.to_string());
        let mut user = None;
        let r = timed(&app, async {
            user = enter(&app, req.headers(), t.as_ref().map(|t| sha(t.as_bytes())), peer.ip(), spec.public, spec.at, spec.at_most).await?;
            let mut m = input(&app, spec, path, req).await?;
            // An empty box in the address means "not given".
            m.v.retain(|_, v| v.as_str() != Some(""));
            let p = parse(&mut m)?;
            work(&app, spec, if spec.public { None } else { user }, &p, run, &View { here, csrf: check_code(&t), note: said }).await
        }).await;
        match r {
            Ok((v, logs)) => { for l in logs { line(l, rid, user, spec.name); } page(200, v.as_str().unwrap_or("").to_string(), rid, had, spec.live) }
            Err(e) if e.status == 401 => go(app.conf.login_page, vec![], rid),
            Err(e) => { note(&app, &e, rid, user, spec.name); trouble(&app, e.status, &e.msg, rid, "/") }
        }
    })))
}
/// Read a form, and refuse it unless it was made by this site for this login.
struct Sent { me: Who, m: In, back: String, typed: HashMap<String, String> }
async fn read_form(app: &App, spec: &Spec, req: Request, peer: IpAddr) -> Result<Sent, (Fail, String)> {
    let home = || "/".to_string();
    if !from_here(req.headers()) { return Err((fail(403, "This form was sent from another site"), home())); }
    let t = cookie(req.headers());
    let ip = client(app, req.headers(), peer);
    let user = enter(app, req.headers(), t.as_ref().map(|t| sha(t.as_bytes())), peer, spec.public, spec.at, None).await.map_err(|e| (e, home()))?;
    let kind = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map_or(false, |v| v.starts_with("application/x-www-form-urlencoded"));
    if !kind { return Err((fail(415, "This is not a form"), home())); }
    let b = axum::body::to_bytes(req.into_body(), spec.max as usize).await.map_err(|_| (fail(413, "This is too big"), home()))?;
    let b = String::from_utf8(b.to_vec()).map_err(|_| (fail(400, "The form is not valid"), home()))?;
    let mut m = In { v: HashMap::new(), url: vec![], pw_min: app.conf.pw_min, form: true };
    let (mut check, mut back, mut typed) = (String::new(), home(), HashMap::new());
    for kv in b.split('&').filter(|x| !x.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let (k, v) = (unhex(k).map_err(|e| (e, home()))?, unhex(v).map_err(|e| (e, home()))?.replace("\r\n", "\n"));
        match k.as_str() {
            "_check" => check = v, "_back" => back = v,
            k => {
                if !spec.names.contains(&k) { return Err((fail(422, "The form has a field it shouldn't have"), back)); }
                // An empty box means "not given". Text that may be empty is filled in below.
                if m.v.insert(k.into(), if v.is_empty() { Value::Null } else { json!(v.clone()) }).is_some() { return Err((fail(422, "The form has the same field twice"), back)); }
                if !spec.hide.contains(&k) { typed.insert(k.to_string(), v); }
                m.url.push(k.into());
            }
        }
    }
    if t.is_some() && user.is_some() && !bool::from(check.as_bytes().ct_eq(check_code(&t).as_bytes())) { return Err((fail(403, "This form is out of date, please open the page again"), back)); }
    back = safe_path(&back).to_string();
    Ok(Sent { me: Who { user, token: t.map(|t| sha(t.as_bytes())), ip }, m, back, typed })
}
pub fn form_route<P: Send + Sync + 'static>(r: Router<Shared>, path: &str, spec: Spec, parse: fn(&mut In) -> Result<P, Fail>, run: Run<P>) -> Router<Shared> {
    let spec: &'static Spec = Box::leak(Box::new(spec));
    r.route(path, routing::post(move |State(app): State<Shared>, ConnectInfo(peer): Peer, req: Request| safe(async move {
        let rid = new_id();
        let form = req.uri().path().trim_start_matches("/_form/").to_string();
        let sent = match timed(&app, async { Ok(read_form(&app, spec, req, peer.ip()).await) }).await { Ok(Ok(s)) => s, Ok(Err((e, _))) if e.status == 401 => return go(app.conf.login_page, vec![], rid),
            Ok(Err((e, b))) => { note(&app, &e, rid, None, spec.name); return trouble(&app, e.status, &e.msg, rid, safe_path(&b)) } Err(e) => return trouble(&app, e.status, &e.msg, rid, "/") };
        let Sent { me, mut m, back, typed } = sent;
        let r = timed(&app, async {
            if let Some(l) = spec.at_most { app.allow(format!("e{}|{}", spec.at, me.user.map_or(format!("i{}", me.ip), |u| format!("u{u}"))), l).await?; }
            let p = parse(&mut m)?;
            work(&app, spec, if spec.public { None } else { me.user }, &p, run, &View::default()).await
        }).await;
        match r {
            Ok((_, logs)) => { for l in logs { line(l, rid, me.user, spec.name); }
                go(&back, if spec.at == "signup" && app.conf.email_from.is_some() { vec![say(true, 200, "Almost done. Open the link we just emailed you.", "", &HashMap::new())] } else { vec![] }, rid) }
            Err(e) => { note(&app, &e, rid, me.user, spec.name); if e.status >= 500 { trouble(&app, e.status, &e.msg, rid, &back) } else { go(&back, vec![say(false, e.status, &e.msg, &form, &typed)], rid) } }
        }
    })))
}
/// A component asks for something. Same endpoint, same rules, but with the login cookie, so it must prove it comes from our own page.
pub fn call_route<P: Send + Sync + 'static>(r: Router<Shared>, path: &str, spec: Spec, parse: fn(&mut In) -> Result<P, Fail>, run: Run<P>) -> Router<Shared> {
    let spec: &'static Spec = Box::leak(Box::new(spec));
    r.route(path, routing::post(move |State(app): State<Shared>, ConnectInfo(peer): Peer, req: Request| safe(async move {
        let a = app.clone();
        finish(spec.name, &a, new_id(), async move {
            let h = req.headers();
            let t = cookie(h);
            if !from_here(h) { return (None, Err(fail(403, "This request came from another site"))); }
            let user = match enter(&app, h, t.as_ref().map(|t| sha(t.as_bytes())), peer.ip(), spec.public, spec.at, spec.at_most).await { Ok(u) => u, Err(e) => return (None, Err(e)) };
            let sent = h.get("x-kaval-check").map(|v| v.as_bytes().to_vec());
            if !sent.map_or(false, |s| bool::from(s.ct_eq(check_code(&t).as_bytes()))) { return (user, Err(fail(403, "This page is out of date, please reload it"))); }
            let r = async {
                let mut m = input(&app, &Spec { names: spec.names, max: spec.max, ..BODY_OF }, HashMap::new(), req).await?;
                let p = parse(&mut m)?;
                work(&app, spec, if spec.public { None } else { user }, &p, run, &View::default()).await
            }.await;
            (user, r)
        }).await
    })))
}
const BODY_OF: Spec = Spec { name: "", public: true, write: true, names: &[], url: &[], hide: &[], max: 0, at: "", at_most: None, live: false };
type Shown = Pin<Box<dyn Future<Output = Result<Html, Fail>> + Send>>;
/// The few pages every app needs: forgotten password, email links, and account settings.
fn own_page(r: Router<Shared>, path: &str, public: bool, f: fn(Shared, Option<Uuid>, HashMap<String, String>, Html) -> Shown) -> Router<Shared> {
    r.route(path, routing::get(move |State(app): State<Shared>, ConnectInfo(peer): Peer, req: Request| safe(async move {
        let rid = new_id();
        let (parts, _) = req.into_parts();
        let (t, said) = (cookie(&parts.headers), heard(&parts.headers));
        let had = said.is_some();
        let q: HashMap<String, String> = parts.uri.query().unwrap_or("").split('&').filter_map(|kv| { let (k, v) = kv.split_once('=')?; Some((k.to_string(), unhex(v).ok()?)) }).collect();
        let r = timed(&app, async {
            let user = enter(&app, &parts.headers, t.as_ref().map(|t| sha(t.as_bytes())), peer.ip(), public, "", None).await?;
            let h = Html::plain(&app, View { here: String::new(), csrf: check_code(&t), note: said });
            f(app.clone(), user, q, h).await
        }).await;
        match r {
            Ok(h) => page(200, h.done().as_str().unwrap_or("").to_string(), rid, had, false),
            Err(e) if e.status == 401 => go(app.conf.login_page, vec![], rid),
            Err(e) => { note(&app, &e, rid, None, "account page"); trouble(&app, e.status, &e.msg, rid, "/") }
        }
    })))
}
fn account_pages(mut r: Router<Shared>, conf: &Conf) -> Router<Shared> {
    for spec in ACTS.iter().filter(|s| enabled(conf, s.at)) {
        r = r.route(&format!("/_form/{}", spec.at), routing::post(move |State(app): State<Shared>, ConnectInfo(peer): Peer, req: Request| safe(async move {
            let rid = new_id();
            let sent = match timed(&app, async { Ok(read_form(&app, spec, req, peer.ip()).await) }).await { Ok(Ok(s)) => s, Ok(Err((e, _))) if e.status == 401 => return go(app.conf.login_page, vec![], rid),
                Ok(Err((e, _))) | Err(e) => { note(&app, &e, rid, None, spec.name); return trouble(&app, e.status, &e.msg, rid, "/") } };
            let Sent { me, m, back, typed } = sent;
            let (home, none) = (app.conf.login_page, HashMap::new());
            let good = |to: &str, msg: &str| go(to, vec![say(true, 200, msg, "", &none)], rid);
            let set = |v: &str, age: i64| format!("{COOKIE}={v}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Lax");
            match timed(&app, perform(&app, spec.at, m, &me)).await {
                Ok((v, logs)) => {
                    for l in logs { line(l, rid, me.user, spec.name); }
                    match spec.at {
                        "login" => go(&back, vec![set(v["token"].as_str().unwrap_or(""), app.conf.session)], rid),
                        "logout" | "logout-everywhere" => go(home, vec![set("", 0)], rid),
                        "confirm" => good(home, "Your email is confirmed. You can log in now."),
                        "forgot" => good(home, "If that address has an account, we have emailed it a link."),
                        "reset" => good(home, "Your password is changed. You can log in now."),
                        "password" => good("/_account", "Your password is changed. Other devices are logged out."),
                        "two-step-off" => good("/_account", "Two-step login is off."),
                        "two-step-on" => {
                            let mut h = Html::plain(&app, View::default());
                            h.title("Two-step login is on");
                            h.text("Save these recovery codes somewhere safe. Each one works once, if you lose your phone. They will not be shown again.");
                            h.open("card");
                            for c in v["recovery"].as_array().into_iter().flatten() { h.text(c.as_str().unwrap_or("")); }
                            h.close();
                            h.link("Done", "/_account");
                            html(200, h.done().as_str().unwrap_or("").to_string(), rid)
                        }
                        _ => go("/_account", vec![], rid),
                    }
                }
                Err(e) if e.status >= 500 => { note(&app, &e, rid, me.user, spec.name); trouble(&app, e.status, &e.msg, rid, "/") }
                Err(e) => { note(&app, &e, rid, me.user, spec.name); go(if spec.at == "login" { home } else { &back }, vec![say(false, e.status, &e.msg, spec.at, &typed)], rid) }
            }
        })));
    }
    if conf.email_from.is_some() {
        r = own_page(r, "/_forgot", true, |_, _, _, mut h| Box::pin(async move { h.title("Forgot your password?"); h.start("forgot", "/_forgot"); h.ask("email", "Email", true, "email", 3, 254, None); h.end_form("Email me a link", false); Ok(h) }));
        r = own_page(r, "/_confirm", true, |_, _, q, mut h| Box::pin(async move {
            let t = q.get("t").filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).cloned().ok_or_else(|| fail(404, "This link is not complete"))?;
            h.title("Confirm your email"); h.start("confirm", &format!("/_confirm?t={t}")); h.hidden("token", Some(t)); h.ask("password", "The password you chose", true, "login", 1, 256, None); h.end_form("Confirm", false); Ok(h) }));
        r = own_page(r, "/_reset", true, |app, _, q, mut h| Box::pin(async move {
            let t = q.get("t").filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).cloned().ok_or_else(|| fail(404, "This link is not complete"))?;
            h.title("Choose a new password"); h.start("reset", &format!("/_reset?t={t}")); h.hidden("token", Some(t)); h.ask("password", "New password", true, "new", app.conf.pw_min, 256, None); h.end_form("Save", false); Ok(h) }));
    }
    own_page(r, "/_account", false, |app, user, _, mut h| Box::pin(async move {
        let user = user.ok_or_else(no_login)?;
        h.title("Your account");
        h.heading("Change your password");
        h.start("password", "/_account");
        h.ask("current", "Password now", true, "login", 1, 256, None);
        h.ask("password", "New password", true, "new", app.conf.pw_min, 256, None);
        h.end_form("Change password", false);
        if app.conf.two_step {
            h.heading("Two-step login");
            match two_step_state(&app, user).await? {
                (true, _) => { h.text("On. To turn it off, type your password and a code."); h.start("two-step-off", "/_account"); h.ask("password", "Password", true, "login", 1, 256, None); h.ask("code", "Code", true, "text", 6, 20, None); h.end_form("Turn off", false); }
                (_, Some(s)) => {
                    h.text("Scan this with an authenticator app, then type the code it shows.");
                    h.qr(&app_link(&app, &s));
                    h.text(&format!("Can't scan? Type this in the app: {}", s.expose()));
                    h.start("two-step-on", "/_account"); h.ask("code", "Code", true, "text", 6, 6, None); h.end_form("Turn on", false);
                }
                _ => { h.text("Off. Turn it on to also need a code from your phone when you log in."); h.start("two-step-start", "/_account"); h.end_form("Set up", true); }
            }
        }
        h.heading("Lost a device?");
        h.start("logout-everywhere", "/_account"); h.end_form("Log out everywhere", true);
        h.link("Back", "/");
        Ok(h)
    }))
    .route("/_style.css", routing::get(|State(app): State<Shared>| async move { asset(files(app.conf).1.clone(), "text/css; charset=utf-8") }))
    .route("/_app.js", routing::get(|State(app): State<Shared>| async move { asset(files(app.conf).3.clone(), "text/javascript; charset=utf-8") }))
}
fn asset(s: String, kind: &'static str) -> Response { let mut r = html(200, s, new_id()); r.headers_mut().insert("content-type", HeaderValue::from_static(kind)); r.headers_mut().insert("cache-control", HeaderValue::from_static("public, max-age=31536000, immutable")); r }

/// All or nothing: if any old row breaks a new rule, nothing changes.
async fn setup(c: &tokio_postgres::Client, conf: &Conf, want: &[u8]) {
    let v: String = want.iter().map(|x| format!("{x:02x}")).collect();
    let all = format!("BEGIN; SET LOCAL statement_timeout = 0; {0} DELETE FROM \"_kv_version\"; INSERT INTO \"_kv_version\" (\"schema\", \"source\") VALUES ('\\x{v}', '{1}'); COMMIT;", conf.schema, conf.schema.replace('\'', "''"));
    let bare = |s: Option<&str>| s.unwrap_or("a table").trim_start_matches("kv_").to_string();
    if let Err(e) = c.batch_execute(&all).await {
        let _ = c.batch_execute("ROLLBACK").await;
        stop(&match e.as_db_error() {
            Some(d) if *d.code() == SqlState::NOT_NULL_VIOLATION => format!("nothing was changed. `{}` is a new required field, but {} already has rows. Give it a default, or make it optional with `?`", d.column().unwrap_or("?"), bare(d.table())),
            Some(d) if *d.code() == SqlState::CHECK_VIOLATION && d.constraint().map_or(false, |c| c.starts_with("promise ")) => format!("nothing was changed. Some rows in {} already break the new promise `{}`. Correct them first", bare(d.table()), d.constraint().and_then(|c| c.split_once(": ")).map_or("?", |c| c.1)),
            Some(d) if *d.code() == SqlState::CHECK_VIOLATION => format!("nothing was changed. Some rows in {} break the new limits ({})", bare(d.table()), d.constraint().unwrap_or("?").trim_start_matches("kv_")),
            Some(d) if *d.code() == SqlState::UNIQUE_VIOLATION => "nothing was changed. A field became unique, but some rows already share a value".into(),
            Some(d) => format!("nothing was changed. {}", d.message()), None => format!("nothing was changed. {e}") });
    }
}

// ---------- start: refuses to run in an unsafe setup ----------
pub fn stop(m: &str) -> ! { eprintln!("stopped: {m}"); engine::close(); std::process::exit(1) }
pub fn start(conf: &'static Conf, routes: impl FnOnce(Router<Shared>) -> Router<Shared>) {
    std::panic::set_hook(Box::new(|i| eprintln!("{}", json!({"event": "error", "cause": "panic", "place": i.location().map(|l| l.to_string())}))));
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|_| stop("can't start threads"));
    rt.block_on(serve(conf, routes(Router::new())));
    engine::close();
    std::process::exit(0);
}
async fn serve(conf: &'static Conf, r: Router<Shared>) {
    use tokio_postgres::config::{Host, SslMode};
    let dev = std::env::var_os("KAVAL_DEV").is_some();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let word = args.first().map_or("", |s| s.as_str());
    if !matches!(word, "" | "setup" | "backup" | "restore" | "user") || matches!((word, args.len()), ("backup" | "restore", n) if n != 2) || word == "user" && args.len() != 4 {
        println!("{0}\n\n  (nothing)                    start the app\n  backup FILE                  save all data to one file, also while the app runs\n  restore FILE                 load a backup into a new data folder\n  user EMAIL FIELD VALUE       change a role or yes/no field of an account{1}\n\nSettings: PORT, DATA_DIR, BIND, TRUSTED_PROXY, SITE_URL, SMTP_URL", conf.app, conf.user_fields.iter().map(|f| format!("\n                               {} : {}", f.0, f.1)).collect::<String>());
        return;
    }
    let saved = (word == "restore").then(|| engine::saved(std::path::Path::new(&args[1])));
    // Its own database, unless told to use one that runs elsewhere.
    let local = match std::env::var("DATABASE_URL") { Ok(_) => None, Err(_) => {
        let d = std::env::var_os("DATA_DIR").map_or_else(|| std::path::PathBuf::from(format!("{}-data", conf.app.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c.to_ascii_lowercase() } else { '-' }).collect::<String>())), |d| d.into());
        Some(engine::open(&d, saved.as_ref().map(|s| s.key.clone())))
    } };
    let mut pg: tokio_postgres::Config = match &local { Some(l) => { engine::wait(&l.config).await; l.config.clone() } None => std::env::var("DATABASE_URL").unwrap_or_default().parse().unwrap_or_else(|_| stop("DATABASE_URL is not valid")) };
    if conf.needs_key {
        let k = local.as_ref().map(|l| l.key.clone()).or_else(|| std::env::var("KAVAL_KEY").ok()).unwrap_or_else(|| stop("this app stores secrets, so KAVAL_KEY must be set to 64 hex letters (make one with: openssl rand -hex 32)"));
        let b: Vec<u8> = if k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()) { (0..32).filter_map(|i| u8::from_str_radix(&k[i * 2..i * 2 + 2], 16).ok()).collect() } else { stop("KAVAL_KEY must be 64 hex letters") };
        if b.iter().collect::<std::collections::HashSet<_>>().len() < 12 { stop("KAVAL_KEY is not random"); }
        let _ = KEY.set(XChaCha20Poly1305::new_from_slice(&b).unwrap_or_else(|_| stop("KAVAL_KEY is not valid")));
    }
    let near_db = pg.get_hostaddrs().iter().all(|a| a.is_loopback()) && pg.get_hosts().iter().all(|h| match h { Host::Tcp(h) => h == "localhost" || h == "127.0.0.1" || h == "::1", _ => true });
    pg.options(&format!("-c statement_timeout={}s", conf.timeout));
    let rec = deadpool_postgres::ManagerConfig { recycling_method: deadpool_postgres::RecyclingMethod::Fast };
    let mgr = if near_db { deadpool_postgres::Manager::from_config(pg, tokio_postgres::NoTls, rec) } else {
        // A database on another machine must use an encrypted, verified connection.
        pg.ssl_mode(SslMode::Require);
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_native_certs::load_native_certs().certs { let _ = roots.add(c); }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().unwrap_or_else(|_| stop("TLS failed")).with_root_certificates(roots).with_no_client_auth();
        deadpool_postgres::Manager::from_config(pg, tokio_postgres_rustls::MakeRustlsConnect::new(tls), rec)
    };
    let pool = deadpool_postgres::Pool::builder(mgr).max_size(16).build().unwrap_or_else(|_| stop("can't make the database pool"));
    let mut c = pool.get().await.unwrap_or_else(|e| stop(&format!("can't reach the database: {e}")));
    let key = local.as_ref().map_or_else(|| std::env::var("KAVAL_KEY").unwrap_or_default(), |l| l.key.clone());
    let why = |f: Fail| -> String { f.cause.unwrap_or(f.msg) };
    let have: Option<Vec<u8>> = c.query_opt("SELECT \"schema\" FROM \"_kv_version\"", &[]).await.ok().flatten().map(|r| r.get(0));
    if let Some(s) = saved {
        if local.is_none() { stop("restore works with the built-in database"); }
        if have.is_some() { stop("this data folder already has data. Set DATA_DIR to a new folder to restore into"); }
        if s.app != conf.app { println!("note: this backup is from an app called {}", s.app); }
        let r = engine::restore(&mut c, s).await;
        match r { Ok(n) => println!("restored {n} rows. Start the app to use them"), Err(e) => { let m = format!("nothing was restored. {}", why(e)); let l = local.as_ref().map(|l| l.data.clone()); engine::close(); if let Some(d) = l { for f in ["db", "secret", "running"] { let p = d.join(f); let _ = std::fs::remove_dir_all(&p).or_else(|_| std::fs::remove_file(&p)); } } stop(&m) } }
        return;
    }
    if word == "backup" {
        let to = std::path::Path::new(&args[1]);
        if to.exists() { stop("that file already exists"); }
        if have.is_none() { stop("there is no data yet"); }
        engine::backup(&mut c, conf.app, &key, to).await.unwrap_or_else(|e| stop(&why(e)));
        println!("saved to {}. It holds everything, including the key to encrypted fields, so keep it private", to.display());
        return;
    }
    let want = sha(conf.schema.as_bytes());
    if have.as_ref() != Some(&want) {
        if word == "user" || word.is_empty() && local.is_none() { stop("the database doesn't match this program yet, so run `setup` first"); }
        // Before changing real data, keep a copy.
        if let (Some(l), true) = (&local, have.is_some()) {
            let d = l.data.join("backups");
            let _ = std::fs::create_dir_all(&d);
            let f = d.join(format!("before-update-{}.kvb", clock().strftime("%Y-%m-%d-%H%M%S")));
            engine::backup(&mut c, conf.app, &key, &f).await.unwrap_or_else(|e| stop(&format!("couldn't back up before updating, so nothing was changed. {}", why(e))));
            eprintln!("the program changed, so the data was backed up to {} first", f.display());
        }
        setup(&c, conf, &want).await;
    }
    if word == "setup" { println!("database is ready"); return; }
    if word == "user" {
        let (email, field, value) = (args[1].to_lowercase(), args[2].as_str(), args[3].as_str());
        let Some((f, t)) = conf.user_fields.iter().find(|f| f.0 == field) else { stop(&format!("accounts have no field `{field}` that can be set here. Use one of: {}", conf.user_fields.iter().map(|f| f.0).collect::<Vec<_>>().join(", "))) };
        if !t.split(", ").any(|x| x == value) { stop(&format!("`{field}` must be one of: {t}")); }
        let n = c.execute(&format!("UPDATE {} SET \"{f}\" = $1::text::{} WHERE \"email\" = $2", conf.user_table, if *t == "true, false" { "boolean" } else { "text" }), &[&value, &email]).await.unwrap_or_else(|_| stop("that didn't work"));
        println!("{}", if n == 1 { format!("{email}: {field} is now {value}") } else { stop("there is no account with that email") });
        return;
    }
    drop(c);
    let site = std::env::var("SITE_URL").unwrap_or_default().trim_end_matches('/').to_string();
    let site = if site.is_empty() && dev { format!("http://localhost:{}", std::env::var("PORT").unwrap_or_else(|_| "8080".into())) } else { site };
    let post = conf.email_from.filter(|_| !(dev && std::env::var_os("SMTP_URL").is_none())).map(|_| {
        let near = |s: &str| ["localhost", "127.0.0.1", "[::1]"].iter().any(|h| s == *h || s.starts_with(&format!("{h}:")) || s.starts_with(&format!("{h}/")) || s.starts_with(&format!("{h}?")));
        if !(site.starts_with("https://") || site.strip_prefix("http://").map_or(false, near)) { stop("this app sends email links, so SITE_URL must be its address, like https://example.com"); }
        let u = std::env::var("SMTP_URL").unwrap_or_else(|_| stop("this app sends email, so SMTP_URL must be set, like smtps://user:password@mail.example.com"));
        if !(u.starts_with("smtps://") || u.contains("tls=required") || u.strip_prefix("smtp://").map_or(false, |s| near(s.rsplit('@').next().unwrap_or("")))) { stop("email must be sent over an encrypted connection: use smtps://, or smtp:// with ?tls=required"); }
        Post::from_url(&u).unwrap_or_else(|_| stop("SMTP_URL is not valid")).build()
    });
    let bind = std::env::var("BIND").unwrap_or_else(|_| match std::env::var("PORT") { Ok(p) if dev => format!("127.0.0.1:{p}"), Ok(p) => format!("0.0.0.0:{p}"), Err(_) => "127.0.0.1:8080".into() });
    let proxy = std::env::var("TRUSTED_PROXY").ok().map(|p| p.parse().unwrap_or_else(|_| stop("TRUSTED_PROXY must be an IP address")));
    let dummy = hash_now(&Secret(new_id().to_string())).unwrap_or_else(|_| stop("hashing failed"));
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let app = Arc::new(App { pool, conf, hits: Mutex::new(HashMap::new()), hashing: tokio::sync::Semaphore::new(cores), proxy, dummy, site, post, warned: Mutex::new(None) });
    files(conf);
    let mut r = r;
    r = account_pages(account_api(r, conf), conf);
    let none = |st: u16, m: &'static str| move |_: Method| async move { let id = new_id(); reply(st, &json!({"error": m, "request": id}), id) };
    let r = r.fallback(none(404, "Not found")).method_not_allowed_fallback(none(405, "This address doesn't accept that method")).with_state(app);
    let l = tokio::net::TcpListener::bind(&bind).await.unwrap_or_else(|e| stop(&format!("can't listen on {bind}: {e}")));
    eprintln!("{} is running on http://{}", conf.app, bind.replace("127.0.0.1", "localhost"));
    let (tell, told) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap_or_else(|_| stop("can't listen for signals"));
        // While developing, closing our input means: stop now.
        let input = async { if !dev { std::future::pending::<()>().await; } let mut b = [0u8; 64]; use tokio::io::AsyncReadExt; let mut i = tokio::io::stdin(); while i.read(&mut b).await.map_or(false, |n| n > 0) {} };
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {}, _ = input => {} }
        let _ = tell.send(true);
        // Requests in progress get a moment to finish.
        tokio::time::sleep(Duration::from_secs(if dev { 1 } else { 15 })).await;
        engine::close();
        std::process::exit(0);
    });
    let mut told = told;
    let end = async move { let _ = told.changed().await; };
    if let Err(e) = axum::serve(l, r.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(end).await { stop(&e.to_string()); }
    engine::close();
}
