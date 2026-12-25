//! The built-in database: unpacked from the app itself, private to this app, reachable only through a file socket.
use crate::{broken, sha, stop, Fail};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use futures_util::{SinkExt, TryStreamExt};
use rand::RngCore;
use serde_json::{json, Value};
use std::{fs, io::{Read, Seek, SeekFrom, Write}, os::unix::{fs::{MetadataExt, OpenOptionsExt, PermissionsExt}, process::CommandExt}, path::{Path, PathBuf}, process::{Command, Stdio}, sync::Mutex, time::Duration};
use tokio_postgres::Client;

const MARK: &[u8; 8] = b"KAVALENG";
const NOBODY: u32 = 65534;
/// What must be shut down before this program ends.
static OPEN: Mutex<Option<(PathBuf, PathBuf, bool)>> = Mutex::new(None);

fn random() -> String { let mut b = [0u8; 32]; rand::rngs::OsRng.fill_bytes(&mut b); b.iter().map(|x| format!("{x:02x}")).collect() }
fn private(p: &Path, s: &[u8]) { fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p).and_then(|mut f| { f.write_all(s)?; f.sync_all() }).unwrap_or_else(|e| stop(&format!("can't write {}: {e}", p.display()))); }
fn folder(p: &Path) { fs::create_dir_all(p).and_then(|_| fs::set_permissions(p, fs::Permissions::from_mode(0o700))).unwrap_or_else(|e| stop(&format!("can't use the folder {}: {e}", p.display()))); }
fn give(p: &Path) { let _ = std::os::unix::fs::chown(p, Some(NOBODY), Some(NOBODY)); }
fn tool(eng: &Path, name: &str, root: bool) -> Command { let mut c = Command::new(eng.join("bin").join(name)); c.env_clear().env("LC_ALL", "C").env("TZ", "UTC").current_dir("/").stdin(Stdio::null()); if root { c.uid(NOBODY).gid(NOBODY); } c }

/// Close the database properly. Safe to call more than once.
pub fn close() {
    let Ok(mut open) = OPEN.lock() else { return };
    // The lock is held until the database has closed, so nobody else ends the app before that.
    if let Some((eng, db, root)) = open.take() { let _ = tool(&eng, "pg_ctl", root).args(["stop", "-w", "-t", "30", "-m", "fast", "-s", "-D"]).arg(&db).stdout(Stdio::null()).stderr(Stdio::null()).status(); }
}

/// The engine travels at the end of the app's own file.
fn unpack(data: &Path) -> PathBuf {
    if let Some(p) = std::env::var_os("KAVAL_ENGINE") { return p.into(); }
    let bad = |e: &str| -> ! { stop(&format!("this file is damaged ({e}), please copy it again")) };
    let mut f = std::env::current_exe().and_then(fs::File::open).unwrap_or_else(|e| bad(&e.to_string()));
    let mut t = [0u8; 16];
    if f.seek(SeekFrom::End(-16)).is_err() || f.read_exact(&mut t).is_err() || &t[8..] != MARK { bad("no database inside"); }
    let n = i64::from_le_bytes([t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]]);
    if n <= 0 || f.seek(SeekFrom::End(-16 - n)).is_err() { bad("wrong size"); }
    let mut z = vec![0u8; n as usize];
    if f.read_exact(&mut z).is_err() { bad("cut short"); }
    let id: String = sha(&z).iter().take(8).map(|x| format!("{x:02x}")).collect();
    let dir = data.join(format!("engine-{id}"));
    if !dir.join("ready").exists() {
        let tmp = data.join("engine-new");
        let _ = fs::remove_dir_all(&tmp);
        if tar::Archive::new(GzDecoder::new(&z[..])).unpack(&tmp).is_err() || fs::write(tmp.join("ready"), "").is_err() { bad("can't unpack"); }
        let _ = fs::remove_dir_all(&dir);
        fs::rename(&tmp, &dir).unwrap_or_else(|e| stop(&format!("can't write to {}: {e}", data.display())));
        for old in fs::read_dir(data).into_iter().flatten().flatten().filter(|o| o.file_name().to_string_lossy().starts_with("engine-") && o.path() != dir) { let _ = fs::remove_dir_all(old.path()); }
    }
    dir
}

pub struct Local { pub config: tokio_postgres::Config, pub key: String, pub data: PathBuf, pub fresh: bool, _lock: Option<fs::File> }

/// Is any process still working on this database? Every part of the engine works from inside its folder.
#[cfg(target_os = "linux")]
fn running(db: &Path) -> bool {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter(|p| p.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit())).any(|p| fs::read_link(p.path().join("cwd")).map_or(false, |c| c == db))
}
#[cfg(not(target_os = "linux"))]
fn running(db: &Path) -> bool {
    let Some(pid) = fs::read_to_string(db.join("postmaster.pid")).ok().and_then(|s| s.lines().next().and_then(|l| l.trim().parse::<u32>().ok())) else { return false };
    Command::new("/bin/ps").args(["-o", "command=", "-p", &pid.to_string()]).output().map_or(true, |o| String::from_utf8_lossy(&o.stdout).contains(&*db.to_string_lossy()))
}

/// Open the app's data folder and start its database. If the app is already running, join it.
pub fn open(data: &Path, key: Option<String>) -> Local {
    // Only when it is new: changing it later could lock out the database that is using it.
    if !data.exists() { folder(data); }
    let data = data.canonicalize().unwrap_or_else(|e| stop(&format!("can't use the data folder: {e}")));
    let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(data.join("lock")).unwrap_or_else(|e| stop(&format!("can't write to {}: {e}", data.display())));
    let mine = lock.try_lock().is_ok();
    let secret = data.join("secret");
    let db = data.join("db");
    if !secret.exists() {
        if db.exists() { stop(&format!("{} is missing. Without it the data can't be read, so restore it or a backup", secret.display())); }
        private(&secret, json!({"key": key.clone().unwrap_or_else(random), "password": random()}).to_string().as_bytes());
    } else if key.is_some() { stop("this data folder is already in use"); }
    let s: Value = fs::read(&secret).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| stop(&format!("{} is damaged", secret.display())));
    let (key, pass) = (s["key"].as_str().unwrap_or("").to_string(), s["password"].as_str().unwrap_or("").to_string());
    let root = fs::metadata(&secret).map_or(false, |m| m.uid() == 0);
    let mut config = tokio_postgres::Config::new();
    config.user("kaval").password(&pass).dbname("postgres");
    if !mine {
        let sock = fs::read_to_string(data.join("running")).unwrap_or_else(|_| stop("another copy is starting with this data folder"));
        config.host_path(sock.trim());
        return Local { config, key, data, fresh: false, _lock: None };
    }
    let eng = unpack(&data);
    if root {
        // The engine refuses to run as the administrator, so it runs as a user without any rights.
        let _ = fs::set_permissions(&data, fs::Permissions::from_mode(0o711));
        if !tool(&eng, "postgres", true).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().map_or(false, |s| s.success()) {
            stop(&format!("as the administrator (root), the data can't be kept in {}. Run the app as a normal user, or set DATA_DIR to a folder like /var/lib/myapp", data.display()));
        }
    }
    // File sockets have a short maximum path.
    let sock = if data.as_os_str().len() < 80 { data.join("socket") } else { std::env::temp_dir().join(format!("kaval-{}", &random()[..12])) };
    folder(&sock);
    let log = data.join("database.log");
    if fs::metadata(&log).map_or(false, |m| m.len() > 10_000_000) { let _ = fs::rename(&log, data.join("database.old.log")); }
    let out = || fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&log).map(Stdio::from).unwrap_or_else(|_| Stdio::null());
    // A new database is made beside its final place, so a half made one is never used, and an existing one is never replaced.
    let fresh = !db.exists();
    if fresh {
        let last = db.clone();
        let db = data.join("db-new");
        let _ = fs::remove_dir_all(&db);
        folder(&db);
        let pw = sock.join("pw");
        private(&pw, pass.as_bytes());
        if root { for p in [&db, &sock, &pw] { give(p); } }
        let ok = tool(&eng, "initdb", root).arg("-D").arg(&db).args(["-U", "kaval", "-A", "scram-sha-256", "-E", "UTF8", "--locale=C", "--locale-provider=builtin", "--builtin-locale=C.UTF-8", "--no-instructions", "--pwfile"]).arg(&pw).stdout(out()).stderr(out()).status().map_or(false, |s| s.success());
        let _ = fs::remove_file(&pw);
        if !ok { let _ = fs::remove_dir_all(&db); stop(&format!("can't create the database. Is the disk full? See {}", log.display())); }
        fs::rename(&db, &last).unwrap_or_else(|e| stop(&format!("can't write to {}: {e}", data.display())));
    } else {
        if !db.join("PG_VERSION").exists() { stop(&format!("the data in {} is damaged. Nothing was changed. Restore a backup into a new data folder", db.display())); }
        let (have, want) = (fs::read_to_string(db.join("PG_VERSION")).unwrap_or_default(), fs::read_to_string(eng.join("major")).unwrap_or_default());
        if have.trim() != want.trim() { stop("this data was made by an older Kaval. Use the old app to run `backup`, then the new one to `restore` it into a new data folder"); }
        if root { give(&sock); }
        // Left running if the app was killed.
        if running(&db) { let _ = tool(&eng, "pg_ctl", root).args(["stop", "-w", "-t", "60", "-m", "fast", "-s", "-D"]).arg(&db).stdout(Stdio::null()).stderr(Stdio::null()).status(); }
        for _ in 0..600 { if !running(&db) { break; } std::thread::sleep(Duration::from_millis(100)); }
        if running(&db) { stop("the old database is still closing. Try again in a minute"); }
        // Nothing uses this data any more, so notes left by a crash are out of date. Their process number may belong to another program by now.
        for old in [db.join("postmaster.pid"), sock.join(".s.PGSQL.5432.lock"), sock.join(".s.PGSQL.5432")] { let _ = fs::remove_file(old); }
    }
    let mut c = tool(&eng, "postgres", root);
    c.arg("-D").arg(&db).arg("-k").arg(&sock).args(["-c", "listen_addresses=", "-c", "unix_socket_permissions=0700", "-c", "max_connections=40", "-c", "jit=off", "-c", "log_min_messages=warning", "-c", "log_min_error_statement=panic", "-c", "log_parameter_max_length_on_error=0", "-c", "log_error_verbosity=terse"]);
    c.stdout(out()).stderr(out()).process_group(0);
    let mut child = c.spawn().unwrap_or_else(|e| stop(&format!("can't start the database: {e}")));
    if let Ok(mut o) = OPEN.lock() { *o = Some((eng, db, root)); }
    std::thread::spawn(move || {
        let _ = child.wait();
        // If nobody asked it to close, end the app too, so whatever keeps it running starts both again.
        if OPEN.lock().map_or(false, |o| o.is_some()) { eprintln!("{}", json!({"event": "error", "cause": "the database stopped"})); std::process::exit(1); }
    });
    config.host_path(&sock);
    private(&data.join("running"), sock.to_string_lossy().as_bytes());
    Local { config, key, data, fresh, _lock: Some(lock) }
}

pub async fn wait(c: &tokio_postgres::Config) {
    for _ in 0..600 {
        if let Ok((client, conn)) = c.connect(tokio_postgres::NoTls).await { let t = tokio::spawn(conn); let ok = client.simple_query("SELECT 1").await.is_ok(); drop(client); let _ = t.await; if ok { return; } }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop("the database didn't start. See database.log in the data folder")
}

// ---------- backups: one compressed file that holds everything, including the key for encrypted fields ----------
type Zip = GzEncoder<fs::File>;
fn line(z: &mut Zip, v: Value) -> std::io::Result<()> { writeln!(z, "{v}") }
fn text(e: impl std::fmt::Display) -> Fail { broken(format!("backup: {e}")) }

pub async fn backup(c: &mut Client, app: &str, key: &str, to: &Path) -> Result<(), Fail> {
    // One frozen moment of the data, while people keep using the app.
    let tx = c.build_transaction().isolation_level(tokio_postgres::IsolationLevel::RepeatableRead).read_only(true).start().await?;
    tx.batch_execute("SET LOCAL statement_timeout = 0").await?;
    let schema: String = tx.query_one("SELECT \"source\" FROM \"_kv_version\"", &[]).await?.try_get(0)?;
    let part = to.with_extension("part");
    let _ = fs::remove_file(&part);
    let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part).map_err(text)?;
    let mut z = GzEncoder::new(f, Compression::fast());
    line(&mut z, json!({"kaval_backup": 1, "app": app, "key": key, "schema": schema})).map_err(text)?;
    let q = "SELECT c.relname::text, array_agg(a.attname::text ORDER BY a.attnum), array_agg(format_type(a.atttypid, a.atttypmod) ORDER BY a.attnum) FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
        WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace AND (c.relname LIKE 'kv\\_%' OR c.relname IN ('_kv_two_step', '_kv_recovery')) GROUP BY 1 ORDER BY 1";
    for r in tx.query(q, &[]).await? {
        let (t, cols, types): (String, Vec<String>, Vec<String>) = (r.try_get(0)?, r.try_get(1)?, r.try_get(2)?);
        line(&mut z, json!({"table": t, "cols": cols, "types": types})).map_err(text)?;
        let list = cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", ");
        let s = tx.copy_out(&format!("COPY \"{t}\" ({list}) TO STDOUT (FORMAT binary)")).await?;
        futures_util::pin_mut!(s);
        while let Some(b) = s.try_next().await? { z.write_all(&(b.len() as u32).to_le_bytes()).and_then(|_| z.write_all(&b)).map_err(text)?; }
        z.write_all(&0u32.to_le_bytes()).map_err(text)?;
    }
    line(&mut z, json!({"end": true})).map_err(text)?;
    z.finish().and_then(|f| f.sync_all()).map_err(text)?;
    fs::rename(&part, to).map_err(text)?;
    if let Some(d) = to.parent() { let _ = fs::File::open(if d.as_os_str().is_empty() { Path::new(".") } else { d }).and_then(|d| d.sync_all()); }
    Ok(())
}

pub struct Saved { z: GzDecoder<fs::File>, pub key: String, pub app: String, schema: String }
fn read_line(z: &mut GzDecoder<fs::File>) -> Result<Value, Fail> { let (mut b, mut x) = (vec![], [0u8]); loop { z.read_exact(&mut x).map_err(|_| text("the file is damaged or cut short"))?; if x[0] == b'\n' { break; } b.push(x[0]); if b.len() > 50_000_000 { return Err(text("not a backup")); } } serde_json::from_slice(&b).map_err(|_| text("not a backup")) }
pub fn saved(from: &Path) -> Saved {
    let mut z = GzDecoder::new(fs::File::open(from).unwrap_or_else(|e| stop(&format!("can't open {}: {e}", from.display()))));
    let h = read_line(&mut z).unwrap_or_else(|_| stop("this is not a Kaval backup"));
    if h["kaval_backup"] != 1 { stop("this is not a Kaval backup, or it was made by a newer Kaval"); }
    let g = |k: &str| h[k].as_str().unwrap_or("").to_string();
    Saved { key: g("key"), app: g("app"), schema: g("schema"), z }
}
/// All or nothing: a damaged file leaves an empty database, never half of one.
pub async fn restore(c: &mut Client, mut s: Saved) -> Result<i64, Fail> {
    let tx = c.transaction().await?;
    tx.batch_execute("SET LOCAL statement_timeout = 0").await?;
    tx.batch_execute(&s.schema).await?;
    tx.batch_execute("SET LOCAL session_replication_role = replica").await?;
    let mut n = 0;
    loop {
        let h = read_line(&mut s.z)?;
        if h["end"] == true { break; }
        let list = |k: &str| -> Vec<String> { h[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(|s| s.to_string())).collect() };
        let (t, cols, types) = (h["table"].as_str().unwrap_or("").to_string(), list("cols"), list("types"));
        if !t.chars().chain(cols.iter().flat_map(|c| c.chars())).all(|c| c.is_ascii_alphanumeric() || c == '_') || !types.iter().all(|t| t.chars().all(|c| c.is_ascii_alphanumeric() || " ()_".contains(c))) { return Err(text("not a backup")); }
        for (c, ty) in cols.iter().zip(&types) { tx.batch_execute(&format!("ALTER TABLE \"{t}\" ADD COLUMN IF NOT EXISTS \"{c}\" {ty}")).await?; }
        let sink = tx.copy_in::<_, bytes::Bytes>(&format!("COPY \"{t}\" ({}) FROM STDIN (FORMAT binary)", cols.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", "))).await?;
        futures_util::pin_mut!(sink);
        loop {
            let mut l = [0u8; 4];
            s.z.read_exact(&mut l).map_err(|_| text("the file is damaged or cut short"))?;
            let l = u32::from_le_bytes(l) as usize;
            if l == 0 { break; }
            if l > 1 << 30 { return Err(text("the file is damaged")); }
            let mut b = vec![0u8; l];
            s.z.read_exact(&mut b).map_err(|_| text("the file is damaged or cut short"))?;
            sink.send(b.into()).await?;
        }
        n += sink.finish().await? as i64;
    }
    // Reading to the very end also compares the checksum of everything before it.
    if s.z.read(&mut [0u8; 1]).map_or(true, |n| n > 0) { return Err(text("the file is damaged")); }
    tx.batch_execute("DELETE FROM \"_kv_version\"").await?;
    tx.execute("INSERT INTO \"_kv_version\" (\"schema\", \"source\") VALUES ($1, $2)", &[&sha(s.schema.as_bytes()), &s.schema]).await?;
    tx.commit().await?;
    Ok(n)
}
