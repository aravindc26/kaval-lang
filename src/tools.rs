//! Turning a checked program into an app, using only what was installed with Kaval.
use crate::{good, stop, Good};
use std::{env, ffi::OsString, fs, io::Write, path::{Path, PathBuf}, process::{Child, Command, Stdio}, thread::sleep, time::{Duration, SystemTime}};

/// The folder that came with this command: ../lib/kaval next to where it is installed.
fn home() -> PathBuf {
    let h = env::var_os("KAVAL_HOME").map(PathBuf::from).or_else(|| Some(env::current_exe().ok()?.canonicalize().ok()?.parent()?.parent()?.join("lib")));
    match h { Some(h) if h.join("target").exists() => h, _ => stop("this copy of Kaval is not complete. Please install it again") }
}
fn scratch() -> PathBuf {
    // A fresh private folder, so nobody else on this computer can swap files while we work.
    use std::os::unix::fs::DirBuilderExt;
    for i in 0..100u32 {
        let d = env::temp_dir().join(format!("kaval-{}-{}-{i}", std::process::id(), SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos())));
        if fs::DirBuilder::new().mode(0o700).create(&d).is_ok() { return d; }
    }
    stop("can't make a temporary folder")
}

pub fn compile(g: &Good, to: &Path, best: bool, whole: bool, keep: Option<&Path>) -> Result<(), String> {
    let (h, d) = (home(), scratch());
    let r = (|| -> Result<(), String> {
        let io = |e: std::io::Error| format!("can't write files: {e}");
        fs::write(d.join("main.rs"), &g.out.main).map_err(io)?;
        fs::write(d.join("schema.sql"), &g.out.schema).map_err(io)?;
        if let Some(k) = keep { fs::create_dir_all(k).map_err(io)?; fs::write(k.join("main.rs"), &g.out.main).map_err(io)?; }
        let target = fs::read_to_string(h.join("target")).map_err(io)?;
        let args = fs::read_to_string(h.join("args")).map_err(io)?;
        let place = |s: &str| s.replace("{H}", &h.to_string_lossy());
        let app = d.join("app");
        let mut c = Command::new(h.join("core/bin/rustc"));
        // Nothing from the user's own setup may change the result.
        c.env_clear().env("TMPDIR", &d).current_dir(&d).args(["--edition", "2021", "--crate-name", "app", "--target", target.trim(), "-C", "overflow-checks=on", "-C", "debuginfo=0", "-C", "strip=symbols", "--cap-lints", "allow"]);
        c.args(["-C", if best { "opt-level=2" } else { "opt-level=0" }]).arg("main.rs").arg("-o").arg(&app);
        c.arg("--extern").arg(format!("kaval_rt={}", h.join("parts/libkaval_rt.rlib").display())).arg("-L").arg(format!("dependency={}", h.join("parts").display()));
        for a in args.lines().filter(|l| !l.is_empty()) { c.arg(place(a)); }
        let o = c.stdin(Stdio::null()).output().map_err(|e| format!("this copy of Kaval is not complete ({e}). Please install it again"))?;
        if !o.status.success() {
            let log = env::current_dir().unwrap_or_default().join("kaval-problem.log");
            let _ = fs::write(&log, [&o.stderr[..], b"\n\n", g.out.main.as_bytes()].concat());
            return Err(format!("Kaval made a mistake with this program. Your code passed all checks, so this is our bug, not yours.\nPlease report it with this file: {}", log.display()));
        }
        let mut b = fs::read(&app).map_err(io)?;
        if whole { let z = fs::read(h.join("engine.tar.gz")).map_err(io)?; b.extend(&z); b.extend((z.len() as i64).to_le_bytes()); b.extend(b"KAVALENG"); }
        // Written beside the old one and swapped in, so a running app is never half replaced.
        let part = to.with_extension("part");
        let mut f = fs::File::create(&part).map_err(io)?;
        f.write_all(&b).and_then(|_| f.sync_all()).map_err(io)?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&part, fs::Permissions::from_mode(0o755)).map_err(io)?;
        fs::rename(&part, to).map_err(io)
    })();
    let _ = fs::remove_dir_all(&d);
    r
}

fn start(app: &Path, dir: &Path, port: u16) -> Child {
    Command::new(app).env_remove("DATABASE_URL").env("KAVAL_DEV", "1").env("KAVAL_ENGINE", home().join("engine")).env("DATA_DIR", dir.join("data")).env("PORT", port.to_string()).stdin(Stdio::piped()).spawn().unwrap_or_else(|e| stop(&format!("can't start the app: {e}")))
}
/// Closing its input asks the app to finish properly.
fn finish(c: &mut Child) { drop(c.stdin.take()); let _ = c.wait(); }
fn work(file: &Path) -> PathBuf {
    let d = file.canonicalize().ok().and_then(|f| f.parent().map(|p| p.join(".kaval"))).unwrap_or_else(|| stop("can't find that file"));
    fs::create_dir_all(&d).unwrap_or_else(|e| stop(&format!("can't write here: {e}")));
    let _ = fs::write(d.join(".gitignore"), "*\n");
    d
}
pub fn run(file: &Path, port: u16) {
    let (dir, name) = (work(file), file.to_string_lossy().into_owned());
    let app = dir.join("app");
    let stamp = || fs::metadata(file).and_then(|m| m.modified()).ok();
    let mut child: Option<Child> = None;
    loop {
        let seen = stamp();
        if let Ok(g) = good(&name) {
            match compile(&g, &app, false, false, None) {
                Ok(()) => { if let Some(c) = child.as_mut() { finish(c); } child = Some(start(&app, &dir, port)); }
                Err(e) => eprintln!("{e}"),
            }
        } else if child.is_some() { eprintln!("The last working version is still running."); }
        loop {
            sleep(Duration::from_millis(300));
            if let Some(c) = child.as_mut() { if let Ok(Some(_)) = c.try_wait() { child = None; eprintln!("The app has stopped. Save {name} to try again, or press Ctrl+C."); } }
            let now = stamp();
            if now.is_some() && now != seen { sleep(Duration::from_millis(100)); eprintln!("\n{name} changed"); break; }
        }
    }
}
pub fn user(args: &[String]) {
    let dir = env::current_dir().unwrap_or_default().join(".kaval");
    if !dir.join("app").exists() { stop("run the app here first, with `kaval run`"); }
    let a: Vec<OsString> = std::iter::once("user".into()).chain(args.iter().map(|s| s.into())).collect();
    let s = Command::new(dir.join("app")).args(a).env_remove("DATABASE_URL").env("KAVAL_ENGINE", home().join("engine")).env("DATA_DIR", dir.join("data")).status();
    std::process::exit(s.ok().and_then(|s| s.code()).unwrap_or(1));
}

const STARTER: &str = include_str!("starter.kv");
pub fn new(name: &str) {
    let ok = name.len() <= 40 && name.starts_with(|c: char| c.is_ascii_lowercase()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ok { stop("use small letters, digits and -, like `my-notes`"); }
    let d = Path::new(name);
    if d.exists() { stop(&format!("{name} already exists")); }
    let w = |f: &str, s: &str| fs::write(d.join(f), s).unwrap_or_else(|e| stop(&format!("can't write here: {e}")));
    fs::create_dir(d).unwrap_or_else(|e| stop(&format!("can't write here: {e}")));
    w("app.kv", &STARTER.replace("{NAME}", name));
    w(".gitignore", &format!(".kaval/\n/{name}\n/{name}-data/\n"));
    println!("made {name}/app.kv\n\n  cd {name}\n  kaval run\n\nthen open http://localhost:8080");
}
