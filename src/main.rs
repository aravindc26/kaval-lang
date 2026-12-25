#![forbid(unsafe_code)]
mod ast;
mod check;
mod css;
mod parse;
mod prove;
mod tools;
mod ui;
use ast::*;
use std::{fs, path::{Path, PathBuf}, process::exit};

const HELP: &str = "Kaval, the secure language for web apps

  kaval new NAME              start a new app
  kaval run [app.kv]          run it here, and update it as you edit
  kaval check [app.kv]        find problems (--json for tools)
  kaval audit [app.kv]        list who can do what
  kaval build [app.kv]        make one file you can put on a server
  kaval user EMAIL FIELD VALUE   change an account while developing, like: kaval user me@x.com role admin
  kaval version";

pub fn stop(m: &str) -> ! { eprintln!("{m}"); exit(1) }

fn report(file: &str, src: &str, d: &[Diag], json: bool) {
    if json {
        let q = |s: &str| format!("\"{}\"", s.chars().map(|c| match c { '"' => "\\\"".into(), '\\' => "\\\\".into(), '\n' => "\\n".into(), c if (c as u32) < 32 => format!("\\u{:04x}", c as u32), c => c.to_string() }).collect::<String>());
        let v: Vec<String> = d.iter().map(|d| format!("{{\"code\":{},\"owasp\":{},\"line\":{},\"col\":{},\"problem\":{},\"fix\":{}}}", q(d.code), q(d.owasp), d.pos.line, d.pos.col, q(&d.msg), q(&d.help))).collect();
        println!("[{}]", v.join(","));
        return;
    }
    for d in d {
        let tag = if d.owasp.is_empty() { String::new() } else { format!("  [{}]", d.owasp) };
        eprintln!("error {}: {}{tag}\n  --> {file}:{}:{}", d.code, d.msg, d.pos.line, d.pos.col);
        if let Some(l) = src.lines().nth(d.pos.line - 1) { eprintln!("   | {l}\n   | {}^", " ".repeat(d.pos.col - 1)); }
        if !d.help.is_empty() { eprintln!("   = fix: {}", d.help); }
        eprintln!();
    }
    eprintln!("{} problem(s). Nothing was built.", d.len());
}

/// Everything that is known about a program once it passes. `None` means the problems were already shown.
pub struct Good { pub name: String, pub out: check::Out }
pub fn load(file: &str, json: bool) -> Result<(check::C, check::Out), ()> {
    let src = fs::read_to_string(file).unwrap_or_else(|e| stop(&format!("can't read {file}: {e}")));
    let prog = parse::parse(&src).map_err(|d| report(file, &src, &[d], json))?;
    let mut c = check::C::new(prog);
    match c.run_all() { Some(o) => Ok((c, o)), None => { c.diags.sort_by_key(|d| d.pos); report(file, &src, &c.diags, json); Err(()) } }
}
pub fn good(file: &str) -> Result<Good, ()> { load(file, false).map(|(c, out)| Good { name: file_name(c.program().name.as_deref().unwrap_or("app")), out }) }
fn file_name(s: &str) -> String { let n: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c.to_ascii_lowercase() } else { '-' }).collect(); let n = n.trim_matches('-').to_string(); if n.is_empty() { "app".into() } else { n } }

fn audit(c: &check::C) {
    let p = c.program();
    println!("The compiler checks that rules exist and are enforced.\nIt can't know if they say what you meant. Read these lines:\n");
    for t in &p.tables {
        println!("{}{}", t.name, if c.gates.contains(&t.name) { "   <-- rows here give people access to other tables" } else { "" });
        if t.allows.is_empty() { println!("  (closed: nobody can touch it)"); }
        for a in &t.allows { println!("  {} {}", match a.who { Who::Public => "EVERYONE ", Who::SignedIn => "ANY LOGIN", Who::Rule => "         " }, a.src); }
        for (i, x) in t.promises.iter().enumerate() {
            let at = c.kept.get(&(t.name.clone(), i)).map_or(String::from("nothing changes these rows in a way that matters"), |v| format!("checked in {}", v.iter().cloned().collect::<Vec<_>>().join(", ")));
            println!("  PROMISE   {}   <-- always true, {at}", x.src);
        }
        println!();
    }
    println!("Pages and endpoints that need no login:");
    if p.auth.as_ref().map_or(false, |a| a.signup.is_some()) { println!("  post /auth/signup (built in)"); }
    println!("  post /auth/login (built in)");
    for r in p.routes.iter().filter(|r| r.public) { println!("  {} {}", r.method, r.path); }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let flag = |n: &str| a.iter().any(|x| x == n);
    let value = |n: &str| a.iter().position(|x| x == n).map(|i| a.get(i + 1).cloned().unwrap_or_else(|| stop(&format!("{n} needs a value"))));
    let mut skip = false;
    let pos: Vec<&String> = a.iter().filter(|x| { if skip { skip = false; return false; } if ["--port", "--keep", "-o"].contains(&x.as_str()) { skip = true; return false; } !x.starts_with("--") }).collect();
    let file = || -> String { pos.get(1).map(|s| s.to_string()).unwrap_or_else(|| if Path::new("app.kv").exists() { "app.kv".into() } else { stop("there is no app.kv in this folder. Say which file, or start one with `kaval new NAME`") }) };
    match pos.first().map(|s| s.as_str()) {
        Some("new") => tools::new(pos.get(1).unwrap_or_else(|| stop("give it a name, like `kaval new notes`"))),
        Some("check") => match load(&file(), flag("--json")) { Ok(_) => if flag("--json") { println!("[]") } else { println!("ok: no problems found in {}", file()) }, Err(()) => exit(1) },
        Some("audit") => match load(&file(), false) { Ok((c, _)) => audit(&c), Err(()) => exit(1) },
        Some("run") => tools::run(Path::new(&file()), value("--port").map_or(8080, |p| p.parse().unwrap_or_else(|_| stop("--port must be a number")))),
        Some("build") => {
            let f = file();
            let Ok(g) = good(&f) else { exit(1) };
            let to = value("-o").map_or_else(|| PathBuf::from(&g.name), PathBuf::from);
            if to.is_dir() { stop(&format!("{} is a folder. Pick another name with -o", to.display())); }
            tools::compile(&g, &to, !flag("--quick"), true, value("--keep").map(PathBuf::from).as_deref()).unwrap_or_else(|e| stop(&e));
            println!("built {}", to.display());
        }
        Some("user") => tools::user(&a[1..]),
        Some("version") => println!("kaval {}", env!("CARGO_PKG_VERSION")),
        _ if flag("--version") => println!("kaval {}", env!("CARGO_PKG_VERSION")),
        Some("help") | None => println!("{HELP}"),
        Some(x) => { eprintln!("there is no command `{x}`\n\n{HELP}"); exit(2) }
    }
}
