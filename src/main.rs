#![forbid(unsafe_code)]
mod ast;
mod check;
mod parse;
use ast::*;
use std::{fs, path::Path, process::{exit, Command}};

const RT: &str = include_str!("../runtime/src/rt.rs");
const CSS: &str = include_str!("../runtime/src/style.css");
const TOML: &str = include_str!("../runtime/Cargo.toml.in");
const LOCK: &str = include_str!("../runtime/Cargo.lock.in");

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

fn audit(c: &check::C) {
    let p = c.program();
    println!("The compiler checks that rules exist and are enforced.\nIt can't know if they say what you meant. Read these lines:\n");
    for t in &p.tables {
        println!("{}{}", t.name, if c.gates.contains(&t.name) { "   <-- rows here give people access to other tables" } else { "" });
        if t.allows.is_empty() { println!("  (closed: nobody can touch it)"); }
        for a in &t.allows { println!("  {} {}", match a.who { Who::Public => "EVERYONE ", Who::SignedIn => "ANY LOGIN", Who::Rule => "         " }, a.src); }
        println!();
    }
    println!("Pages and endpoints that need no login:");
    if p.auth.as_ref().map_or(false, |a| a.signup.is_some()) { println!("  post /auth/signup (built in)"); }
    println!("  post /auth/login (built in)");
    for r in p.routes.iter().filter(|r| r.public) { println!("  {} {}", r.method, r.path); }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let json = a.iter().any(|x| x == "--json");
    let pos: Vec<&String> = a.iter().filter(|x| !x.starts_with("--")).collect();
    if pos.len() < 2 || !["check", "audit", "rust", "build"].contains(&pos[0].as_str()) {
        eprintln!("kaval check app.kv [--json]     find problems\nkaval audit app.kv              list who can do what\nkaval rust  app.kv out_folder   write the Rust project\nkaval build app.kv out_folder   write it and compile it");
        exit(2);
    }
    let (cmd, file) = (pos[0].as_str(), pos[1].as_str());
    let src = fs::read_to_string(file).unwrap_or_else(|e| { eprintln!("can't read {file}: {e}"); exit(2) });
    let prog = parse::parse(&src).unwrap_or_else(|d| { report(file, &src, &[d], json); exit(1) });
    let mut c = check::C::new(prog);
    let Some(out) = c.run_all() else { c.diags.sort_by_key(|d| d.pos); report(file, &src, &c.diags, json); exit(1) };
    match cmd {
        "check" => if json { println!("[]") } else { println!("ok: no problems found in {file}") },
        "audit" => audit(&c),
        _ => {
            let Some(dir) = pos.get(2) else { eprintln!("say which folder to write to"); exit(2) };
            let dir = Path::new(dir.as_str());
            let w = |p: &str, s: &str| fs::write(dir.join(p), s).unwrap_or_else(|e| { eprintln!("can't write {p}: {e}"); exit(2) });
            fs::create_dir_all(dir.join("src")).unwrap_or_else(|e| { eprintln!("can't create folder: {e}"); exit(2) });
            w("Cargo.toml", TOML); w("Cargo.lock", LOCK); w("schema.sql", &out.schema); w("src/rt.rs", RT); w("src/style.css", CSS); w("src/main.rs", &out.main);
            if cmd == "build" {
                let ok = Command::new("cargo").args(["build", "--release", "--locked"]).current_dir(dir).status().map(|s| s.success()).unwrap_or(false);
                if !ok { eprintln!("the Rust build failed"); exit(1); }
                println!("built {}", dir.join("target/release/kaval-app").display());
            }
        }
    }
}
