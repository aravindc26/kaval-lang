//! Styles use normal CSS names, but only the parts that can't load anything, run anything or hide a second rule.
use crate::ast::*;
use std::collections::BTreeSet;
use std::fmt::Write;

const PROPS: &str = " accent-color align-content align-items align-self animation animation-delay animation-direction animation-duration animation-fill-mode animation-iteration-count animation-name animation-play-state animation-timing-function appearance aspect-ratio backdrop-filter backface-visibility background background-attachment background-clip background-color background-image background-origin background-position background-repeat background-size block-size border border-block border-block-end border-block-start border-bottom border-bottom-color border-bottom-left-radius border-bottom-right-radius border-bottom-style border-bottom-width border-collapse border-color border-inline border-inline-end border-inline-start border-left border-left-color border-left-style border-left-width border-radius border-right border-right-color border-right-style border-right-width border-spacing border-style border-top border-top-color border-top-left-radius border-top-right-radius border-top-style border-top-width border-width bottom box-shadow box-sizing break-after break-before break-inside caret-color clear clip-path color color-scheme column-count column-gap column-rule column-width columns container-type cursor direction display filter flex flex-basis flex-direction flex-flow flex-grow flex-shrink flex-wrap float font font-family font-feature-settings font-size font-stretch font-style font-variant font-variant-numeric font-weight gap grid grid-area grid-auto-columns grid-auto-flow grid-auto-rows grid-column grid-column-end grid-column-start grid-row grid-row-end grid-row-start grid-template grid-template-areas grid-template-columns grid-template-rows height hyphens inline-size inset inset-block inset-inline isolation justify-content justify-items justify-self left letter-spacing line-clamp line-height list-style list-style-position list-style-type margin margin-block margin-block-end margin-block-start margin-bottom margin-inline margin-inline-end margin-inline-start margin-left margin-right margin-top max-block-size max-height max-inline-size max-width min-block-size min-height min-inline-size min-width mix-blend-mode object-fit object-position opacity order outline outline-color outline-offset outline-style outline-width overflow overflow-wrap overflow-x overflow-y overscroll-behavior padding padding-block padding-block-end padding-block-start padding-bottom padding-inline padding-inline-end padding-inline-start padding-left padding-right padding-top perspective place-content place-items place-self pointer-events position resize right rotate row-gap scale scroll-behavior scroll-margin scroll-padding scroll-snap-align scroll-snap-type scrollbar-color scrollbar-gutter scrollbar-width tab-size table-layout text-align text-decoration text-decoration-color text-decoration-line text-decoration-style text-decoration-thickness text-indent text-overflow text-shadow text-transform text-underline-offset text-wrap top touch-action transform transform-origin transform-style transition transition-delay transition-duration transition-property transition-timing-function translate user-select vertical-align visibility white-space width word-break word-spacing writing-mode z-index zoom ";
const FUNCS: &str = " rgb rgba hsl hsla hwb lab lch oklab oklch color-mix light-dark calc min max clamp minmax repeat fit-content linear-gradient radial-gradient conic-gradient repeating-linear-gradient repeating-radial-gradient cubic-bezier steps linear translate translatex translatey translate3d scale scalex scaley rotate rotatex rotatey rotatez skew skewx skewy matrix perspective blur brightness contrast drop-shadow grayscale hue-rotate invert opacity saturate sepia inset circle ellipse polygon ";
const WHEN: &[(&str, &str, &str)] = &[("hover", ":hover", ""), ("focus", ":focus-visible", ""), ("press", ":active", ""), ("disabled", ":is(:disabled, [aria-disabled=true])", ""), ("first", ":first-child", ""), ("last", ":last-child", ""), ("even", ":nth-child(even)", ""),
    ("phone", "", "@media (max-width: 40rem)"), ("wide", "", "@media (min-width: 64rem)"), ("dark", "", "@media (prefers-color-scheme: dark)"), ("print", "", "@media print"), ("less motion", "", "@media (prefers-reduced-motion: reduce)")];
/// Styles with these names change every element of that kind.
pub const ALL: &[(&str, &str)] = &[("Page", "body"), ("Header", "header"), ("Brand", ".brand"), ("Main", "main"), ("Title", "h1"), ("Heading", "h2"), ("Text", "p"), ("Link", "a"), ("Card", ".card"), ("Row", ".row"), ("Button", "button"), ("Input", "input:not([type=checkbox]):not([type=hidden]), select, textarea"), ("Label", "label"), ("Form", "form"), ("Note", ".note")];

type Bad = (usize, &'static str, String, String);
fn bad(line: usize, m: impl Into<String>, h: impl Into<String>) -> Bad { (line, "K802", m.into(), h.into()) }

fn value(line: usize, prop: &str, v: &str, motions: &BTreeSet<String>) -> Result<String, Bad> {
    if v.is_empty() || v.len() > 600 { return Err(bad(line, format!("`{prop}` needs a value"), "")); }
    if let Some(c) = v.chars().find(|c| !(c.is_ascii_alphanumeric() || " #%.,()+*/-\"_".contains(*c))) {
        return Err(bad(line, format!("`{c}` is not allowed in a style"), if c == ';' || c == ':' { "write one setting per line" } else { "" }));
    }
    if v.matches('"').count() % 2 != 0 { return Err(bad(line, "this text is never closed", "add a closing \"")); }
    if v.contains("/*") || v.contains("*/") { return Err(bad(line, "comments start with // here", "")); }
    let (mut depth, mut word, mut quoted, mut out) = (0i32, String::new(), false, String::new());
    let end = |w: &mut String, out: &mut String| { if !w.is_empty() { if prop.starts_with("animation") && motions.contains(w) { out.push_str("m_"); } out.push_str(w); w.clear(); } };
    for c in v.chars() {
        if c == '"' { quoted = !quoted; }
        if !quoted && (c.is_ascii_alphanumeric() || c == '-' || c == '_') && c != '"' { word.push(c); continue; }
        if c == '(' && !quoted {
            depth += 1;
            if !word.is_empty() && !FUNCS.contains(&format!(" {} ", word.to_lowercase())) {
                let l = word.to_lowercase();
                return Err(bad(line, format!("`{word}(...)` can't be used in a style"), if l == "url" || l.contains("image") || l == "src" { "styles can't load files, because that can send data to other sites" } else { "" }));
            }
        }
        if c == ')' && !quoted { depth -= 1; if depth < 0 { return Err(bad(line, "there is a ) too many", "")); } }
        end(&mut word, &mut out);
        out.push(c);
    }
    end(&mut word, &mut out);
    if depth != 0 { return Err(bad(line, "a ( is never closed", "")); }
    Ok(out)
}
fn setting(line: usize, l: &str, motions: &BTreeSet<String>) -> Result<String, Bad> {
    let Some((p, v)) = l.split_once(':') else { return Err(bad(line, format!("`{l}` is not a setting"), "write `name: value`, like `color: white`")) };
    let p = match p.trim() { "radius" => "border-radius", "shadow" => "box-shadow", p => p };
    if !PROPS.contains(&format!(" {p} ")) || p.contains(' ') { return Err(bad(line, format!("`{p}` is not a style setting Kaval knows"), "use the normal CSS name, like `font-size`")); }
    Ok(format!("{p}: {};", value(line, p, v.trim().trim_end_matches(';').trim(), motions)?))
}
/// Splits into (line number, text). `{` and `}` always stand alone.
fn lines(raw: &str) -> Vec<(usize, String)> {
    let mut v = vec![];
    for (i, l) in raw.lines().enumerate() {
        let l = l.split("//").next().unwrap_or("");
        let mut cur = String::new();
        for c in l.chars() { if c == '{' || c == '}' { v.push((i, cur.trim().to_string())); v.push((i, c.to_string())); cur.clear(); } else if c == ';' { v.push((i, cur.trim().to_string())); cur.clear(); } else { cur.push(c); } }
        v.push((i, cur.trim().to_string()));
    }
    v.retain(|l| !l.1.is_empty());
    v
}
pub fn build(styles: &[Style], diags: &mut Vec<Diag>) -> String {
    let motions: BTreeSet<String> = styles.iter().filter(|s| s.motion).map(|s| s.name.clone()).collect();
    let mut out = String::new();
    for s in styles {
        let mut say = |b: Bad| diags.push(Diag { code: b.1, owasp: "A05 Injection", pos: Pos { line: s.pos.line + b.0, col: if b.0 == 0 { s.pos.col } else { 1 } }, msg: b.2, help: b.3 });
        let base = ALL.iter().find(|a| a.0 == s.name).map_or(format!(".s_{}", s.name), |a| a.1.to_string());
        let (ls, mut i, mut own, mut rest) = (lines(&s.raw), 0, String::new(), String::new());
        while i < ls.len() {
            let (n, l) = (ls[i].0, ls[i].1.as_str());
            if ls.get(i + 1).map_or(false, |x| x.1 == "{") {
                let mut inner = String::new();
                i += 2;
                while i < ls.len() && ls[i].1 != "}" {
                    if ls[i].1 == "{" || ls.get(i + 1).map_or(false, |x| x.1 == "{") { say(bad(ls[i].0, "this is nested too deeply", "")); return out; }
                    match setting(ls[i].0, &ls[i].1, &motions) { Ok(x) => inner += &x, Err(b) => say(b) }
                    i += 1;
                }
                i += 1;
                if s.motion {
                    let ok = l == "from" || l == "to" || l.strip_suffix('%').map_or(false, |p| p.parse::<u8>().map_or(false, |p| p <= 100));
                    if !ok { say(bad(n, format!("`{l}` is not a step"), "use `from`, `to` or a percentage like `50%`")); }
                    let _ = write!(own, "{l} {{ {inner} }} ");
                } else if let Some(w) = l.strip_prefix("on ").and_then(|w| WHEN.iter().find(|x| x.0 == w.trim())) {
                    let sel = base.split(", ").map(|b| format!("{b}{}", w.1)).collect::<Vec<_>>().join(", ");
                    let _ = if w.2.is_empty() { writeln!(rest, "{sel} {{ {inner} }}") } else { writeln!(rest, "{} {{ {sel} {{ {inner} }} }}", w.2) };
                } else { say(bad(n, format!("`{l}` is not something a style can react to"), format!("use one of: {}", WHEN.iter().map(|w| format!("on {}", w.0)).collect::<Vec<_>>().join(", ")))); }
                continue;
            }
            if s.motion { say(bad(n, "an animation is made of steps", "like `from { opacity: 0 }` and `to { opacity: 1 }`")); }
            match setting(n, l, &motions) { Ok(x) => own += &x, Err(b) => say(b) }
            i += 1;
        }
        let _ = if s.motion { writeln!(out, "@keyframes m_{} {{ {own} }}", s.name) } else { write!(out, "{base} {{ {own} }}\n{rest}") };
    }
    out
}
