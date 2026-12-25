#!/bin/bash
# Packs Kaval into one folder that needs nothing else: bundle/build.sh OUTPUT_FOLDER
# For people who work on Kaval itself. Needs Rust, a C compiler, bison, flex and perl.
# With BUNDLE_TARGET=x86_64-unknown-linux-musl (or aarch64) the apps it makes run on any Linux.
set -euo pipefail
cd "$(dirname "$0")/.."; ROOT=$PWD; OUT=${1:?say where to put it}; PG=18.7; PG_COMMIT=f5c41f6681c910b3f69951bf6fb97c6d74605d25
HOST=$(rustc -vV | sed -n 's/^host: //p'); T=${BUNDLE_TARGET:-$HOST}; CACHE=${BUNDLE_CACHE:-$ROOT/target/bundle}; mkdir -p "$CACHE"
rm -rf "$OUT"; mkdir -p "$OUT"/{bin,lib/{core/{bin,lib},parts,engine}}; OUT=$(cd "$OUT" && pwd); L=$OUT/lib

echo "== database engine: PostgreSQL $PG, from its official source"
if [ ! -f "$CACHE/engine-$PG/major" ]; then
  if [ ! -d "$CACHE/pgsrc" ]; then git clone -q --depth 1 --branch REL_${PG/./_} https://github.com/postgres/postgres "$CACHE/pgsrc" 2>/dev/null; fi
  [ "$(git -C "$CACHE/pgsrc" rev-parse HEAD)" = $PG_COMMIT ] || { echo "the database source is not the expected version"; exit 1; }
  # No SSL, ICU, zlib or readline: fewer parts, and nothing that needs its own security updates.
  (cd "$CACHE/pgsrc" && ./configure --prefix=/kaval-engine --without-icu --without-readline --without-zlib --disable-nls CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" && make -j"$(getconf _NPROCESSORS_ONLN)" -s && rm -rf "$CACHE/pgout" && make -s install DESTDIR="$CACHE/pgout") > "$CACHE/engine.log" 2>&1 || { tail -30 "$CACHE/engine.log"; exit 1; }
  S=$CACHE/pgout/kaval-engine; E=$CACHE/engine-$PG; rm -rf "$E"; mkdir -p "$E"/{bin,lib,share}
  cp "$S"/bin/{postgres,initdb,pg_ctl} "$E/bin/"; [ -d "$S/lib/postgresql" ] && N=/postgresql || N=; mkdir -p "$E/lib$N"
  for m in plpgsql dict_snowball; do cp "$S/lib$N/$m".* "$E/lib$N/"; done
  [[ $HOST == *darwin* ]] && cp "$S"/lib/libpq*.dylib "$E/lib/" || true
  cp -R "$S/share/." "$E/share/"; rm -rf "$E"/share/{doc,man}; strip "$E"/bin/* 2>/dev/null || true
  cp "$CACHE/pgsrc/COPYRIGHT" "$E/LICENSE"; echo ${PG%%.*} > "$E/major"
fi
cp -R "$CACHE/engine-$PG/." "$L/engine/"; tar czf "$L/engine.tar.gz" -C "$L/engine" .

echo "== kaval"
cargo build --release --locked --quiet; cp target/release/kaval "$OUT/bin/"; cp LICENSE "$OUT/"

echo "== parts that go into every app"
# Cargo says which files it made, so this doesn't depend on its folder layout.
(cd runtime && CARGO_TARGET_DIR=$CACHE/rt cargo build --release --locked --quiet --target "$T" --message-format=json) > "$CACHE/parts.json"
python3 - "$CACHE/parts.json" "$L/parts" <<'P'
import json, os, shutil, sys
for l in open(sys.argv[1]):
    m = json.loads(l)
    if m.get("reason") != "compiler-artifact" or "custom-build" in m["target"]["kind"] or m["target"]["name"] in ("syn", "quote", "proc_macro2", "unicode_ident", "cc", "version_check", "autocfg", "shlex", "find_msvc_tools", "jobserver"): continue
    for f in m["filenames"]:
        if f.endswith((".rlib", ".so", ".dylib")): shutil.copy(f, os.path.join(sys.argv[2], "libkaval_rt.rlib" if m["target"]["name"] == "kaval_rt" else os.path.basename(f)))
P

echo "== compiler core"
R=$(rustc --print sysroot); C=$L/core; mkdir -p "$C/lib/rustlib/$T/lib" "$C/lib/rustlib/$HOST/bin"
cp "$R/bin/rustc" "$C/bin/"; cp -P "$R"/lib/librustc_driver* "$C/lib/"; cp -P "$R"/lib/libLLVM* "$C/lib/" 2>/dev/null || true
cp -R "$R/lib/rustlib/$T/lib/." "$C/lib/rustlib/$T/lib/"; rm -f "$C/lib/rustlib/$T/lib"/{libstd-*.so,libstd-*.dylib,librustc-*_rt.*}
cp "$R/lib/rustlib/$HOST/bin/rust-lld" "$C/lib/rustlib/$HOST/bin/"
LLD="{H}/core/lib/rustlib/$HOST/bin/rust-lld"
echo "$T" > "$L/target"
case $T in
  *linux-musl) printf '%s\n' -C "linker=$LLD" -C linker-flavor=ld.lld -C link-self-contained=yes > "$L/args" ;;
  *linux-gnu) # only for working on Kaval: the apps then need a system at least as new as this one
    G=$(dirname "$(gcc -print-libgcc-file-name)"); mkdir "$L/sys"
    for f in Scrt1.o crti.o crtn.o libc.so.6 libm.so.6 libgcc_s.so.1; do cp -L "$(gcc -print-file-name=$f)" "$L/sys/"; done; cp "$G"/{crtbeginS.o,crtendS.o} "$(gcc -print-file-name=libc_nonshared.a)" "$L/sys/"
    (cd "$L/sys"; echo 'GROUP ( -l:libc.so.6 -l:libc_nonshared.a )' > libc.so; ln -s libm.so.6 libm.so; ln -s libgcc_s.so.1 libgcc_s.so; for x in rt pthread util dl; do printf '!<arch>\n' > lib$x.a; done)
    DL=$(ls /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1 2>/dev/null | head -1 || true)
    printf '%s\n' -C "linker=$LLD" -C linker-flavor=ld.lld -C link-self-contained=no -L "native={H}/sys" > "$L/args"
    for a in "{H}/sys/Scrt1.o" "{H}/sys/crti.o" "{H}/sys/crtbeginS.o" "{H}/sys/crtendS.o" "{H}/sys/crtn.o" -dynamic-linker "$DL"; do printf '%s\n' -C "link-arg=$a" >> "$L/args"; done ;;
esac

echo "== credits"
{ echo "Kaval includes these projects. Thank you."; echo; echo "- PostgreSQL $PG (PostgreSQL Licence, see lib/engine/LICENSE)"; echo "- $(rustc --version) and LLVM (MIT or Apache-2.0)"
  (cd runtime && cargo metadata --format-version 1 --locked 2>/dev/null) | python3 -c 'import json,sys; [print("- %s %s (%s) %s" % (p["name"], p["version"], p.get("license") or "see project", p.get("repository") or "")) for p in sorted(json.load(sys.stdin)["packages"], key=lambda p: p["name"]) if p["name"] != "kaval_rt"]'; } > "$OUT/CREDITS.md"
du -sh "$OUT" | cut -f1
