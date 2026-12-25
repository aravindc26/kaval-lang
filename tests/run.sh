#!/bin/bash
# Runs every test. Needs Rust, Python, psql and a Postgres where databases can be made.
#   tests/run.sh postgres://postgres:password@localhost:5432
# It makes and deletes databases whose names start with kvtest_.
set -u
PG=${1:?give a Postgres address, like postgres://postgres:password@localhost:5432}; cd "$(dirname "$0")/.."; W=$(mktemp -d); bad=0
export CARGO_TARGET_DIR=$W/target KAVAL_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))') BIND=127.0.0.1:8099
say() { echo; echo "== $1"; }; check() { "$@" || { bad=1; echo "FAILED: $*"; }; }
db() { psql "$PG/postgres" -qc "drop database if exists kvtest_$1" -c "create database kvtest_$1" 2>&1 | grep -v NOTICE; export DATABASE_URL=$PG/kvtest_$1; }
app() { # program, name: build it, set up a fresh database, start it
  $K rust "$1" $W/$2 && (cd $W/$2 && cargo build --release --locked --quiet) || { echo "FAILED to build $1"; exit 1; }
  db $2; $CARGO_TARGET_DIR/release/kaval-app setup >/dev/null || exit 1
  $CARGO_TARGET_DIR/release/kaval-app > $W/$2.log 2>&1 & P=$!
  for i in $(seq 50); do sleep .1; (exec 3<>/dev/tcp/127.0.0.1/8099) 2>/dev/null && return; done; echo "FAILED to start $1"; cat $W/$2.log; exit 1; }
off() { kill $P; wait $P 2>/dev/null; }
trap 'kill ${P:-0} 2>/dev/null; rm -rf $W' EXIT
say "compiler"; cargo build --locked --quiet || exit 1; K=$CARGO_TARGET_DIR/debug/kaval; check python3 tests/reject.py $K
say "every feature"; app tests/everything.kv every; check python3 tests/smoke.py; off
say "accounts and email"; export SITE_URL=http://localhost:8099 SMTP_URL=smtp://localhost:2525; app tests/mail.kv mail; check python3 tests/accounts.py $W/mail.log; off
say "changing an app that has data"; db change; check tests/change.sh $K $DATABASE_URL
say "the example app"; app examples/portal.kv portal
if python3 -c 'import playwright' 2>/dev/null; then check python3 tests/browser.py $W; else echo "skipped the browser test: Playwright is not installed"; fi
check python3 tests/pages.py $W/portal/src/main.rs; check python3 tests/attack.py $W/portal.log; off
say "random broken programs"; check python3 tests/fuzz.py $K ${FUZZ:-3000} $W/fuzz 10
for d in every mail change portal; do psql "$PG/postgres" -qc "drop database if exists kvtest_$d" 2>/dev/null; done
echo; [ $bad = 0 ] && echo "ALL TESTS PASSED" || echo "SOMETHING FAILED"; exit $bad
