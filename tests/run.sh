#!/bin/bash
# Runs every test on the finished install, the way people use it.
#   bundle/build.sh /tmp/kv && tests/run.sh /tmp/kv [postgres://postgres:password@localhost:5432]
# Apps keep their data in their own built-in database. The Postgres address is only for the test
# of apps that use an outside database; it makes and deletes one called kvtest_change.
set -u
HOMEDIR=$(cd "${1:?give the folder made by bundle/build.sh}" && pwd); PG=${2:-}; cd "$(dirname "$0")/.."; W=$(mktemp -d); chmod 755 $W; bad=0
K=$HOMEDIR/bin/kaval; export BIND=127.0.0.1:8099; export DATA_DIR
say() { echo; echo "== $1"; }; check() { "$@" || { bad=1; echo "FAILED: $*"; }; }
app() { # program, name: build it, start it with an empty data folder
  $K build "$1" -o $W/$2 --keep $W/$2.src >/dev/null || { echo "FAILED to build $1"; exit 1; }
  DATA_DIR=$W/$2.data; $W/$2 > $W/$2.log 2>&1 & P=$!
  for i in $(seq 100); do sleep .1; (exec 3<>/dev/tcp/127.0.0.1/8099) 2>/dev/null && return; done; echo "FAILED to start $1"; cat $W/$2.log; exit 1; }
off() { kill $P; wait $P 2>/dev/null; }
trap 'kill ${P:-0} 2>/dev/null; wait 2>/dev/null; rm -rf "${W:?}"' EXIT
say "programs that must be refused"; check python3 tests/reject.py $K
say "promises"; check python3 tests/promise.py $K
say "every feature"; app tests/everything.kv every; check python3 tests/smoke.py; off
say "accounts and email"; export SITE_URL=http://localhost:8099 SMTP_URL=smtp://localhost:2525; app tests/mail.kv mail; check python3 tests/accounts.py $W/mail.log; off; unset SITE_URL SMTP_URL
if [ -n "$PG" ]; then say "changing an app that has data"; psql "$PG/postgres" -qc "drop database if exists kvtest_change" -c "create database kvtest_change" 2>&1 | grep -v NOTICE; check tests/change.sh $K $PG/kvtest_change; psql "$PG/postgres" -qc "drop database if exists kvtest_change"; fi
say "crashes, backups and updates"; check python3 tests/data.py $K
if python3 -c 'import playwright' 2>/dev/null; then B=1; else B=; echo "SKIPPED the browser tests: Playwright is not installed"; bad=1; fi
say "components"; app tests/live.kv live; [ -n "$B" ] && check python3 tests/live.py http://localhost:8099; off
say "the example app"; app examples/portal.kv portal; [ -n "$B" ] && check python3 tests/browser.py $W
# These two also look inside the app's own database.
export TEST_DB="host=$(cat $DATA_DIR/running) user=kaval dbname=postgres password=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["password"])' $DATA_DIR/secret)"
check python3 tests/pages.py $W/portal.src/main.rs; check python3 tests/attack.py $W/portal.log; off
say "random broken programs"; check python3 tests/fuzz.py $K ${FUZZ:-3000} 10
echo; [ $bad = 0 ] && echo "ALL TESTS PASSED" || echo "SOMETHING FAILED"; exit $bad
