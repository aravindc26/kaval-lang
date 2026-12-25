#!/bin/bash
# Changing a program that already has data. Usage: change.sh path/to/kaval postgres://.../empty_database
K=$1; export DATABASE_URL=$2; D=$(mktemp -d); export BIND=127.0.0.1:8098
H='app "c" rate 9 per minute timeout 9 seconds auth User { session 1 hour login_attempts 5 per 1 hour password_min 12 } table User { email: Email unique password: Password allow read if id is caller }'
bad=0
try() { # name, expected ok|no, text to expect, table fields
  echo "$H table Item { $4 allow read for everyone }" > $D/a.kv; $K rust $D/a.kv $D/app >/dev/null && (cd $D/app && cargo build --release --locked --quiet) || { echo "BROKEN build $1"; bad=1; return; }
  B=${CARGO_TARGET_DIR:-$D/app/target}/release/kaval-app; o=$($B setup 2>&1); r=$?; if [ $2 = ok ]; then [ $r = 0 ]; else [ $r != 0 ] && [[ "$o" == *"$3"* ]]; fi && echo "  held  $1" || { echo "BROKEN  $1: $o"; bad=1; }; }
row() { psql "$DATABASE_URL" -qAt -c "$1"; }
try "first setup" ok "" 'name: Text(1..20) n: Int(0..100)'
row "insert into \"kv_Item\"(id,name,n) values (gen_random_uuid(),'apple',50)"
try "same again changes nothing" ok "" 'name: Text(1..20) n: Int(0..100)'
try "new optional field" ok "" 'name: Text(1..20) n: Int(0..100) note: Text(1..9)?'
try "new field with a default" ok "" 'name: Text(1..20) n: Int(0..100) note: Text(1..9)? color: Text(1..9) = "it'"'"'s red" unique'
[ "$(row 'select color from "kv_Item"')" = "it's red" ] && echo "  held  old rows get the default" || { echo "BROKEN  default"; bad=1; }
try "new required field without a default is refused" no "Give it a default" 'name: Text(1..20) n: Int(0..100) must: Int(1..5)'
try "tighter limit that old rows break is refused" no "break the new limits" 'name: Text(1..20) n: Int(0..10)'
try "changed type is refused" no "changed type" 'name: Text(1..20) n: Text(1..5)'
$B 2>&1 | grep -q "run \`setup\` first" && echo "  held  won't start on a database that doesn't match" || { echo "BROKEN  started anyway"; bad=1; }
[ "$(row 'select count(*) from "kv_Item" where n=50 and name='"'apple'")" = 1 ] && echo "  held  refused changes left the data alone" || { echo "BROKEN  data"; bad=1; }
try "looser limit" ok "" 'name: Text(1..200) n: Int(0..1000)'
try "dropping a field keeps its data" ok "" 'name: Text(1..200)'
[ "$(row 'select n from "kv_Item"')" = 50 ] && row "insert into \"kv_Item\"(id,name) values (gen_random_uuid(),'pear')" && echo "  held  unused field is kept but not required" || { echo "BROKEN  drop"; bad=1; }
rm -rf $D; exit $bad
