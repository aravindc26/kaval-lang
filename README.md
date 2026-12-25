<img src="logo/kaval-logo.svg" alt="Kaval" width="280">

# Kaval (working name)

A small typed language for web apps: database, backend and pages in one file. It compiles to Rust.
If a listed security check is missing, the program does not compile.

**Status: v0.2, a prototype.** Tested, but not proven and not reviewed by an outside security expert. Don't put real customer data in it yet.

## What it looks like

```
table Invoice {
  owner: User = caller
  title: Text(1..120)
  price: Money(1..10_000_000)

  allow read if owner is caller
  allow create if owner is caller
  allow update(title) if owner is caller
}

get /invoices/:id (id: Id<Invoice>) -> Invoice {
  return find Invoice(id) else fail 404
}
```

The endpoint has no permission check, and doesn't need one. The rule on the table is added to every search and every change.

Pages work the same way. This list only shows invoices the visitor is allowed to see:

```
page / {
  title "Invoices"
  for invoice in all Invoice limit 50 {
    card { link invoice.title to /invoice/:id (id: invoice.id) }
  } empty { text "No invoices yet." }

  form post /invoices {
    title as "What is it for?"
  } button "Create invoice"
}
```

The form builds itself from the endpoint: the right boxes, limits and labels. If the endpoint changes and the form no longer fits, it does not compile.

## Try it

You need Rust and Postgres.

```
cargo build --release
./target/release/kaval check examples/portal.kv          # find problems
./target/release/kaval audit examples/portal.kv          # who can do what
./target/release/kaval build examples/portal.kv my-app   # make the program

export DATABASE_URL=postgres://user@localhost/portal
export KAVAL_KEY=$(openssl rand -hex 32)                 # keep this safe
./my-app/target/release/kaval-app setup                  # make the tables
./my-app/target/release/kaval-app                        # open http://localhost:8080
```

`check --json` prints errors in a form an AI tool can read and fix.

When you change a program, run `setup` again. It adds new tables and fields, applies new limits, and keeps your data. If a change would lose or break existing rows, it says why and changes nothing.

If you use `email_from`, also set `SITE_URL` (like `https://example.com`) and `SMTP_URL` (like `smtps://user:password@mail.example.com`).

Other settings: `BIND` (address to listen on) and `TRUSTED_PROXY` (your proxy's IP). The app speaks plain HTTP, so put an HTTPS proxy in front of it. The proxy must set `X-Forwarded-For`, and `TRUSTED_PROXY` must be set, or all visitors share one request limit.

There is no admin at first. Set one directly in the database:
`update "kv_User" set role = 'admin' where email = '...'`

## The language

| Part | Example |
|---|---|
| Types | `Int(1..10)` `Money(0..500)` `Text(1..80)` `Email` `Bool` `DateTime` `Date` `Id<Invoice>` `Secret<Text(4..20)>` |
| May be missing | `Text(1..80)?` |
| Choices | `enum Status { draft, sent }`, used as `Status.draft` |
| Custom reply | `shape Summary { count: Int }` |
| Compare | `is` `is not` `<` `>=` `and` `or` `not` |
| Find | `find Invoice(id)` or `find Invoice where .title is title` |
| List | `all Invoice where .status is status order by title limit 50` |
| Totals | `count Invoice` `sum Invoice.price` `exists Invoice where ...` |
| Change | `insert Invoice { title }` `update invoice { title }` `delete invoice` |
| Checks | `require amount < 100 else fail 409 "Too much"` |
| Missing | `find Invoice(id) else fail 404` or `nickname else "friend"` |
| Functions | `fn total(count: Int, price: Money) -> Money { return price * count }` |
| Built in | `now()` `today()` (both UTC) `len(text)` `lower(text)` `matches(secret, input)` |

- `caller` is the logged-in user.
- A dot means the row being searched: `.status is status` compares its status with your variable.
- `Money` is a whole number in the smallest unit (paise or cents) in your code and in the API. Forms and pages turn it into normal amounts for you, like 49.50.
- In the API, `Date` is `2030-01-31` and `DateTime` is `2030-01-31T09:00:00Z`.
- Every search, `count`, `sum` and `exists` only sees rows the caller may read. Newest rows come first unless you write `order by`.
- A list needs a `limit`, at most 1000.
- A second row with the same `unique` value fails with 409. A search that finds nothing, or a row the caller may not see, gives `none`. A refused change fails with 403.
- Endpoints need a login unless they start with `public`.
- Rules say who: `if ...`, `for any login`, or `for everyone`. A rule can follow links, like `if team.owner is caller`.
- End a rule with `only in post /orders` when just one endpoint needs it. Use this when people must be able to do something only as part of a bigger action:

```
allow update(stock) for any login only in post /orders
allow create if user is caller only in post /courses/:id/join
allow read for any login only in get /polls/:id/result
```

- Pages of a list: `all Invoice limit 20 page number`, where `number: Int(1..1000)` is an input.
- Limit one endpoint with `at most 5 per 15 minutes` before its `{`. This is required wherever people could guess a secret.
- A new row can only link to rows, and people, that the caller may read. To let someone add another user by id, write `allow read for any login only in post /teams/:team/members` on `User`.
- `find Thing(id)` takes an id, and `insert` takes ids for links: write `thing.id`, not `thing`.
- `Secret` columns are left out of replies by themselves.
- `find`, `all`, `count`, `sum`, `order`, `limit`, `log`, `where` and similar words are reserved, so don't use them as names.

### The start of every program

```
app "my-app"
rate 600 per minute          // requests per person
timeout 10 seconds

auth User {
  signup(name)               // extra fields asked at signup, besides email and password
  session 12 hours
  login_attempts 5 per 15 minutes
  password_min 12

  // these are optional
  two_step                   // people can add a code from their phone
  email_from "no-reply@example.com"   // checks addresses and allows password reset
  link_expiry 1 hour         // for the links in those emails
}

alerts_to "you@example.com"  // optional: email me about errors and attacks

table User {
  email: Email unique        // these two lines are required
  password: Password
  name: Text(1..80)
  allow read if id is caller
}
```
- Endpoints are served under `/api`, so `get /invoices` is `/api/invoices`. Pages keep their own path.
- Signup, login, logout, password change and reset, email checks and two-step login are built in, under `/api/auth`.

### Pages

| Part | Example |
|---|---|
| Page | `page /invoice/:id (id: Id<Invoice>) { ... }`, or `public page /news { ... }` |
| Words | `title "Invoices"` `heading "New"` `text "Total", total` |
| Layout | `card { ... }` `row { ... }` |
| Repeat | `for item in all Item limit 20 { ... } empty { ... }` |
| Link | `link "Open" to /invoice/:id (id: invoice.id)` |
| Form | `form post /invoices { ... } button "Create" then /` |
| Form lines | `team: team.id` (fixed), `title as "Label"`, `title from invoice.title` (starting value), `team pick from teams by name` (list) |
| Login | `form login then /` `form signup` `form logout` |
| Built-in pages | `link "Account" to /_account` (password, two-step login). `/_forgot` is linked from the login form when emails are on |
| Whole app | `menu { ... }` and `accent "#0b6b5c"` |

## OWASP Top 10 (2025)

| | How it is handled |
|---|---|
| A01 Access control | **Compiler.** Closed until a rule opens it. Rules must check the caller. People can't set their own role or owner. Forms sent from other sites are refused. |
| A02 Misconfiguration | **Runtime.** Safe headers, no debug mode, refuses to start in an unsafe setup. Your server and proxy are up to you. |
| A03 Supply chain | **Partly.** Programs can't import packages. Rust packages are locked to exact versions, but still need updates. |
| A04 Cryptography | **Both.** Argon2id passwords, encrypted `Secret` columns, verified TLS to a remote database. Secrets can't be returned, logged or compared. |
| A05 Injection | **Compiler.** No way to write raw SQL, HTML, scripts or shell commands. Pages carry no scripts, and the browser is told to run none. |
| A06 Insecure design | **Partly.** Limits are required on inputs, lists, requests and time. Two requests can't race each other. It can't judge your business rules. |
| A07 Login | **Both.** Guess limits that can't be used to lock people out, session expiry, minimum length, email checks, password reset, two-step login. |
| A08 Integrity | **Partly.** Locked builds and strict input. Signing and releasing are up to you. |
| A09 Logging | **Partly.** Every change and refusal is logged, without secrets. Email alerts for errors and attacks. Keeping and watching the logs is up to you. |
| A10 Errors | **Both.** Missing values must be handled. Any error undoes the whole request and shows a plain message. |

## Known limits

- **A wrong rule still compiles.** An endpoint named in `only in` is trusted to use its rule well, so read those endpoints too. `allow read for everyone` is legal. Read the `kaval audit` output.
- Without `email_from`, signup reveals that an address is taken, and addresses are not checked. `unique` fields always reveal that a value is taken.
- Someone guessing from the same network as the owner can block logins from that network for a while.
- `setup` can't rename a field or change its type. Add a new field instead.
- Pages have no live updates or animation: every click loads a page. There are no images yet, and one fixed look with your colour.
- The login cookie needs HTTPS. `localhost` works in Chrome and Firefox, but not in every browser.
- No outside calls, file uploads, payments or custom emails yet.

## Tests

```
python3 tests/reject.py ./target/release/kaval                      # insecure programs that must not compile
python3 tests/fuzz.py ./target/release/kaval 4000 /tmp/fuzz 40      # randomly broken programs
python3 tests/attack.py app.log                                     # attacks on a running portal, port 8099
python3 tests/pages.py my-app/src/main.rs                            # attacks on the pages
tests/change.sh ./target/release/kaval postgres://.../empty          # changing a program that has data
python3 tests/accounts.py app.log                                   # email, reset, two-step and lock-out, on tests/mail.kv
python3 tests/browser.py /tmp                                       # a person using it, needs Playwright
python3 tests/smoke.py                                              # every endpoint of tests/everything.kv, port 8099
```

## Licence

MIT. See [LICENSE](LICENSE).
