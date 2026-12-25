<img src="logo/kaval-logo.svg" alt="Kaval" width="280">

# Kaval (working name)

**The secure language for web apps.** Database, backend, screens and styles in one file, and one install.
If a listed security check is missing, the program does not compile.

**Status: v0.4, an early version.** Heavily tested, but no outside security expert has reviewed it yet. Don't put real customer data in it until that is done.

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

There is no ready-made download yet. Today you build the install once from this repo (Linux; it needs Rust, a C compiler, bison, flex and perl):

```
bundle/build.sh ~/kaval && export PATH=~/kaval/bin:$PATH
```

After that Kaval needs nothing else. The database is included.

```
kaval new notes && cd notes
kaval run          # opens on http://localhost:8080 and updates as you edit
kaval check        # find problems (--json for AI tools)
kaval audit        # who can do what
kaval build        # one file to put on a server
```

On the server, run that one file. It keeps its data in the folder `DATA_DIR`, and starts and stops its own database.

```
./notes backup today.kvb           # also works while the app runs
./notes restore today.kvb          # into a new, empty DATA_DIR
./notes user me@x.com role admin   # make the first admin
```

To update an app, replace the file and start it again. If the tables changed, it takes a backup first, keeps your data, and refuses changes that would lose or break rows.

Settings: `PORT` or `BIND`, `DATA_DIR`, and for emails `SITE_URL` (like `https://example.com`) and `SMTP_URL`. The app speaks plain HTTP, so put an HTTPS proxy in front of it and set `TRUSTED_PROXY` to the proxy's IP, or all visitors share one request limit.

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

### Promises

A promise is something that must always be true for every row. If any path through your code could break one, the program does not compile.

```
table Order {
  total: Money(0..10_000_000)
  refunded: Money(0..10_000_000) = 0
  status: Status = Status.draft

  promise refunded <= total                      // a limit
  promise status goes draft, paid, shipped       // no skipping, no going back
  promise locked once status is Status.shipped   // never changed or deleted again
}
```

Forget the check in a refund endpoint, and you get:

```
error K901: this can break the promise `refunded <= total`, for example when `amount` is 1 and `o.total` is 0 and `o.refunded` is 0
   = fix: add this line before it: `require o.refunded + amount <= o.total else fail 409 "Not possible"`
```

- `goes` can be written more than once, for branches: add `promise status goes paid, cancelled`. New rows start at the first value of the first line.
- When the maths is too hard to follow, like a number times a number, Kaval says it can't be sure (K902). Check the result with `require` and it compiles.
- A promise is about one row. To limit a total over many rows, keep the total in one row.
- When you add a promise to an app that has data, the old rows are checked first. If one breaks it, the update is refused.
- `kaval audit` lists every promise and the endpoints it was checked in.

`unique` treats "Ravi" and "ravi" as different. `unique any case` treats them as the same:

```
username: Text(3..20) unique any case
```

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

### Components

Components run in the browser. They are written in Kaval too, and become plain JavaScript.

```
style Done { opacity: .5; text-decoration: line-through }

component NoteRow (note: Note) sends removed(Note) {
  card style Done if note.done {
    heading note.title
    button "Delete" {
      call delete /notes/:id (id: note.id)
      send removed(note)
    }
  }
}

component Board (start: [Note]) {
  state notes = start
  state title = ""

  for note in notes {
    show NoteRow (note) on removed n { notes = remove(notes, n) }
  } empty { text "No notes yet." }

  input title
  button "Add" {
    let note = call post /notes (title)
    notes = add(notes, note)
    title = ""
  }
}

page / { title "Notes" show Board (start: all Note limit 100) }
```

| Part | Example |
|---|---|
| Memory | `state open = false`, changed with `open = true` |
| Ask the app | `let note = call post /notes (title) else { problem = error }` |
| Move | `go to /note/:id (id: note.id)` |
| Timing | `on start { ... }` `every 10 seconds { ... }` |
| Tell the parent | `sends removed(Note)`, `send removed(note)`, `show Row (note) on removed n { ... }` |
| Lists | `add` `remove` `replace` `len`, and `for note in notes where contains(note.title, search)` |
| Style | normal CSS settings, with `on hover`, `on phone`, `on dark` and more. A style named `Button`, `Card`, `Page` and so on changes all of them |

What the compiler refuses: raw HTML, outside scripts and files, secrets in the browser, addresses made from data, calls to endpoints that don't exist, and login-only calls on public pages. The browser is also told to run only Kaval's own script and to talk only to your app.

## OWASP Top 10 (2025)

| | How it is handled |
|---|---|
| A01 Access control | **Compiler.** Closed until a rule opens it. Rules must check the caller. People can't set their own role or owner. Forms sent from other sites are refused. |
| A02 Misconfiguration | **Runtime.** Safe headers, no debug mode, refuses to start in an unsafe setup. Your server and proxy are up to you. |
| A03 Supply chain | **Partly.** Programs can't import packages. The parts inside Kaval are locked to exact versions, but still need updates. |
| A04 Cryptography | **Both.** Argon2id passwords, encrypted `Secret` columns, Secrets can't be returned, logged or compared. |
| A05 Injection | **Compiler.** No way to write raw SQL, HTML, scripts or shell commands. Pages without components run no scripts at all. Pages with components run only Kaval's own. |
| A06 Insecure design | **Partly.** Limits are required on inputs, lists, requests and time. Two requests can't race each other. Promises are proven for every path. It can't know about a rule you didn't write. |
| A07 Login | **Both.** Guess limits that can't be used to lock people out, session expiry, minimum length, email checks, password reset, two-step login. |
| A08 Integrity | **Partly.** Locked builds and strict input. Signing and releasing are up to you. |
| A09 Logging | **Partly.** Every change and refusal is logged, without secrets. Email alerts for errors and attacks. Keeping and watching the logs is up to you. |
| A10 Errors | **Both.** Missing values must be handled. Any error undoes the whole request and shows a plain message. |

## Known limits

- **A wrong rule or promise still compiles.** Kaval checks that your code keeps your rules, not that the rules are right. An endpoint named in `only in` is trusted to use its rule well, so read those endpoints too. `allow read for everyone` is legal. Read the `kaval audit` output.
- Without `email_from`, signup reveals that an address is taken, and addresses are not checked. `unique` fields always reveal that a value is taken.
- Someone guessing from the same network as the owner can block logins from that network for a while.
- An update can't rename a field or change its type. Add a new field instead.
- No images and no outside JavaScript libraries yet.
- The login cookie needs HTTPS. `localhost` works in Chrome and Firefox, but not in every browser.
- No outside calls, file uploads, payments or custom emails yet.

## Tests

```
bundle/build.sh /tmp/kv && tests/run.sh /tmp/kv
```

One command for everything: unsafe programs that must be refused, attacks on running apps, a person using them in a real browser, crashes, backups, updates, and thousands of randomly broken programs.

## Licence

MIT. See [LICENSE](LICENSE). The parts inside, such as Rust and PostgreSQL, have their own open licences, listed in `CREDITS.md` of the install.
