# Chuvar — Decision Log

This is Chuvar's public, append-only record of decisions that shaped the
project: what was chosen, what was rejected and why, and what it cost. Newest
entries are at the top.

**Append-only, supersede-never-erase.** Nothing here is edited to look right
in hindsight. A decision that later changes gets a *new* entry marked
`Status: superseded by <date/link>`; the original stays, unedited, as the
record of what we believed and why at the time — history is evidence, not a
draft. This mirrors how Chuvar treats facts in its own data model: superseded,
never deleted.

**Provenance.** This log was migrated from a private internal design log on
2026-08-08, when the project moved off that tool ahead of going open source.
Entry dates below are the *original* decision dates, preserved as-is; only the
location moved.

**Scope.** This is the project-wide log. The Agent Capability Broker
workstream keeps its own, workstream-local decision log in
[capability-broker.md](capability-broker.md); the three of its decisions that
are load-bearing project-wide (the 2026-08-01 trust-boundary and sealed-vault
entries, and the 2026-07-27 signing-policy entry) appear in both places —
this log carries the decision record, the broker doc carries the surrounding
workstream context. Both are append-only, so the two copies don't drift; if
they ever appear to disagree, the newer dated entry wins.

---

## 2027-01-02 — Search ranks in memory, and only by what the caller may see

**Search and both duplicate checks run in `apiserver`'s memory, over facts opened from their sealed copies. Postgres still decides which facts
a caller may see, and the ranker gets only those. At "summary" depth a fact is ranked by its summary alone.**

**Context.** This is point 7 of the sealed-vault entry of 2026-12-22. As long as search needed the readable columns, they could not be dropped.
They are still there and still written: dropping them is a later change.

**What was decided.**
- *One query returns the permitted ids*, and search and the duplicate check of a proposal both use it. `FactVisibleToScopes` asks the same about
  one fact, and a test compares the two.
- *Every number in the ranking comes from the permitted facts*: how rare a word is, how long a fact is on average, how many there are. Over all
  facts they would be better numbers, but then a hidden fact could swap two visible ones. There is no table of all words either, because a
  query with a word from a hidden fact would take another path through it.
- *A fact is ranked by what the caller may see of it.* At "facts" and "full" depth that is the content and its vector. At "summary" it is the
  summary, and nothing else, because whether and where a fact is found says something about the words that found it. A fact without a
  summary can't be found at that depth.
- *A placeholder is no summary.* The stand-in summarizer wrote one for every fact. It writes nothing now, and the old ones are ignored.
  The reviewer sees beside each proposal that the fact will have no summary.
- *A permitted fact that is not in memory is fetched, or the search fails.* It is never left out in silence.
- *One search reads one snapshot of the database.* It asks Postgres several times. A fact that is replaced in between would otherwise be
  missing from the answer, together with the one that replaced it.
- *An agent with a grant at "summary" depth is told with every result, also an empty one,* that a fact that it may see only as a summary can't be found without one. The sentence is always
  the same and depends only on the grants, so it says nothing about what is stored.
- *A fact goes into memory after the commit of its approval*, so that one that was rolled back is never there.
- *`apiserver` does not start* if a fact lacks a sealed copy or has one that does not open. If that happens while it runs, searches stay complete as long as
  the fact is in memory. The next start refuses, unless someone cleared all copies of the row: then it makes new ones, and logs how many. A search that has to fetch such a fact fails. A missing
  summary or vector is told from one that never was by asking Postgres whether the readable column is empty. So it is not noticed if
  someone clears both, and dropping the readable columns needs another way to tell. This includes facts that have been replaced, although
  search never needs them.
- *Words are compared with BM25 (k1 = 1.2, b = 0.75)* after the Snowball English stemmer, with the stop words of Postgres. Every word of the query has to be in the
  fact, as before. The stemmer is a dependency (`blevesearch/snowballstem`), because it is the generated code of the Snowball project. Postgres has a
  later version, and the one rule that made a difference ("added" becomes "add", not "ad") is added here. A stemmer written by hand would have to be
  proven equal to all of it.
- *An approval compares the sealed text of the proposal with the readable one* that the reviewer saw, and refuses if they differ.

**How it differs from the ranking in SQL.** A test runs both on the same facts. For words as they are written, both find the same facts. The order
can differ. `ts_rank` counts how often a word is in the fact, and favours words that stand close together. BM25 sets the number against the length of
the fact, and a rare word counts for more. In the test that changes the order for five queries, each time because of the length: a short fact with
the word once comes before a long one that repeats it.
Of 235,976 words of an English word list all but two become the same terms as in Postgres; the two are names with a hyphen. Addresses, host names and words with hyphens are split into their parts now, so a part finds the fact too. The other way round, `https` in front of an address, and what stands between angle brackets, now count as words of the
query, and a fact without them is not found. Postgres left them out.

**Measured** with 100,000 facts and 384-number vectors, on a Mac that did a few other things at the same time:

| | Time (median) | Processor time in `apiserver` |
|---|---|---|
| Loading at the start | 2.7 s | 1.9 s |
| Search, all facts permitted | 0.29 s | 0.15 s |
| Search, 1,000 facts permitted | 0.04 s | 0.003 s |
| The SQL ranking before, all facts permitted | 0.61 s | |
| Duplicate check of a proposal, all facts permitted | 0.22 s | 0.09 s |
| Proposing and approving 20 facts | 0.44 s | 0.35 s |

The facts take 223 MB of memory. Most of the time of a search is the scope filter in Postgres (0.19 s with all facts permitted).
`TestScale_HundredThousandFacts` measures this again.

**Rejected alternatives.**
- *An index over all words* (from a word to its facts) would be faster for a caller who may see nearly everything. Its work would depend on hidden
  facts.
- *Holding facts per scope.* That would be a second copy of the rule which scope covers which.
- *A new field in the list of proposals* for the missing summary. It is the same for each of them, so a route of its own says it once
  (`GET /api/summaries`).

**Accepted costs.**
- All current facts are in `apiserver`'s memory in readable form, and it can reach swap.
- Each start opens every fact twice: once to compare it with its readable columns, once to load it. The first goes away with those columns.
- Each approval lists the ids of all current facts, for the check that no other fact has the same text.
- "summary" depth finds nothing until there is a real summarizer.

**Status:** standing; completes point 7 of the sealed-vault entry of 2026-12-22. Tracked in issue #85.

---

## 2027-01-02 — The embedding model is reached over a Unix socket, not over loopback HTTP

**`llama-server` listens on a socket in a folder that only chuvar's user can open.**

**Context.** `docs/curation-model-spike.md` recommended loopback HTTP. The model would be sent every fact and every search in the clear.

**What was decided.**
- *The folder must be this user's and closed to others*, and the kernel must say that this user's program opened the socket. chuvar checks both for each request, before it sends anything.
- *chuvar doesn't start the model and doesn't delete its socket file.* The operator does.

**Rejected alternative.** A port on 127.0.0.1. Any user's program could take the port while the model is down, and be sent facts.

**Accepted costs.**
- Another program of the same user can still take the socket's place.
- `llama-server` leaves its socket file behind and doesn't start while it is there. After a crash somebody has to delete it.

**Status:** standing. Nothing uses the model yet.

---

## 2027-01-02 — A text that the model can't read in full gets no vector

**It is refused with an error of its own, not cut.**

**Context.** all-MiniLM-L6-v2 is an English model, meant for 256 word pieces, about 1,100 characters. `llama-server` gives a vector for nearly everything, and doesn't say what it left out:
- It reads up to 512 pieces, twice what the model is meant for.
- A word with a character that the model doesn't know counts as "unknown", the same for all such words. "Allergic to 💊" and "allergic to 🥜" are the same to it.
- It takes each character apart and keeps the first part only. In Latin script that drops the accent. In Korean it leaves the first consonant of each syllable, so that "allergic to apples" and "allergic to towels" are the same. Japanese, Hindi and others lose a part of the word too, and `≠` becomes `=`.

**What was decided.**
- *Too long, or with an unknown word:* chuvar asks first how the model takes the text apart, and refuses it.
- *With a letter outside Latin script, or a sign such as `≠`:* refused before anything is sent, because the word pieces don't show the loss. One such word or name in an English text is enough.
- *Accents of Latin letters, and upper and lower case,* make no difference to the model. That loss is accepted, and stated where the code is.

**Rejected alternatives.**
- *Cutting it.* What is missing could be neither found nor recognised as a duplicate, and nobody would know.
- *Several vectors for one fact.* Possible later; it changes how facts are stored and ranked.
- *Refusing only the characters that lose something.* Korean would be refused and Chinese not, for a reason that nobody could guess from the outside, and nobody has looked at what an English model makes of either.
- *A model for many languages.* Not looked into. It would be another model, and every vector would have to be made again.

**Accepted costs.**
- Such a fact can be found by its words only, and has no duplicate check by meaning. What chuvar does with it is decided when the model is connected.
- That includes English facts with a name in its own script, and doses and formulas with Greek letters (`μg`, if it isn't typed with the sign `µ`).
- One more request for each text.

**Status:** standing. Nothing uses the model yet.

---

## 2027-01-01 — A one-time code works once

**The database keeps the half-minute step of the last code that each device used. That code, and any earlier one, is refused from then on.**

**Context.** A code stays valid for about 90 seconds, because clocks differ. Whoever had a device's token and saw its code could use it again in that time, for instance to enrol a device of their own.

**What was decided.**
- *The action's own transaction marks the code as used.* If the action fails, the code still works. Of two requests with the same code, only one is carried out. Adding a passkey takes two requests, and
  the first one uses the code up, whatever becomes of the second.
- *One place does it:* `Store.begin`, where every transaction starts that a request can cause. A test tries each route that takes a code.
- *A step from the future stops that device's codes* until time catches up. The clock was ahead then or is behind now, or someone changed the
  database. To ignore the step would let codes work again, and so would a way to reset it. So there is none: a passkey or another device helps
  at once, and otherwise the recovery for lost devices.
- *A code that was used before is recorded* as `second_factor_reused`. It counts as neither wrong nor right.

**Rejected alternatives.**
- *Marking it when it is checked.* Simpler, but each mistake in a request would cost the operator half a minute.
- *Keeping it in memory.* A restart would forget it.

**Accepted costs.**
- Two actions within half a minute need two codes, or a passkey.
- After an action that failed, whoever saw the code can still use it until it runs out, if they have the device's token too.
- With the password of `apiserver`'s database role one can make an old code work again. That role can give itself grants anyway.

**Status:** standing.

---

## 2027-01-01 — One second factor can approve several proposals, if each is named

**`POST /api/staged-diffs/approve` takes up to 20 proposals by id. All of them become facts, or none does.**

**Context.** Each approval takes a second factor. An agent that proposes ten facts at a time makes that ten codes, and people who are asked that often stop reading.

**What was decided.**
- *Each proposal is named.* There is no "approve all that are pending": one could have come in that nobody has read. For the same reason the page has a box for each proposal, and none for all of them.
- *All or none.* If one can't be approved, the answer names it and nothing changes, so nobody has to find out how far it got.
- *At most 20.* More than that, and nobody has read them.
- *Each leaves an audit entry of its own,* as when it is approved alone.

**Rejected alternative.** A second factor that counts for some minutes. It would also cover what nobody had looked at yet.

**Accepted cost.** chuvar can't tell whether somebody has read what they tick.

**Status:** standing.

---

## 2027-01-01 — Wrong codes are limited, and every change of who may act is in the audit log

**After five wrong one-time codes within 24 hours a token has to wait, longer after each further one, up to an hour. Creating and revoking reviewer and
agent tokens, revoking a passkey, staging a proposal, asking for a grant, each second factor that is checked (failed passkeys only up to a limit), and a reviewer opening a single fact leave an audit entry.**

**Context.** A one-time code has six digits, and nothing limited how often somebody with a reviewer's token could try one. And some actions left only a row in
their own table, which `apiserver`'s database role may change, and which doesn't say who acted.

**What was decided.**
- *At most 33 wrong codes in any 24 hours for one token.* Three codes are valid at any time, so someone who keeps guessing has about one chance in 10,000 a day.
- *An attempt counts as wrong before it is checked,* so that many at once can't get past the limit.
- *A right code doesn't clear the wrong ones.* Otherwise a thief could go on guessing each time that the owner approves something.
- *While a token waits, the right code is refused too.* Otherwise the limit would limit nothing.
- *By token, not by name.* Each token has a secret of its own, so wrong codes for one say nothing about another, and a device that is enrolled again under its old name starts afresh.
- *A restart doesn't clear the count.* `apiserver` reads it from the audit log, where its own database role can add entries but not change or remove them. With that role's password one can add wrong codes that never were. That costs a token up to an hour at the next start, and up to an hour for each wrong code that day,
  and the same password can revoke the token anyway.
- *Passkeys aren't limited,* because they can't be guessed. Only the entries about failed ones are.
- *An action and its entry are saved together, or neither is.* `apiserver` answers a second factor, and a request for a single fact, only once the entry is there.
- *New entries about what a reviewer does name the token* as well as its label, because nothing keeps two tokens from having the same label. Older kinds name only the label.

**Rejected alternatives.**
- *Locking a token until somebody unlocks it.* Whoever has it could then lock its owner out for good.
- *One limit for all devices together.* One stolen token would stop every device.
- *Recording every refused attempt.* Anyone with a token could fill the log faster than now.

**Accepted costs.**
- Someone with a stolen token can keep that token's codes from working until it is revoked, which any device can do without a code. With a single device, that leaves only the recovery in the guide.
- Lists leave no entry, although the list of proposals shows the text of each. The app asks for it all the time.
- Nothing limits how often an agent asks for a grant, or a reviewer's token opens a fact. Each adds an entry, and `apiserver`'s role can't remove them.
- If an entry can't be written, revoking a token fails as well.

**Status:** standing.

---

## 2027-01-01 — A migration takes forced row security off four tables

**The migration `no_rows_hidden_from_owner` takes forced row security off `kek_wrappings`, `reviewer_tokens`, `webauthn_credentials` and
`enrollment_latch`, and repeats the backfill of the enrollment latch. If rows are still hidden from it, it fails.**

**Context.** The rollback of `kek_wrappings` refuses while there are keys in it, and the latch's backfill looks for an enrolled device. Both ask the
table. If somebody forced row security on it, an owner who is no superuser and lacks `BYPASSRLS` gets "no rows" for an answer, without an error. If the table
belongs to another role, plain row security is enough for that. The rollback then drops the
only copies of the root key, and the latch stays unset.

**What was decided.**
- *It removes the setting instead of refusing.* chuvar doesn't use row security, so nothing of chuvar's depends on it. Row security itself stays on.
- *It does that forwards, and for `kek_wrappings` once more on the way back.*
- *If rows are still hidden, it fails,* both ways, because it reads `kek_wrappings` and, forwards, the tables with the devices with `row_security = off`. That happens when a
  table belongs to another role. The guide says what to do then.

**Rejected alternatives.**
- *Only refusing in the down file.* A rollback that fails leaves the version before it as dirty, and whoever forces that version is past the file.
- *Changing the older files.* A merged migration is never edited.

**Accepted costs.**
- If the owner forced row security on one of these tables on purpose, it is gone after the update. Only the guide and this entry say so.
- It doesn't help a database that never gets this migration, nor one on which somebody hides the rows again and this file's rollback doesn't run after that.
  The guide says what to look at before a rollback.

**Status:** standing.

---

## 2026-12-24 — How a tripwire stops `apiserver`, and the first thing that trips

**When Postgres refuses one of `apiserver`'s own queries for lack of rights, `apiserver` destroys its keys, closes its
listeners, records the event, and exits with a code of its own. Whoever holds its database password can keep the event from being
recorded: the keys are gone and chuvar is down, but there may be no record.**

**Context.** "Tripwires" (2026-12-22) decided what stops chuvar and in which order. This builds the stopping, and the signal that
needs no watching connection. Foreign connections come next.

**What was decided.**
- *Only the tripwire ends the process,* short of `kill -9` and a crash. An error on the way, such as that of a listener that it has just closed, or a Ctrl-C would otherwise end it before the
  event is recorded. A log that nobody reads doesn't hold it up. A reason that comes later replaces an ordinary error, never an event.
- *The keys go first.* Destroying one waits for a sealing or opening in progress, and never for the database. The custody key goes right after the unlock, and not
  only once the older rows are sealed.
- *The listeners close right after them.* The facts are still readable in the database, so `apiserver` would otherwise go on serving them
  while it records.
- *The record has a connection of its own,* there from the start, that sets every setting it relies on. Whoever has the password can leave settings on the role.
  It tries again for as long as Postgres answers, for up to three minutes, and gives up ten to twenty seconds after Postgres has stopped answering.
- *`-acknowledge all` waits two minutes for its answer.* It locks the record while it asks, and an event has to outlast that.
- *The exit code says what is on record:* 3 if an event keeps chuvar down, 4 if an attack is suspected but the event may be missing.
- *`apiserver` does not start if a right is missing* that the migrations give it. It would start, and trip at the first query that needs it.
- *It looks at the record once more, right before it listens.* The unlock can take a person a while.

**Rejected alternatives.**
- *A note in a local file when the event can't be recorded.* It would be a second record, to protect and to clear.
- *Checking each query where it runs.* pgx reports every error of Postgres in one place, so no query can be forgotten.

**Accepted costs.**
- With `apiserver`'s password one can change that password and end every session of the role, over and over. The connection that is kept ready and the
  repeated tries make that harder, not impossible. Only the log and exit code 4 tell then.
- If the answer to a recorded event is lost, it is recorded twice, and each needs its acknowledgement.
- Taking a right away from `chuvar_app` while `apiserver` runs stops it, also when the owner does it by mistake.
- A trip can take up to five minutes to end the process.

**What changes in the entry of 2026-12-22.** No advisory lock yet: only the login trigger would read it, so it comes with that. `brokerd` isn't told to destroy
its signing key yet. That comes when `brokerd` makes the same checks.

**Status:** standing. Tracked in issue #84.

---

## 2026-12-24 — Addition: what the check on the tripwire events also refuses, and that it looks once

**`apiserver` also stays down if the table of events is `UNLOGGED`, or has a parent or a child table. And it looks once,
before the custody key is asked for: an event that is committed after that keeps only the next start down.**

This adds to "A tripwire event is acknowledged with the database owner's rights" (2026-12-23), which says that `apiserver` does
not start while an event could be missed.
- *`UNLOGGED`:* Postgres empties such a table after a crash, and the events would be gone.
- *A parent:* whoever may delete from it can delete the events there, whatever their rights on the table itself. `-acknowledge all` also cuts
  the link to a parent, so that the old events can't be reached that way either. If Postgres refuses that, the command says so and goes on.
- *A child:* its rows show up among the events, and whoever may change the child can change them there.
- *Looking once:* nothing of chuvar's records events yet. Only someone with a database password can add one after the look. What a running `apiserver` does about an event that another process records is
  decided when something records them.

**Accepted cost.** Only the owner of the database can change the table like that, and they can delete events anyway. So this
protects against a mistake, not against them.

**Status:** standing. The rest of the earlier entry stands. Tracked in issues #84 and #186.

---

## 2026-12-24 — Correction: when `vault replace-keys` asks for `-again`

**"After a theft, every key is replaced at once" (2026-12-22) says that once every key was replaced, the command runs
again only with `-again`. That holds only while the custody key that the replacement made is the one in use.** After
`vault add-key` and a switch to that key it does not ask. It only warns if the new key was there already, because that
key must never have opened the vault. The rest of that entry stands.

**Status:** standing. Whether it should ask in that case too is issue #180.

---

## 2026-12-23 — apiserver refuses to start with more database rights than the migrations give

**At each start `apiserver` compares everything its database role can do with a list of what the
migrations let it do, and does not start if there is more. `cmd/migrate -reset-rights` puts the
tables right again.**

**Context.** Several promises rest on what `chuvar_app` cannot do: change the audit log, delete
reviewer devices, clear the enrollment latch, acknowledge a tripwire event. The migrations take
those rights away from a role that gets every right on a new table by default. A dump
restored over a migrated database makes the tables anew, so the default is back and the
narrower rights are not. Nothing noticed.

**What was decided.**
- *One list, `internal/db/apiserver_rights.txt`, held to the migrations by a test.* A migration that
  widens what `apiserver` may do shows as a changed line in its diff.
- *Every way to a right counts*: granted to the role or to everyone, on a column, to hand on, by
  default for tables to come, as a member of another role, as an owner, as a superuser. Postgres's own
  objects count too, against what Postgres itself gives everyone. Types and languages don't, nor do functions that belong to an extension and
  run with its owner's rights, nor default rights on what a role other than chuvar's owner will make, because the company that hosts the
  database may have some that nobody else can change. What any role can make by itself doesn't either: otherwise every role could keep `apiserver` down.
- *What everyone has counts even if `chuvar_app` may have it*, because `brokerd`'s role then has it too.
- *It comes after the check on the schema `public`* (the entry below on what other roles can put there). That one asks what others could make the owner
  run, this one what `apiserver`'s role could do to chuvar's data. What both would find, such as `chuvar_app` as an owner in `public`, the first one names.
- *It refuses.* A warning in a log would leave the promises broken without anyone reading it.
- *It never repairs by itself.* The same rights could be an intruder's work, so a person has to look first.
- *The command repairs tables, and only names the rest.* What `chuvar_app` owns is never handed to the owner, as a first
  version of the guide said: whoever made it could then run code as the owner.

**Rejected alternatives.**
- *`cmd/migrate` putting the rights back on every run.* It would remove the trace of a break-in in
  passing.
- *Printing the statements for the rest.* A first version did. They have names in them that someone else may have chosen, and the operator would
  paste them as the owner. The lines are worded so that `REVOKE` can be put before them instead.
- *No default rights for new tables.* Better in itself, but a restore could still go wrong in the
  other ways, and it changes how every later migration is written.
- *Refusing to connect as the owner as well.* The quick start does that, and `WarnIfOverprivileged`
  says when that ends. It stays a warning here, and is now also given for a role that may become the owner.

The entry below on acknowledging a tripwire event says that its check does not look for rights that the role has only after
switching to another one. This check does, and comes first.

**Accepted costs.**
- A setup that has too many rights today stops at its next start: after such a restore, with a
  table of the operator's own in `public`, or with a role given to `chuvar_app`.
- A new table needs its lines in the list.
- It looks once per start and at one database, and it does not judge the owner's own code or settings, such as a trigger.
- An older `apiserver` on a newer schema leaves tables that it does not know out of the comparison. If a later migration
  gave it more on a table that it does know, it refuses, and going back to that version takes a change by hand. It can't tell such a right from a stray one.

**Status:** standing.

---

## 2026-12-23 — A tripwire event is acknowledged with the database owner's rights

**`apiserver` does not start while a tripwire event is unacknowledged, or while one could be
missed. `cmd/migrate -acknowledge`, run by a person with the owner's address, is
the way out of both.**

**Context.** The tripwires entry below decided that a trip leaves a row, and that starting
again takes an acknowledgement. It left open who can give one. `apiserver` and `vault`
connect as `chuvar_app`, and that password being used by something else is one of the
things that trips.

**What was decided.**
- *`chuvar_app` can add an event and read them, nothing more.* Postgres enforces that, and
  it is the only control. So whoever stole the password cannot acknowledge the trip that
  they caused. They can add false events and keep chuvar down, but that password already
  lets them do worse.
- *A record that cannot be used keeps chuvar down too.* `apiserver` checks that it can read
  the events, that it can add one, and that the role `chuvar_app` could not acknowledge one.
  Otherwise breaking the table would be the way round it. Rights
  that it has through another role count too; chuvar never makes it a member of one.
- *The way out does not depend on what is wrong.* `-acknowledge all` keeps the table under
  another name and starts a new one, whatever its state, after showing what is still open.
  A first version looked for the damage and repaired it, and refused if it found none.
  A damaged index, a flood of events and a setting left on the role each got past that,
  and left the operator with two commands that pointed at each other.
- *Rolling the migration back keeps a table that has events.* Refusing, as the vault's keys
  do, would mark the schema dirty, and then no `apiserver` starts.
- *It asks at a terminal.* An agent that finds chuvar down may well follow the guide that
  the error names. This stops one that means well. It is not a protection.

**Rejected alternatives.**
- *A `vault` command that needs the custody key.* An acknowledgement sealed with a data key
  would hold against a stolen `chuvar_app` password as well. But `vault replace-keys` would
  have to carry it over, a fault there would lock the operator out, and repairing the
  table takes the owner's rights anyway.
- *A setting or a start option.* An agent that starts `apiserver` could add it.

**Accepted costs.**
- Whoever has the owner's password can acknowledge an event, or delete it.
- `cmd/migrate` does one more thing that is not migrating.
- Setting the record aside takes unacknowledged events with it. The operator is shown the
  first few and how many there are, or told that they cannot be read, and has to say yes.
- Each start adds one row and takes it back, which leaves a little space to be reused.
- An `apiserver` built before this does not look at the events, and starts.

**Status:** standing. Nothing writes an event yet. Tracked in issue #84.

---

## 2026-12-23 — Nothing of chuvar's uses a database in which other roles can put things in `public`

**Before a program of chuvar's runs anything on the database, it checks that nobody but the owner can make things in the
schema `public`, waits for what others had begun, and checks that nothing there belongs to anyone else. Otherwise it
stops, changes nothing, and lists what it found.**

**Context.** chuvar's tables are in `public`, so its queries, its migrations and the library that runs those have that
schema on their search path. Postgres picks the function or operator that fits its arguments best, from every schema on
the path, and a trigger or a view runs its owner's code. Whatever another role leaves there can therefore run with the rights of
whoever is connected, and for `cmd/migrate` that is the owner. Postgres 15 took the right to create things in `public` away
from every role, but only in new databases.

**What was decided.**
- *One check, in `db.Open`.* `apiserver`, `vault`, `brokerd` and `cmd/migrate` all connect there, so a new command has it too.
- *"The owner" is whoever may become the owner of the database, or a superuser, with `SET ROLE`.* They can do all this anyway, so they
  gain nothing by leaving something there. Being a member is not enough, because a membership can be given without any rights.
  - Whoever has the owner's rights without being able to become it (`INHERIT` but not `SET`) can add things, and is refused.
  - Whoever may only hand out the membership (`ADMIN`) is like any other role. They can take the rest themselves, and
    then count as the owner. Postgres does not let them if the owner is a superuser, so `ADMIN` alone proves nothing.
  - Members of predefined roles such as `pg_execute_server_program` are not the owner either, though some could get as far by a detour.
  - `chuvar_app`, `chuvar_agent` and `chuvar_broker` never count as the owner, whatever they were given.
  - There is one definition, `trusted` in `internal/db/planted.go`, and every check of chuvar's that asks this uses it.
- *Postgres's own schema, `pg_catalog`, is not looked at.* Only a superuser can let a role make things there, and that is as good as making it a
  superuser: every query uses that schema, the check's too.
- *It refuses anything before Postgres 18.* The migrations need 18, and before 16 Postgres cannot answer who may become whom.
- *First who can add something, then who has begun to, then what is there.* In another order, something could arrive in between.
  "Begun" is every transaction that others have open, also one that has only read: a statement can hang on a lock after Postgres
  has looked at its rights, and add something much later.
- *It follows what chuvar's things use.* A default, a constraint, a policy, an index or a function in `public` may use something from another
  schema. `pg_depend` knows, except for what a function names only in the text of its body. All of that has to belong to the owner too, as does what the event triggers use.
- *The only trigger let through is chuvar's own, word for word.* Postgres does not record who made a trigger. A migration that adds one changes
  the check too.
- *No foreign key or child table outside `public` may hang on chuvar's tables.* What happens to chuvar's row goes on to the other table and
  what is attached there. So `REFERENCES` counts like `TRIGGER`, also on one column, and also as a default for new tables.
- *Its claim has a limit.* The check covers what a role could leave behind with rights that can be granted on chuvar's things, on the schema
  `public` or on the database. If a role other than the owner ever owned anything of chuvar's, no check can tell what it left there: restore.
  It also compares the text of chuvar's one function and looks whether its trigger is there and on, but that does not prove that a former
  owner left nothing.
- *It waits only for roles that would gain by it.* Whoever can become the role that a program connects as gets no more rights from running
  something as that role. So the owner waits for everyone, but `apiserver` and `vault` don't wait for each other.
- *`cmd/migrate` looks once more at the end.* That prevents nothing, but nobody then goes on without knowing.
- *The connection has only `public` on its path.* By default a schema named after the role comes first. Older versions followed that, so chuvar's
  tables can be in such a schema. If they are, and `public` has none, every program refuses and names the schema: otherwise `cmd/migrate`
  would start a second, empty store. It refuses only for tables of whoever counts as the owner, because anyone who can make a schema could otherwise keep
  chuvar from starting. For others, and if `public` has tables of chuvar's too, it only warns: they can be a copy. Nothing moves the tables.
- *The version is only ever read from `public.schema_migrations`.* An address that names another table for the migrations' library
  (`x-migrations-table`) is refused, because the check would not have looked at that one.

**Rejected alternatives.**
- *A safe search path in every query.* Each new query would have to remember it, the migrations' library cannot have it,
  and a table or trigger does not depend on the path at all.
- *Taking the right away automatically.* It could break something of the operator's, and hide that someone used it.
- *A list of what must not be attached to chuvar's tables.* It would be as good as our memory of what Postgres can attach.
- *Checking only in `cmd/migrate`.* The quick start connects `apiserver` as the owner, and so can `vault`.

**Accepted costs.**
- A database that comes from Postgres 14 or older needs one `REVOKE` first.
- An operator's own tables in `public` must move if they belong to another role than the owner.
- An operator can't have a trigger of their own on a table in `public`, or a foreign key from another schema to chuvar's tables.
- The address has to lead to one database. The migrations' library connects by itself after the check, so an address that
  spreads connections over several servers could take it to one that was not checked.
- `cmd/migrate` gives up while another role has a transaction open for more than ten seconds, a long job of chuvar's own too.
  Whoever has a service's password can do that on purpose. That password already lets them do worse, and the guide shuts them out.
- A session that became the owner while it was allowed to stays that when the right is taken away. The check cannot see it, so the
  guide ends every session before it takes a right away.
- It looks once, when a program connects. After that only the owner could let someone in again.

**Status:** standing.

---

## 2026-12-22 — After a theft, every key is replaced at once, in one transaction

**`vault replace-keys` replaces the custody key, the recovery phrase, the root key
and both data keys, and seals every value again. All of it is one transaction. A
write that seals something first checks that its data key is still the current one.**

**Context.** Whoever has an enrolled key and an old copy of the database also has the
root key and the data keys in it. Retiring the key leaves those in use, so any later
copy opens too (point 9 of the sealed-vault entry below, and issue #166).

**What was decided.**
- *All keys, always.* A new data key wrapped by the old root key is open to the thief,
  and so is a new root key wrapped by the stolen custody key. The command does not
  ask which key was stolen, and refuses a new one that already opens the vault. It
  cannot recognise a key that once did, so once every key was replaced it runs again
  only with `-again`: someone unsure repeats it, and with half-moved settings the "new"
  key would be the stolen one.
- *One transaction.* Whatever stops it, the vault is as it was before. Before it
  commits, it opens the vault afresh with the new keys and reads every value back.
- *Each data key has an id.* A process that unlocked the vault earlier still holds the
  old key, and nobody could open what it went on to seal. So a write holds the row of
  its data key until it commits, and is refused if the id has changed. There is one way
  to seal a value for a write, and it goes through that check.
- *A run's own record says whether it was saved.* If the database's answer gets lost, the
  keys that work do not show it: another command can have changed them since.

**Rejected alternatives.**
- *Sealing in batches, each value naming its key*, which issue #166 expected. It could
  carry on after an interruption, but until it finished part of the vault would still
  open for the thief, and every reader would have to handle two keys. Worth another
  look if a vault grows too large for one transaction.
- *Trusting the operator to stop `apiserver` first.* They are told to. Forgetting
  would lose data without an error. It is still all that protects against an
  `apiserver` built before this, which does not check.

**Accepted costs.**
- Nothing can be proposed or approved while it runs, and an interrupted run starts from
  the beginning.
- It needs free disk space for a second copy of every sealed value.
- Other enrolled custody keys are retired too, and have to be added again.
- The replaced bytes stay in Postgres's files until the owner rewrites the tables,
  which `chuvar_app` has no right to do. Sealed columns and locked keys are kept out
  of the planner's statistics, where copies would outlast that. Older backups open with the old keys for as
  long as they exist.
- It cannot be undone, except by restoring a backup together with the stolen key.

**Status:** standing. Tracked in issue #166.

---

## 2026-12-22 — Tripwires: what stops chuvar, and what it will not notice

**While `apiserver` is unlocked, any connection to its database that is not one of
chuvar's own services stops it: it destroys its keys, records why, and exits. So
does one of its own queries being refused for lack of rights. Starting again takes
the custody key and an acknowledgement. Nothing of this is built yet.**

**Context.** The 2026-08-01 trust-boundary entry decided that suspected attacks
cause an outage. Issue #84 lists signals that a healthy deployment never
produces. This entry settles how they are detected, after testing the Postgres
parts on version 18.

**What trips.**
1. *A connection to chuvar's database that no service made.* Two checks, because
   each misses something. A login trigger in the database reports every new
   connection, however short. `apiserver` also lists the open connections, at
   unlock and every few seconds, which finds a superuser who switched the trigger
   off. Only a superuser can do that.
2. *`apiserver`'s own password used by something else.* The role name cannot show
   that, so `apiserver` compares each connection's process id with those of its
   own pool.
3. *A query of `apiserver`'s own refused for lack of rights.* Its queries never
   need a right it does not have.
4. *Losing the connection that watches.* Whoever can cut it could otherwise log in
   unseen before it is back.
5. *A gap in the audit log.* Designed later, with its own entry.

Four things look foreign and are not. Postgres's own workers have no user name.
Parallel workers name the process they work for. A new connection of the pool is
reported before `apiserver` learns its process id, so an unknown one is judged
only when the pool has finished connecting. And a process id stays known until
Postgres has closed the connection, not only until the pool has let go of it.

**When it is armed.** From unlock until `apiserver` exits, by an advisory lock
held on the watching connection. No chuvar setting, table row or request arms or
disarms it, so an agent has none to change. The trigger is created so that it also
fires for sessions that call themselves replicas. `apiserver` checks at unlock and
with every list of connections that the trigger exists and is enabled, and that
event triggers are not switched off for the server, the database or a role. A
superuser can do that, and the trigger still looks enabled. `apiserver` has to look
in Postgres's stored settings, because its own open connection keeps the old value.
It refuses to unlock if any of that fails or a foreign connection is open.

**While it is not armed**, the trigger still records every connection. At unlock,
`apiserver` shows the operator those made since it last ran, by role and time. A
migration is expected there; anything unknown is not.

**What happens on a trip**, in this order: destroy the keys, write a row to
`tripwire_events`, tell `brokerd` to destroy its signing key, exit with its own
exit code. A failure in a later step never delays the first. No service role can
change or delete those rows. `apiserver` then refuses to start until the operator
names the event they are acknowledging. If the database cannot be reached, there
is no row and nothing to acknowledge: only the log and the exit code tell.

**Rejected alternatives.**
- *A separate watcher process.* It would notice that `apiserver` was killed, and
  could act on what happens afterwards. But a killed `apiserver` holds no keys, the
  record above covers that time, and the watcher would be one more thing to run
  and protect.
- *A trigger on writes to `schema_migrations`*, from issue #84. Whoever can write
  that table has to connect first, and that already trips.
- *Unusual volume or timing.* On a deployment with one operator it would mostly
  stop the operator.

**Accepted costs.**
- `cmd/migrate`, every `vault` command, `psql` and `pg_dump` need `apiserver`
  stopped first. A backup made by dumping the database therefore needs downtime.
  A second `apiserver` on the same database stops the first.
- Restarting Postgres stops `apiserver`, and a human has to unlock it again.
- A health check must not name chuvar's database. `pg_isready -d chuvar`, as in
  `docker-compose.yml` today, can count as a login, and did in the test. It will
  point at `postgres` instead.
- No connection pooler can sit between the services and Postgres.
- Creating the trigger takes a superuser, so the migration that adds it cannot run
  as a lesser owner. If the trigger itself fails, nobody can log in until a
  superuser connects with event triggers switched off.
- With an unsealed custody backend, a restart needs no human, so only the
  acknowledgement stands between a trip and carrying on.

**What it will not notice.**
- What a connection did while `apiserver` was stopped. The operator sees that there
  was one, not what it changed.
- A superuser who switches the trigger off, for one session or for the whole
  database, and is gone before the next check.
- Someone reading Postgres's files, copying them through the replication protocol,
  or connecting to another database on the same server. Sealing is the defence
  there, once the readable columns are gone.
- Failed password attempts.
- Misuse through `apiserver`'s own interface with a valid token. Grants and the
  audit log are the defence there.
- Someone using `brokerd`'s password, or a query of `brokerd`'s being refused,
  until `brokerd` makes the same checks.

**Status:** proposed; becomes standing when merged. Tracked in issue #84.

---

## 2026-12-22 — Sealed copies are written beside the readable columns first

**Every new fact, proposal and grant-request justification is stored twice: readable,
as before, and sealed. Only the check at start reads the sealed copy yet.**

**Context.** Search still runs in SQL over the readable columns. Sealing has to
be in place before search can move into memory, and older rows still have to be
sealed before the readable columns can go.

**What was decided.**
- *One sealed column per readable one*, each bound to its table, column and row.
  Embeddings are sealed like text, the stand-in ones included.
- *`apiserver` chooses the id of a row it seals*, because the value is sealed for
  that id. It used to be the database's default.
- *Without the vault key a write fails.* It never falls back to the readable
  column alone, which would look like an older row still waiting to be sealed.
- *`vault upgrade` adds a data key that is newer than the vault*, and refuses if
  anything is already sealed under it. `apiserver` never creates one.
- *`apiserver` seals older rows when it starts, then opens every sealed value and
  compares it with its readable one.* That a value is present is not enough: an
  `apiserver` left running while the vault is started again seals under a key that
  no longer exists. If any value is wrong, `apiserver` does not start, and it never
  replaces one itself: a difference can mean that someone edited the database, and
  the operator should see it.
- *A pass is only as good as the moment it describes.* Before the readable columns
  go, every process that writes has to be stopped, the check has to pass, and
  nothing may write between that and the change that drops them.

**Rejected alternative.** One sealed value per row, holding text, summary and
embedding together. It would hide whether a fact has a summary, but changing the
embedding model would mean rewriting the text as well, and point 5 of the sealed-vault entry
below already settled on columns.

**Accepted costs.**
- Until the readable columns are dropped, the sealed copy protects nothing.
- Storage for this content roughly doubles in the meantime.
- Every start reads and decrypts everything, and one wrong value keeps `apiserver`
  down until the operator has dealt with it.
- Someone reading the database can see whether a fact has a summary or an
  embedding.

**Status:** standing. Tracked in issue #85.

---

## 2026-12-22 — Only the owner can undo device enrolment, and a TOTP secret works only for its own device

**`chuvar_app` can no longer clear the enrolment latch, delete a reviewer device or
passkey, or change who a device belongs to. Each reviewer TOTP secret is sealed for
its own row and does not open on another.**

**Context.** The enrolment gate has to stay closed once any factor has been
enrolled (principle 12). No API route can reopen it, but `apiserver`'s database
login could: the blanket grant of the 2026-08-07 roles covered the latch and the
device tables as well. That login could also copy one device's sealed secret onto
another device, whose codes would then have come from the wrong phone.

**What was decided.** Take away every right on those three tables that no query
uses. Bind each secret to its row, as point 5 of the sealed-vault entry below
does for vault content. `vault init` binds the secrets an older version sealed,
once, and nothing accepts an unbound secret after that.

**Rejected alternatives.**
- *Accepting unbound secrets and binding them on first use*: whoever kept an old
  sealed value could put it on any row, and it would be accepted there.
- *Asking everyone to enrol again*: simpler, but a needless loss when the key to
  convert them is at hand during `vault init`.

**Accepted costs.**
- `chuvar_app` still adds devices and writes grants, because `apiserver` does. So
  this does not stop someone who holds its password from giving themselves
  authority. Detecting that is issue #84.
- `chuvar_app` can still blank a secret, which locks out a device that has no
  passkey.
- If a secret was already on the wrong row when `vault init` ran, it is bound there.

**Status:** standing; narrows the "full DML" given to `chuvar_app` by the
2026-08-07 roles entry, as the entry below does for the audit log.

---

## 2026-12-22 — The audit log is append-only for every service role

**No role a service connects as can update, delete or truncate `audit_log`.**

**Context.** The 2026-08-07 roles gave `chuvar_app` full DML on every table,
`audit_log` included, while the other two roles could only append to it. So the
process that writes most of the trail could also rewrite it.

**What was decided.** Revoke all three from `chuvar_app`. It keeps `SELECT`,
because it is the service that will read the trail. A test checks every
`chuvar_*` role, so a later role is held to the same rule.

**Rejected alternative.** A trigger that raises on update or delete would also
bind the owner, but the owner can drop the trigger, so it would add a step and
not a boundary.

**Accepted cost.** The owner's credential and a superuser shell can still change
the trail. Detecting that is issue #84.

**Status:** standing; narrows the "full DML" given to `chuvar_app` by the
2026-08-07 roles entry.

---

## 2026-12-22 — Sealed vault: how the 2026-08-01 commitment is built

**Fact content, summaries, embeddings, staged diffs and grant-request
justifications are sealed in Go under one vault data key. A root key wraps the
data keys; any single enrolled factor unwraps the root key; `apiserver` unlocks
at boot with a human present. Search moves into `apiserver`'s memory and ranks
only the facts a grant already permits.**

This entry settles the design, except for two points marked *proposed* below,
which wait for the operator's decision (note of 2026-12-22). **None of it is enforced by this entry**: until
the implementing changes land, fact content is stored readable, and the
"Status" line below says which parts have shipped.

**Context.** The 2026-08-01 entry committed to ciphertext at rest and left the
mechanism open. Checking that entry against the schema corrected two of its
assumptions:

- *"No plaintext debt is ever created"* was already false when it was written.
  It considered only vectors from a real embedding model, and none has been
  stored. But `facts.content`, `facts.summary`, the stand-in vectors in
  `facts.embedding` (next point), the generated
  `content_tsv` column with its index, `staged_diffs.content` and
  `grant_requests.justification` are readable columns today, so sealing needs
  a backfill, then a later and irreversible removal of the readable columns
  that also rewrites the tables: dropping a column in Postgres leaves its old
  bytes on disk.
- *The stand-in vectors are not harmless.* `embed.Stub` derives a vector from
  an unkeyed hash of the content, so anyone holding the vector can confirm a
  guess at the text. Vectors are sealed along with the text from the start,
  whichever embedder produced them.

It also answered one question the 2026-08-01 design left open: audit rows do
not carry fact content. Reads record fact ids and depths, commits record ids
and scopes; the remaining detail fields hold signing-policy, commit-signing
and credential metadata.

**What was decided.**

1. *Any one factor unlocks.* The everyday factor is the custody key
   (`internal/custody`); a generated recovery phrase is for break-glass only.
   A custody backend that is not sealed (`Sealed() == false`, such as the
   plaintext key file) is refused unless the operator overrides it for
   development, and an overridden deployment is not human-gated.
2. *Wrapped keys live in the database*, beside what they protect; the material
   that unwraps them never does.

   **Proposed, awaiting the operator's decision (2026-12-22):** no human-chosen
   passphrase wraps a key there, because a stolen copy of the database would
   then be open to offline guessing. This would replace the "master password"
   factor named in the 2026-08-01 trust-boundary entry; a passphrase may still
   protect the custody key's own file, which is not in the database.
3. *Unlock is a terminal prompt or 1Password.* There is no network unlock.
4. *`apiserver` seals existing rows at boot*, since it is the process that
   holds the key. `brokerd` never holds the vault key.
5. *Each sealed value is bound to its table, column and row*, so a ciphertext
   copied onto another row fails to open instead of disclosing one fact under
   another fact's scopes. It does not stop someone who can write to the
   database from editing the readable scopes or grants themselves; database
   roles limit that, and tripwires (issue #84) are meant to detect it.
6. *Plaintext is padded to 64-byte steps*, so a stored length gives a range
   rather than an exact size.
7. *Lexical ranking becomes BM25 with an English stemmer in Go*, replacing
   `tsvector`, checked against the SQL ranking on a fixed set of queries.
8. *One data key for the whole vault*, separate from the one for reviewer
   secrets.
9. **Proposed, awaiting the operator's decision (2026-12-22):** *retiring a
   wrapping keeps its row and clears its wrapped bytes.* The history survives,
   and the retired factor no longer opens the live database. Clearing cannot be
   undone. The retired factor still opens any older copy of that wrapping (a backup, the write-ahead
   log, a page not yet reused), and through it the same data key. Retiring is
   housekeeping, not an answer to a stolen factor: that needs a new root key,
   a new data key and the data sealed again, and even then the older copies
   stay readable to whoever holds both.
10. *The vault does not wait for a custody-held database password.* The
    2026-08-01 sequencing placed it after that work. Sealing is what reduces
    the value of that password, so waiting has the order backwards.

Scope filtering stays in SQL and stays first: the database returns the ids a
grant permits, and the in-memory ranker is handed only those.

Two details settled while building decisions 1 and 9: the recovery phrase is 160
random bits and is not put through a slow hash, which only helps secrets that can
be guessed; and there is no command that replaces the root key alone, because the
data keys under it would be unchanged and anyone who could open them still could.

**Rejected alternatives.**
- *Encrypting in the database (pgcrypto)*: keys would pass through SQL, logs
  and `pg_stat_activity` (AGENTS.md §3.5).
- *A keyed hash of the content in a column, for duplicate checks*: it would
  tell a reader of the database which rows hold equal content. Duplicate
  checks run in memory instead.
- *Requiring two factors to unlock*: losing either one loses the vault. For a
  single operator that is a likelier disaster than theft of one factor.
- *A separate vault process*: a second service to supervise, holding the same
  key and serving the same caller.

**Accepted costs.**
- A restart needs a human.
- Losing every factor loses the vault. The recovery phrase is the mitigation,
  and it works only if it is kept somewhere else.
- While unlocked, the key and the decrypted facts are in `apiserver`'s memory.
  Keys go into locked, guarded pages where the libraries allow it. The
  decrypted working set does not: at the scale planned for (about 154MB of
  vectors at 100k facts) it exceeds a typical locked-memory limit, so it can
  reach swap. No claim is made otherwise; encrypted swap is recommended.
- Someone reading the database still sees scopes, grants, subjects and labels,
  the audit log (including who read which fact id and when), timestamps, row
  counts, which fact replaced which, duplicate verdicts and the padded length
  of each value.
- Readable content outlives the readable columns wherever Postgres already
  wrote it: backups, write-ahead logs, dead row versions and freed disk
  blocks. Rewriting the tables clears the live files only. Sealing does not
  reach back into the rest.

**Status:** standing; supersedes the 2026-08-01 entry's timing and its "no
plaintext debt" assumption, not its commitment. Shipped so far: the design,
binding values to their place (used so far for the wrapped keys and the reviewer
secrets), keys in locked memory, a choice of custody backend for `apiserver`,
and the root key with its wrappings, recovery phrase and `vault` command,
covering the reviewer secrets, and sealed copies of new content beside the
readable columns. Fact content is still readable. Tracked in issue #85.

---

## 2026-08-13 — mcpserver's residual database credential is closed: an agent-class HTTP token replaces `DATABASE_URL`

**`mcpserver` — the process an agent host spawns, the least-trusted binary in the launch
topology — no longer holds `DATABASE_URL` or any other database credential. It authenticates
to a new, agent-only HTTP listener with a revocable agent-class token
(`agent_tokens`, structurally distinct from `reviewer_tokens`), and its identity is resolved
server-side from that token on every request rather than self-declared via `MCP_SUBJECT` at
launch. This closes ticket E3, the last item the 2026-08-01 trust-boundary decision
(`docs/capability-broker.md`) named as debt rather than precedent.**

**Context.** Every prior root-of-trust removal (least-privilege database roles, files-over-env
credentials, sealing) narrowed what a credential inside `mcpserver`'s process tree could *do*.
None of them removed the credential itself: an agent host spawning `mcpserver` still handed it
a live connection string, and anything holding that string could run arbitrary SQL as
`chuvar_agent` regardless of what the role's grants said — the role narrows the blast radius of
misuse, it doesn't remove the ambient reach. Landed as four PRs: (1) the `agent_tokens` table,
store methods, and a human-gated `POST /api/agent-tokens` mint surface; (2) `/api/agent/*` —
search, proposals, grants, grant-requests, whoami — behind `requireAgentAuth`, served on its
own listener (`CHUVAR_AGENT_ADDR`); (3) `internal/agentclient`, a typed HTTP client with a
distinct `ErrUnauthorized` for boot fail-fast; (4) the cutover — `mcpserver`'s production
imports are now only `agentclient`, `config`, `mcptools`, and stdlib; `db.Open`, `store.New`,
`bouncer.New`, `embed.Stub`, and `MCP_SUBJECT` are all gone from it.

**Rejected alternatives.**
- *A `kind` column on `reviewer_tokens`, distinguishing agent tokens from reviewer tokens by
  value rather than by table.* Rejected: the boundary between "can authenticate as a reviewer"
  and "cannot" would become a `WHERE kind = 'reviewer'` clause that every reviewer-token lookup
  has to remember to add. Forget it once, in one query, and an agent token authenticates a
  human-gated mutation — a single missed predicate away from the exact self-escalation the
  agent/reviewer split exists to prevent. A separate table with its own hash namespace makes
  that class of mistake structurally impossible rather than a discipline to maintain: a lookup
  against `reviewer_tokens` simply has no row an agent token could ever match.
- *Reusing the reviewer listener, gated purely by `requireAgentAuth`'s own check.* Rejected as
  the sole layer: auth alone already rejects a reviewer token presented to `requireAgentAuth`
  and an agent token presented to `requireAuth` (they don't hash-match anything in the other's
  table), but a single listener still means a confused or compromised agent process can *reach*
  every reviewer route at the network layer and only fail there. A second bind address closes
  that at the layer below auth, so a network-level mistake (a proxy misconfigured to forward
  the wrong path, a firewall rule that's broader than intended) fails closed instead of relying
  on the application-layer check alone to catch it every time.
- *A conditional strong-factor gate on minting an agent token, matching `createToken`'s
  bootstrap carve-out for the very first reviewer token.* Rejected: `createToken` needs a
  carve-out because a fresh deployment has no enrolled factor yet to prove anything against,
  and without one the operator could never mint their first device. No equivalent bootstrap
  problem exists here — minting an agent token always happens from an already-authenticated,
  already-enrolled reviewer session, since reaching `POST /api/agent-tokens` at all requires a
  reviewer bearer token in the first place. An agent-class token is pure standing authority
  handed to a long-running, unattended process with no human-presence check of its own once
  minted, so the moment of minting it is the one point a human factor can be demanded — a
  factorless bootstrap token must not be able to mint itself, or another agent, a standing
  credential.

**Accepted costs.**
- A second bind address and a second `http.Server` to operate, monitor, and secure —
  `CHUVAR_AGENT_ADDR` alongside `HTTP_ADDR` — rather than one listener doing double duty. A
  Unix-domain socket with `0600` permissions would tighten this further (no network-layer
  reachability at all, not just a different port) but is not implemented; noted as future
  hardening, not done here.
- Embedding stays a server-side call inside the same request that checks and re-checks granted
  scope (`agentSearch` in `internal/api/agent_routes.go`, byte-for-byte mirroring
  `read_with_scope_check.go`'s sequence) rather than moving to the client. This was necessary,
  not incidental: the revoke-during-embed re-check — re-fetching granted scope depths *after*
  `Embed` returns, to catch a grant that expired or narrowed while the embed call was in flight
  — is only a real guarantee if the whole embed-then-search sequence runs atomically from the
  caller's perspective inside one server-side handler. Splitting it across the HTTP boundary
  (client embeds, or client passes down a pre-fetched scope snapshot) would reopen exactly that
  race and turn the re-check from an enforced property into an advisory one. The cost is a
  second copy of that sequence's types and helpers in `internal/api/agent_routes.go`, deliberately
  duplicated from `internal/mcptools` rather than shared, until a later PR deletes the
  `mcptools`-side copy once nothing but this HTTP surface serves it.
- `chuvar_agent`, the least-privilege database role `mcpserver` used to connect as, is not
  dropped. Nothing connects as it now — `mcpserver` holds no database credential at all — but
  removing a cluster-global, stamped Postgres role is its own migration with its own risk (a
  same-named future role colliding, a deployment caught mid-upgrade), while a dormant `NOLOGIN`
  role nothing can authenticate as carries no standing risk of its own. Per the deletion test:
  removing it today changes nothing about what's possible, only tidiness. Left for a deliberate
  future PR rather than folded into this one.

**Status:** standing.

---

## 2026-08-09 — WebAuthn passkeys ship as an additive second factor alongside TOTP

**Reviewer authentication gains passkeys (WebAuthn, issue #70): a second
enrollable factor accepted everywhere a TOTP code is accepted today — the
approval-granting mutations and `createToken`'s conditional enrollment gate.
Additive, not a replacement: TOTP keeps working unchanged, and retiring it is
a separate, future decision this entry deliberately does not make.**

**Context.** The 2026-07-30 entry below records TOTP as an interim stopgap
"superseded when WebAuthn/passkey reviewer authentication ships." Passkeys
now ship, but they do not supersede TOTP yet — they sit beside it. Ceremony
rules: registration is gated by a factor the calling reviewer token has
*already* enrolled (a valid TOTP code, or an assertion of an existing
passkey), with **no factorless carve-out of any kind** — the bootstrap token
and pre-`reviewer_totp` tokens can never mint themselves a passkey, because
`createToken` enrolls TOTP on every token it mints, so every legitimate
device already holds a factor to prove. `createToken`'s deployment-wide
ever-enrolled gate counts both factor kinds, monotonically (revoked rows and
revoked credentials still count). Challenges are server-side, single-use,
short-expiry; RP ID/origin derive from the one configured CORS origin; a
regressed sign counter is treated as a cloned-authenticator signal and
revokes the credential in the same statement — fail closed, not a log line.

**Rejected alternatives.**
- *Replace TOTP outright.* Rejected for now: it turns a factor addition into
  a forced migration for the existing enrolled deployment, and retirement
  deserves its own decision once passkey coverage is proven in practice.
- *A first-passkey carve-out (no factor needed when the caller has none).*
  Rejected in review, twice-over: scoped per-token it never closes for the
  structurally-factorless bootstrap token, handing whoever holds that bearer
  token a self-service path to a credential that passes every strong-factor
  gate — precisely the self-escalation the second factor exists to stop.
- *A separate WebAuthn-only origin/RP configuration.* Rejected: "which origin
  is real" must have one answer (`CORS_ALLOWED_ORIGIN`), not two that drift.

**Accepted costs — stated honestly.** While TOTP remains equally sufficient,
the factor set's phishing resistance is bounded by TOTP's, not WebAuthn's: a
reviewer who can be phished for a code can still be phished for a code, and
an attacker who obtains a TOTP secret at enrollment time (it is displayed
once, as an otpauth:// URI) can still mint valid codes without hardware. The
full property issue #70 aims at — a second factor that shell access to the
reviewer's environment can never reproduce — therefore arrives only when
TOTP is retired; until then passkeys raise the ceiling, not the floor. Also
accepted: the break-glass "every enrolled device is lost" reset now has two
things to clear (TOTP secrets *and* passkey credential rows), and the
recovery docs carry that complexity.

**Status:** standing. TOTP retirement: open, tracked against issue #70.

---

## 2026-08-08 — UI feature components split into hook / view / page

**Every frontend feature splits into a data hook, a presentational view, and a
thin page that wires them together — no other shape for new UI work.**

**Context.** Two existing screens (`Grants`, `StagedDiffs`) were single-file
blobs mixing fetching, state, guard prompts (`confirm`/`prompt`), and JSX.
Testing them required mocking the network inside a component test. PR #56's
review of the token-enrollment UI made the fix concrete and reusable: split
into `use<Feature>.ts` (fetching, state, domain rules, guard ceremonies —
data-centric, no JSX), `<Feature>View.tsx` (props in, JSX out, no imports from
`api/`), and `<Feature>.tsx` (layout plumbing only, stays thin or the split
has failed).

**Rejected alternatives.**
- *Classic container/presenter split* — rejected as the wrong frame now that
  hooks exist: a component whose only job is holding state and passing props
  down is a layer with no behaviour of its own once a hook can hold that
  state directly. The hook *is* the container.
- *Leave `Grants`/`StagedDiffs` as-is and only apply the standard to new
  code* — accepted as the practical starting point (see costs below), not
  rejected outright.

**Accepted costs.** `Grants.tsx` and `StagedDiffs.tsx` predate the standard
and were not retrofitted immediately; they're tracked for a follow-up rather
than blocking the standard's adoption. New work must not copy their shape.
Split further (separate layout components, shared primitives) only once a
second real consumer exists — not preemptively.

**Status:** standing.

---

## 2026-08-07 — Least-privilege database roles

**Three Postgres roles, not one: an owner that can run DDL, an app role that
can't, and a narrower agent role that can't even read what it just wrote.**

**Context.** Through v0, every service connected to Postgres as the same
owner-privileged credential. Anything holding `DATABASE_URL` — including
`mcpserver`, the process that runs inside an agent's own tree — could
`INSERT INTO grants` directly and mint itself every scope, with a matching
(self-authored) audit row. That defeats the consent model in two SQL
statements, and no API-layer control would ever see it happen.

`chuvar_agent` (used by `mcpserver`) can read grants/scopes/facts, append to
`audit_log`, and stage diffs and grant requests — but cannot write `grants`,
cannot read `reviewer_tokens` or `data_keys`, cannot read *other subjects'*
staged proposals, and holds only column-level `SELECT` on its own inserted
rows (just enough to learn the row's own id, nothing else — Postgres requires
`SELECT` on every column a `RETURNING` clause reads, so narrowing that
clause required narrowing the grant too). `chuvar_app` (used by `apiserver`)
gets full DML but no DDL. Only `cmd/migrate`, run by the operator, holds the
owner role.

**Rejected alternatives.**
- *OS-user separation per service* — considered as part of the broader trust-
  boundary question and rejected: policy-fragile on Linux, the wrong tool on
  macOS, and hollow under Docker (the `docker` group is root-equivalent, and
  `docker exec` into the Postgres container yields a passwordless superuser
  shell regardless of which OS user launched it).

**Accepted costs.** This converts *ambient reach* (any process holding the
env var can do real damage) into an *attack-shaped action* (`docker exec` on
a single-user host still yields a superuser shell — this doesn't prevent
that, and isn't claimed to; detecting that class of access is separate,
not-yet-shipped tripwire work). Roles are cluster-global, not per-database:
the migration refuses to run if a same-named, differently-stamped role
already exists, so two Chuvar databases can never silently collide on
credentials — but this pushes a one-time manual provisioning step (setting
each role's login password) onto every deployment; the roles arrive unusable
by design rather than defaulting to something that "just works" insecurely.

**Status:** standing.

---

## 2026-08-07 — Credentials come from files, not the environment

**Every required credential is read from a `0600` file via a `<KEY>_FILE`
convention, in preference to a same-named environment variable.**

**Context.** An environment variable is readable via `/proc` by anything
running as the same OS user, is inherited by every child process, and can
turn up in crash dumps. A file read once at process boot is narrower on all
three counts, and matches how systemd, Docker, and Kubernetes already expect
secrets to arrive. `config.Secret` now prefers `<KEY>_FILE` (refused if
group- or other-readable) over plain `<KEY>` for `DATABASE_URL`,
`CHUVAR_API_TOKEN`, and `REVIEWER_BOOTSTRAP_TOKEN`.

**Rejected alternatives.** Not recorded as a distinct considered option in
the source material beyond "keep using plain env vars" — rejected for the
reasons above (ambient, inheritable, crash-dump-visible).

**Accepted costs.** Plain `<KEY>=` still works for local development, which
means the weaker path remains available and isn't removed — a deliberate
trade of rigor for onboarding friction at dev-loop scale. The Postgres owner
password specifically still has a checked-in fallback
(`${CHUVAR_DB_PASSWORD:-chuvar_dev_only}` in `docker-compose.yml`) that is
explicitly *not* treated as a secret — it exists so a fresh clone runs with
zero setup, on the understanding that anyone relying on it in a real
deployment has skipped a required step.

**Status:** standing.

---

## 2026-08-02 — Launch topology: exactly one binary migrates

**`cmd/migrate` is the only binary that holds schema-DDL authority. Every
other service — `apiserver`, and especially `mcpserver`, which runs inside an
agent's own process tree — verifies the schema on boot and refuses to start
if it's behind, but never applies a migration itself.**

**Context.** `mcpserver` originally could migrate the schema it ran against.
An agent-side process silently applying DDL is how a migration ends up run
by whoever happened to launch a tool first, with no operator in the loop and
no clear record of who did it. Splitting migration authority out entirely
means the least-trusted of the project's binaries (the one launched by an
agent host) can't alter the shape of the database it reads and writes, only
refuse to run against a stale one.

**Rejected alternatives.** Not recorded as a distinct considered option
beyond the prior status quo (any service migrates its own schema on boot) —
rejected for the reason above.

**Accepted costs.** A fresh deployment requires an explicit operator step
(`go run ./cmd/migrate`) before anything else will start; there's no
"first service up just handles it" convenience anymore. This is treated as
the correct trade, not a gap.

**Status:** standing.

---

## 2026-08-01 — Trust boundary: the process boundary, rooted in a human-present unlock

**The enforcement boundary is the process boundary of Chuvar's own services,
rooted in a human-present custody-unlock ceremony — not the REST API alone,
and not an OS-user split. The database sits *inside* that boundary: reaching
it directly from agent context is by definition an attack, not a supported
path.**

**Context.** This resolves the project's own "state the threat model" gap.
The load-bearing distinction is between **ambient reach** — authority
exercisable through a legitimate, discoverable interface (a readable env
var, a checked-in secret, an open port) — which must be zero, and
**attack-shaped actions** — `docker exec` into the DB container, reading
`pgdata` bytes directly, ptracing a daemon — which are not something a
well-behaved agent spontaneously does, are refusable by an aligned one, and
are the correct target for tripwires rather than prevention. Locally, the
adversary is an instruction-following agent that is confused, prompt-
injected, or simply over-diligent, running as the operator's own OS user,
plus commodity exfiltration malware; in a hosted/cloud deployment the bar
rises to a sophisticated targeted attacker, and the design must not foreclose
defending against that harder case later.

**Rejected alternatives.**
- *OS-user separation* — rejected: policy-fragile on Linux, the wrong tool on
  macOS, and hollow under Docker (the `docker` group is root-equivalent, and
  `docker exec` into the Postgres container yields a passwordless superuser
  shell regardless of OS user).
- *Credential custody alone as sufficient* — rejected: Postgres's own
  on-disk data lives under the same OS user as everything else, so
  restricting who *holds a connection string* doesn't address someone
  reading the database's raw files off disk. This is what forced the
  sealed-at-rest commitment below rather than stopping at role-based access.

**Accepted costs.** Tripwires are fail-closed by design: a detected
attack-shaped action means an outage — zeroize data-keys, seal, halt,
require human re-unlock — never just a log line, which means legitimate
operators can be locked out by a false positive and must accept that
trade. As of this decision, `mcpserver` still holds a live `DATABASE_URL`
inside the agent's own process tree (removing that dependency is separate,
not-yet-shipped work) — stated here explicitly as **debt, not precedent**:
no new root of trust may be added to any agent-reachable environment on the
strength of this one being tolerated.

**Status:** standing; the boundary is *stated*, not yet fully *enforced* —
the zero-ambient-authority floor (DB credential fully out of agent reach,
custody-held secrets) is still landing incrementally.

---

## 2026-08-01 — Sealed vault committed: ciphertext at rest, local and cloud

**Fact content, embeddings, and staged diffs are committed to being
ciphertext at rest, in both self-hosted and hosted deployments. The consent
plane — grants, scopes, audit log — stays plaintext, because it has to
remain directly SQL-enforceable.**

**Context.** Chuvar asks users to centralise exactly the kind of personal and
organisational knowledge a data thief wants; that centralisation obliges an
at-rest posture that beats the scattered status quo it replaces, not merely
matches it. Two concrete findings closed off the middle ground of "encrypt
the fact text, leave the embedding vectors plaintext": (1) short, atomic,
self-contained facts — exactly Chuvar's shape — are close to the worst case
for embedding-inversion attacks (the vec2text family), especially against an
embedding model an attacker can obtain and train against; (2) the lexical
search column (`content_tsv`) is a Postgres generated column derived from
the plaintext content, so encrypting the text breaks keyword search outright
regardless, which already forces a retrieval-engine rework. Once that
rework is unavoidable, the real choice was plaintext-at-rest vs.
sealed-at-rest, and sealed won.

**Rejected alternatives.**
- *Encrypt fact text only, leave embedding vectors in plaintext* — rejected
  per the inversion-attack finding above; a plaintext vector for a short,
  atomic fact is not meaningfully less exposed than the plaintext fact
  itself.
- *Leave everything plaintext, rely on access control alone* — rejected as
  inconsistent with the centralisation-obliges-protection reasoning above
  and with the trust-boundary decision the same day.

**Accepted costs.** Retrieval (vector scan, lexical index, RRF fusion) has to
move into service memory behind the unlock ceremony rather than staying
declarative SQL — verified feasible on the actual target hardware (a
Raspberry Pi–class ARM host) at up to roughly 100k facts before an
in-memory flat scan needs anything fancier. The scope-filter-before-ranking
security invariant has to be re-implemented in that in-memory path rather
than relying on a `WHERE` clause, which is restated explicitly rather than
assumed to carry over. This was sequenced deliberately *before* the real
embedding model ships (only a stub embedder exists at decision time), so no
plaintext-vector debt is ever created in the first place — the harder
version of this migration (redacting an existing plaintext corpus) is
avoided by timing, not solved.

**Status:** standing; design commitment made, implementation (ticket-tracked)
in progress as of this log's migration date. *Update 2026-12-22:* the
mechanism is settled, and two assumptions above are corrected; see the
2026-12-22 entry.

---

## 2026-07-30 — TOTP is an interim second factor, not the final answer

**Approval-granting mutations (approving a grant request, creating a grant
directly, approving a staged diff, renewing a grant) require a device-local
TOTP code on top of the bearer token — explicitly as a stopgap, not a
replacement for per-reviewer hardware-backed authentication.**

**Context.** A bearer token alone is readable by anything with shell access
to the environment holding it, including a compromised or over-diligent
agent session — TOTP adds a factor a compromised session cannot itself
produce. The enrollment gate is designed to be permanently closable rather
than silently reopenable: the count of enrolled devices includes *revoked*
rows, so an attacker who can revoke a device cannot reopen the gate that
way, and there is deliberately no API path to reset it — only a documented,
non-audited break-glass database procedure for the case where every
enrolled device is genuinely lost.

**Rejected alternatives.** Not recorded as a distinct considered option
beyond "keep the single shared bearer token as the only gate" (already
addressed by the 2026-07-26 per-reviewer-tokens decision below) — TOTP was
added as the next layer on top of that, not a replacement for it.

**Accepted costs — stated honestly as a stopgap.** An earlier version of
this feature's documentation claimed a factor "a shell-access attacker alone
cannot produce" while the TOTP secret itself sat plaintext one loopback
database connection away — that was an aspirational security claim ahead of
what the mechanism actually delivered, corrected once flagged. TOTP secrets
are now sealed at rest under a custody-held key (landed 2026-08-02), but the
underlying gap this stopgap exists to eventually close — real per-reviewer
hardware-backed authentication (WebAuthn/passkeys) — remains open. This
entry records both what TOTP buys and the bar it does *not* meet. It raises
the cost of a stolen bearer token: once any device is enrolled, the token
alone can no longer mint a new reviewer credential and self-enrol. But it is
still a shared-secret code, not a possession- or biometric-backed factor —
and revoking a device never reopens the enrollment gate, because revoked
rows still count toward "ever enrolled", precisely so an attacker who
revokes real devices cannot reopen it that way.

**Status:** standing as an interim stopgap; superseded when WebAuthn/passkey
reviewer authentication ships (tracked, not yet landed as of this log's
migration date). *Update 2026-08-09:* passkeys shipped **additive**, not as a
replacement — TOTP stands, and its retirement is still open; see the
2026-08-09 entry above for what shipped and the honest gap that remains.

---

## 2026-07-27 — Signing requirement is repo policy; unsigned proceeds emit an exception record, not an authorization

**Whether commit signing is required is a human-set, calm-time repository
policy (`required` / `preferred` / `off`) — never a runtime grant an agent
can request. When the signing backend is unreachable under `preferred`,
proceeding unsigned writes a local, later-reconciled exception record; it is
never authorized in the moment.**

**Context.** This followed directly from rejecting a specific earlier
proposal (below). Repo policy moves the decision of "is unsigned ever
acceptable here" from mid-session, under time pressure, made by whoever is
tired, to a deliberate choice made calm and in advance. Under `required`
there is no live mechanism to proceed unsigned at all — the agent blocks and
the work waits.

**Rejected alternatives.**
- ***A `git.sign.bypass` grant** — scoped, time-boxed, audited, revocable,
  exactly like every other grant in the system — proposed and then rejected
  the same day. It fails on three counts: (1) a broker-issued bypass cannot
  cover the case where the broker itself is unavailable, which is precisely
  the scenario that motivates wanting a bypass in the first place — the
  mechanism is structurally absent exactly when it would be needed; (2) it
  is an attractive nuisance — an agent under pressure requests it, a human
  under pressure approves it, and an emergency escape hatch quietly becomes
  a supported feature; (3) it launders the signal — today an unsigned commit
  means something broke and a human should look at it, but as a *granted*
  bypass, unsigned commits would read as intentional and authorized, and
  nobody would investigate. That is a net loss of observability, the
  opposite of the goal.

**Accepted costs.** Under `preferred`, the system relies on the exception
record actually being produced and actually being reconciled later — it is
an audit artifact, not a live control, and (unlike a real grant) there is no
enforcement preventing an agent from proceeding unsigned and simply failing
to write the record honestly. This is accepted because it is still strictly
better than the alternative it replaces: it degrades to *legible* absence of
a control rather than to a disguised one.

**Status:** standing.

---

## 2026-07-26 — Per-reviewer device tokens replace the shared bearer secret

**Approval-side authentication moved from a single shared bearer token to
individually issued, individually revocable per-reviewer device tokens.**

**Context.** A single shared secret means every approval action is
attributable only to "whoever had the token," which doesn't hold up against
this project's own principle that actor identity must derive from an
authenticated credential, not a claim in a request body. Per-device tokens
make `decided_by`/`approved_by`/`revoked_by` mean something real, and make
losing one device a narrow, individually-revocable event instead of a
whole-system secret rotation.

**Rejected alternatives.** Not recorded as a distinct considered option
beyond the prior status quo (one shared bearer secret for all approval
calls) — rejected for the reason above.

**Accepted costs.** This is the layer the 2026-07-30 TOTP decision above
builds on top of, not a complete answer on its own — a stolen device token
is still just a bearer credential until the second factor lands.

**Status:** standing.

---

## 2026-07-25 — sqlc over an ORM for the store package

**Hand-written SQL, typed via [sqlc](https://sqlc.dev) code generation, not
an ORM (`ent`, `gorm`, etc.) — landed as a pure internal swap with no public
API change.**

**Context.** Raw SQL strings scattered through the store package had been
flagged as a maintainability smell. The migration to sqlc was deliberately
scoped so that `Store`'s public method signatures and hand-written Go types
never changed — nothing downstream needed touching — which is also why it
landed as a standalone PR appended after the rest of a stacked series rather
than threaded through it: a pure implementation swap creates no rebase
dependency on anything else.

**Rejected alternatives.**
- *An ORM (ent/gorm-class tool)* — rejected specifically to keep hand-tuned,
  performance- and security-sensitive queries under direct control: the RRF
  hybrid-retrieval fusion query and the scope-visibility CTEs (which
  implement the "filter before rank" security invariant) are exactly the
  kind of query an ORM's abstraction layer tends to fight rather than help
  with.

**Accepted costs.** sqlc analyzes queries against a live database rather
than parsing schema statically, because its static parser doesn't understand
pgvector's `vector` type or the `<=>` operator (they come from the
extension, not core Postgres) — so regenerating code requires a running,
migrated Postgres instance, not just a checkout of the repo.

**Status:** standing.

---

## Jul 2026 — Naming: "Chuvar" replaces the working title "Memory Vault"

**The project's name is Chuvar.** The repo, Go module path, and all forward
documentation were renamed from the "Memory Vault" working title used during
early design and the first build.

**Context.** "Memory Vault" was always a placeholder used to get design work
started; once a real name was chosen it was front-loaded through the history
rebuild that was already underway for review reasons — the rebuilt commits
carry the final name in their content rather than being renamed in a
dedicated follow-up change, and the standalone rename PR that had been
planned turned out to have nothing left to do. References to "Memory Vault"
that survive in older commit messages and early design material are
deliberately left alone as historical context.

**Rejected alternatives.** Not recorded — this entry records the rename
itself (what changed and when), not a naming-options bake-off.

**Accepted costs.** Early design documentation written before the rename
still refers to "Memory Vault"; that's treated as historical context to
leave alone; not a naming inconsistency to hunt down and fix retroactively.

**Status:** standing.

---

## Jul 2026 — License: Apache-2.0, whole repo, unrestricted, forever

**The entire project is Apache-2.0 licensed — no gated `ee/` directory, no
separate private companion repo, no time-limited or revenue-threshold
clause.**

**Context.** Decided by walking through recent precedent rather than
first-principles license theory: Temporal reached a multi-billion-dollar
valuation on a permissive license, with hosted-cloud revenue doing the
earning, in the same era that Redis's move to a source-available,
usage-restrictive license drove every major hyperscaler to Valkey — a
community-governed fork with no commercial relationship back to Redis. The
restrictive license didn't protect the revenue it was meant to protect; it
handed the distribution channel to a fork. Chuvar's shape — an opinionated
product, not a generic infrastructure primitive like a cache or a search
index — was judged closer to the Temporal precedent, which was the deciding
factor over a stronger-but-probably-unnecessary copyleft-style license. The revenue plan that follows from this, in likely
order: hosted SaaS first, support contracts second, enterprise-only features
only once real demand from (1) or (2) names one — nothing in the free
edition is deliberately withheld today.

**Rejected alternatives.**
- *AGPL or a source-available "strip-mining protection" license* — rejected
  per the precedent reasoning above.
- *A split repo (public core + private/gated enterprise directory)* —
  rejected on "trust is core, and there's nothing to hide under this license
  model anyway"; also rejected as complexity to pay for speculatively, ahead
  of any customer need that would justify it.

**Accepted costs.** No enterprise-tier revenue lever exists yet, and none
is being built ahead of a real, demonstrated need for one — meaning the
project accepts near-term revenue optionality it does not currently need
in exchange for not building and maintaining speculative gated
infrastructure.

**Status:** standing.

---

## Jul 2026 — Postgres + pgvector as the sole source of truth (Community Edition)

**Facts, scope tags, grants, audit log, and embeddings all live in one
transactionally-consistent Postgres database. No external vector database
(Pinecone, Qdrant, etc.) is a dependency of the Community Edition's source of
truth. Retrieval is hybrid: `tsvector` keyword search fused with pgvector
cosine similarity via Reciprocal Rank Fusion (RRF), implemented in SQL.**

**Context.** Every core operation here — "everything readable under grant
G," a complete audit trail, clean revocation — is deterministic and
relational; fighting an approximate-nearest-neighbor-first engine to
recover exactness would be working against the tool. Embeddings are also
lossy, model-specific, and go stale whenever the embedding model changes,
while canonical text and metadata are portable indefinitely — the dependency
direction has to point from text to vectors, never the reverse, and a
pluggable external vector store as the source of truth would invert that.
At the actual scale in play (thousands to low tens of thousands of personal
facts, not hundreds of millions of records), exact cosine similarity over
the full set costs single-digit milliseconds — the scale that would justify
a dedicated vector database doesn't exist here. Community Edition also
cannot carry a hard dependency on someone else's proprietary managed cloud
without contradicting both the open-core model and the project's own
data-portability pitch. Critically, **scope filtering happens in the SQL
`WHERE` clause before similarity ranking** — this is a security property
(an ungranted fact must never enter the candidate set at all), not merely a
performance choice, and a specifically-examined competitor codebase's
external-vector-store escape hatch was found to regress exactly this
property (filter-after-rank instead of filter-before-rank) — direct evidence
for holding this line rather than a hypothetical risk.

**Rejected alternatives.**
- *A dedicated vector database (e.g. Pinecone) as source of truth* —
  rejected per the exactness, portability, scale-mismatch, and open-core
  reasoning above. Remains available only as an optional, pluggable
  `RetrievalBackend` implementation behind an interface, not a CE
  dependency.
- *ParadeDB / `pg_search` (BM25 via Tantivy inside Postgres)* — investigated
  and explicitly not adopted, for now: BM25's real advantages (inverse
  document frequency, document-length normalization) matter most on large,
  heterogeneous documents, whereas this corpus is thousands of short,
  fairly uniform, already-paraphrased facts, where plain `tsvector` plus
  vector similarity already covers the exact-term-vs-paraphrase split
  reasonably well; it is also a compiled Postgres extension requiring a
  blessed image or Helm chart, which cuts against "Community Edition runs on
  any Postgres"; managed-platform support for it was also observed to be
  inconsistent. A lighter-weight BM25 option is on the list to revisit only
  if a real corpus ever demonstrates retrieval quality, rather than fact
  quality, is the actual bottleneck.

**Accepted costs.** Retrieval logic lives as roughly a hundred lines of
hand-tuned SQL rather than behind a mature dedicated search product's query
language — accepted as the right trade at this project's scale and audit
requirements, revisited only if evidence says otherwise.

**Status:** standing.

---

## Jul 2026 — No direct writes: the staged-diff approval gate is the core differentiator

**The system exposes no deterministic write endpoint for memory. Every
proposed fact is staged as a diff and requires explicit human approval
before it commits to the canonical store.**

**Context.** A competitive survey of comparable memory-storage projects
found this gate has no real precedent in the space: every comparable system
examined commits proposed memory synchronously and deterministically, with
at most automatic merge/dedupe logic and no human-review checkpoint for a
contradictory or suspicious write. This is treated as the project's actual
wedge — not an implementation detail that happens to differ, but the reason
the project exists as something other than "another memory store." Painless
review is correspondingly treated as a first-class feature rather than a
checkbox, since it's the primary defense against a poisoned or manipulative
write actually being approved.

**Rejected alternatives.** *Direct, deterministic writes with automatic
merge/dedupe/conflict-resolution logic (the pattern every surveyed
comparable project uses)* — rejected as the default industry pattern this
project deliberately does not follow, for the reason above.

**Accepted costs.** Every write path is slower by construction — nothing
lands without a human approval step, which is a real throughput cost the
project accepts as the point, not a rough edge to be optimized away.

**Status:** standing.

---

## Jul 2026 — Bouncer pipeline built behind interfaces; Temporal deferred

**The write pipeline (`ingest → classify → dedupe → stage → approve →
commit`) is real, running code from the start — implemented as a plain Go
state machine over staged diffs, with `Classifier` and `Embedder` as
interfaces backed by naive/deterministic stub implementations. Temporal is
the intended long-term workflow engine for this pipeline but is deliberately
not stood up yet.**

**Context.** `Classifier` and `Embedder` are interfaces rather than bare
functions because a second, real implementation (a hosted model in
production; a tiny in-memory model was also used for prototyping) was
already known to be coming — this is the "the second caller is already
decided" bar for introducing an interface, not speculative abstraction
introduced just in case.

**Rejected alternatives.** *Standing up a real Temporal cluster for early
work* — rejected as premature for the stage the project was at; noted as an
explicit two-way door, deliberately left open rather than closed off, to be
revisited rather than built ahead of need.

**Accepted costs.** The bouncer's classify and dedupe steps run on stub
logic, not a real model, until that door is deliberately opened — an
explicit, documented placeholder rather than a hidden gap.

**Status:** standing; Temporal adoption and a real embedding provider remain
open, tracked, two-way doors — not yet exercised as of this log's migration
date.
