# Command line

`tax` is run from anywhere inside a business directory, the way `git` is
run from anywhere inside a repository, and finds the data root by the
`.tax/` directory. A PATH given to a command is relative to the current
directory, as to git, and is recorded relative to the data root. Every
command prints what it did or found; errors name the file or entry
concerned and what was expected. The terms used here
are defined in `doc/tax/layout.md`, `doc/tax/master.md`, `doc/tax/law.md`
and `doc/tax/entries.md`; the vault's side in `doc/vault/layout.md`.

Output comes in segments, a few lines under a bold heading or alone,
one blank line between segments. Colour follows `git status`: green for
what is staged and for a complete proof, red for a change that is not
staged, a failed proof and the place of a finding, yellow for a pending
proof, none for what is settled, such as an abandoned proof. Colour is
on when stdout is a terminal and `NO_COLOR` is unset or empty;
`tax --color=always` or `--color=never`, before the command, overrides
that. Errors go to stderr as `tax: ...`, uncoloured.

## Setting up

    tax init DIR

Creates the business directory as a template to fill in: `.taxignore`
empty, unless the owner already keeps one there; `.tax/` copied from the
skeleton the tool ships, `src/taxtool/skeleton/`, which holds
`README.md`, `master/` with every file of `doc/tax/master.md` and
`<replace>` wherever the owner has to supply a value, `law/` with the
categories and asset types, `templates/` with the blank parameter files
of `tax add` and `tax invoice render`, and `env/activate`; the vault's
home with one authority, `local` of type `local-hmac-sha256` with a
freshly generated key, so that sealing works from the first day without
a network; and `env/bin/tax`, a link to the command of the tool that ran
`init`. It ends with seal 1, made with that authority over `.tax/` alone,
so that the books start from a sealed baseline of the files as `init`
wrote them; like every seal, seal 1 covers a log, one `file-added` event
per skeleton file it sealed, in UTC since the business has no timezone
yet, so that no sealed change is without an event from the first seal
on. DIR may already hold the owner's files, which are untouched
and left out of that seal, so that they stay changes to classify like
any later file; it may not already hold `.tax/`. It asks nothing; the
owner edits the master files afterwards and `tax check master` says what
is still a placeholder.

    . .tax/env/activate

Sourced in bash or zsh, puts `.tax/env/bin/` on the PATH of that shell,
so that `tax` is the command from then on, as a Python virtual
environment's `activate` does, and `deactivate` restores the PATH as it
was. Run instead of sourced, it says so.

    tax init-env DIR

Rebuilds `.tax/env/` of the business directory DIR, and nothing else:
`activate` from the skeleton and `bin/tax` pointing at the tool that
ran the command. For when the tool or the business directory has moved,
or the directory was damaged; nothing in it is a record.

## Working

    tax status

Prints the newest seal with its time and the phase of each of its
proofs, complete, pending, abandoned or missing, read from the files in
the proof directories and not verified, since `status` is offline and
cheap and `tax check` verifies; then the seals the vault lists as
still having a pending proof, if any. Then the failure state, if anything
under `.tax/logs/` differs from the last seal without a staged
amendment, with the files and the way out, and nothing else; otherwise
the staged entries with their files, the staged removals, amendments and
plain files, the files staged but changed since, the unclassified
changes with the vault's kind of change, added, changed, deleted or
moved, which says whether `add`, `amend` or `rm` classifies it, and the
vault's own events since the last seal, an authority added, changed or
removed. The command fails only in the failure state and when the newest
seal cannot be read; a broken authority directory shows in the proof
phases.

    tax add document   FILES [--asset ENTRY] [--comment TEXT] [--name NAME]
    tax add invoice    --issued | --received --number N --date D
                       --counterparty ID --total AMOUNT [--currency C]
                       [--due D] [--asset ENTRY] [FILES] [--comment TEXT]
                       [--name NAME]
    tax add payment    --in | --out --category CAT --date D --amount AMOUNT
                       --account ID [--amount-eur AMOUNT]
                       [--counterparty ID] [--invoice ENTRY ...]
                       [--asset ENTRY] [FILES] [--comment TEXT] [--name NAME]
    tax add conversion --date D --from ACCOUNT AMOUNT --to ACCOUNT AMOUNT
                       [--to-amount-eur AMOUNT] [--transaction ID] [FILES]
                       [--comment TEXT] [--name NAME]
    tax add asset      --type TYPE --description TEXT --acquired D [FILES]
                       [--comment TEXT] [--name NAME]
    tax add KIND       --from-yaml FILE [any option of the kind]

    FILES = [--file-pdf FILE ...] [--file-txt FILE ...]
            [--file-xrechnung FILE ...] [--file FILE ...]

Stages one entry of the given kind. Every FILE is a path inside the data
root, and every file option may be repeated: `--file-pdf`, `--file-txt`
and `--file-xrechnung` add a file of that type, `--file` one of type
`blob`. A document needs at least one file. `--currency` defaults to EUR
for an invoice; a payment's currency is its account's, and a
conversion's two currencies are its two accounts'. `--amount-eur` is
required for a payment in another currency, `--to-amount-eur` for a
conversion into another currency, and both are refused otherwise.
`--category` is one of the categories of `doc/tax/entries.md` for the
payment's direction, and `--asset` is required with the categories
`asset-purchase` and `asset-sale`. The entry name is given with `--name` or
derived from the first file in the order given, and `--name` is required
when there is no file; `--name` may be the full name of a removed entry,
which adds it again. The command prints the entry name and its files; the
name is fixed from this moment, so other staged entries can refer to it
before the seal. A file of a new entry is one the vault reports as added
or moved, or one a seal already covers unchanged; a changed file is
refused, since what changed was something before and is amended as
that. A file already staged in another entry is refused, and so is a key
the master or law files do not define: a counterparty, an account, a
category, an asset type. A reference to an entry, an invoice or an
asset, is recorded as given and checked by `tax check`.

`--from-yaml FILE` takes the options from a YAML file instead. Its keys are
the field names of the kind in `doc/tax/entries.md`, `direction` with
`issued`, `received`, `in` or `out` where the kind has one, `files` as a
list of one-key maps from a file type to a path, `comment` and `name`.
An empty value is an absent option, and an option given on the command
line replaces the file's value. `.tax/templates/` holds one such file
per kind with every key empty, for the owner to copy and fill in. The
parameter file is read and not recorded; kept inside the data root it is
a change like any other, to be classified or deleted before the seal.

    tax add file PATH ... [--comment TEXT]

Stages a plain file the vault reports as added, or as moved, given by its
new path: the owner says that the file is what it looks like and belongs
to no entry. A changed or deleted file is refused here; it is amended or
removed below. Every change must be classified by one of `add`, `amend`
and `rm` before `tax seal` accepts it; nothing is sealed unexplained.

    tax rm KIND ENTRY --why TEXT
    tax rm file PATH ... --why TEXT

Stages the removal of an entry, with KIND one of the five kinds and
checked against the entry's prefix, or classifies a plain file the vault
reports as deleted. The removal of an entry does not look for what
refers to it, since that would mean reading every log; `tax check logs`
reports a removed entry that something still refers to, and the repair
is to add the entry again under its full name.

    tax amend KIND ENTRY FILES --why TEXT
    tax amend log LOG --why TEXT
    tax amend file PATH ... --why TEXT

Stages a change to what an earlier seal fixed, after the owner made it.
`amend KIND`, with KIND one of the five entry kinds, stages files of the
entry: each FILE is a file the entry names, edited in place, as an
unreadable scan replaced by a readable one, or a file the entry did not
name yet, which it names from then on. KIND is checked against the
entry's prefix, nothing else is read. The entry keeps its name, so
everything that refers to it still does; removing it and adding it again
would make a second entry and break every reference. `amend log` stages
an edit made in place to a log file under `.tax/logs/`, the emergency
repair of a log that a mistake made wrong to read; without it, a changed
log is the failure state. It reads the edited file first and refuses one
that is not a log of well-formed events, listing every problem as `check
logs` would name it, so that no seal records an amendment that check
would find malformed; what passes at staging is what gets sealed, since
`seal` refuses a staged file that changed since. `amend file` classifies
a changed plain file, a master file with a new account or a contract the
owner corrected. The next seal records `<kind>-amended` with the entry
and its files, `log-amended` with the log's path or `file-amended` with
the path, each with the reason, and covers the changed files; every
version before stays in the seals that covered it. An entry's fields are
not amended this way: a wrong fact is a new entry, and a field that is
nonsense as written is corrected with `amend log` on the log that holds
it.

    tax reset [PATH ...]

Removes the staged classification of the given paths, a move by either
of its paths, or of everything. A path that is not staged is passed
over, as `git reset` does; without paths the stage file is removed as it
is, even when it is damaged. The files themselves are untouched.

    tax reset --hard

Returns the business directory to the state of the last seal. Every file
the seal's tree lists is restored to the bytes the store holds for it,
whether it was edited or deleted since; log files the tree does not list
are deleted; `.tax/var/` is emptied. Owner's files the tree does not list
are left where they are, staged or not, and become unclassified changes:
`git reset --hard` would delete the staged ones, but git already holds
their bytes when they are staged and we do not, so deleting them would
lose them. A listed file whose bytes neither the store nor the file
holds is reported after everything else was restored, since the
directory cannot be returned to the seal without it. The state at an
older seal is not restored in place, since that would delete logs that
later seals sealed; it is read with `checkout`, into a separate
directory.

    tax check [master | law | logs | vault | seal SEAL]

Checks integrity: syntax, duplicates, and references that do not resolve.
Without an argument it runs every check below in this order and prints
every finding, with the file, entry or seal concerned and what was
expected.

`master` validates the master files against `doc/tax/master.md`: every
field present with an allowed value and no unknown one, no placeholder
left from `init`, no duplicate id, every period naming an address of
`addresses.yaml` with a `from` and no `to` before it, and the business
with an address in use. Each finding names the file and the key.

`law` validates the law files against `doc/tax/law.md`: the `in` and
`out` maps of categories, every category with a label and `requires`
absent or `asset`, every asset type with a useful life of whole years, no
unknown field, no duplicate key, and `asset-purchase` under `out` and
`asset-sale` under `in` present with `requires: asset`, since the tool
computes the register of assets from them.

`logs` checks every log in the version that is on disk, the one the
books use, amended or not; it reads no stage and no changes since the
last seal, which `tax status` reports and which no log records yet. It
walks the seals from the newest down, as `tax log` does, and when it
reaches the seal that added a log, it reads that log from `.tax/logs/`
and holds it to everything, so that each log is checked once and the
walk carries nothing. The log parses and holds events of known types
with the fields `doc/tax/entries.md` requires, their times ISO 8601
with an offset. Every event names a change that seal made as the event
says, an added path among its additions, a moved one among its moves
with that `from`, an amended or deleted one among its changes or
deletions, a `log-amended` one a log among its changes; and every
change a seal made is named by an event, except the log it added and
the vault's own files under `.tax/.vault/`, so that nothing is sealed
unexplained, from seal 1 on. The sealed older versions of a log are
history: preserved in the store, shown by `tax log` and `checkout`,
traceable through the `log-amended` events, and not judged again, so
that a finding is mended by amending the log. A log missing from disk
is a finding at its seal. With the entries come their rules: every id
refers to master data that exists, every asset type to a key of the law
files, and every category to one of the payment's direction; every
entry name refers to an entry that exists at the end of the logs and is
not removed, no name is added twice without a removal between, no
removed entry is still referred to, and no amendment names an entry
that does not exist at that point; and every file an entry names, in
its added or an amended event, is listed by the seal that covers the
log holding that event. Each finding names the log and the event, or
the seal for a change without an event.

The stage has no check of its own: `tax status` reports a staged file
that changed since staging, and `tax seal` refuses it.

`vault` is the vault's own verification of the whole history: every seal
record readable and naming its directory's id, the chain of previous
hashes unbroken, every tree object present and intact, every blob a tree
lists present and hashing to its name, and every proof verified against
the authority's material from its seal's tree. Findings name the seal,
and a proof that does not hold the seal and the authority. The pending
list of the vault's state is held against the proofs met on the way: a
seal with a pending proof that the list lacks is a finding, since `seal
complete` works from the list and would never reach it; so is a listed
seal whose every proof is complete or abandoned, which `seal complete`
drops; and a listed seal the chain from the newest does not reach. The
first of these is mended by hand, by the format `doc/vault/layout.md`
gives.

`seal SEAL` runs the `vault` check for one seal only: its record, its
tree with every blob, each of its proofs, and whether the pending list
agrees with them.

## Sealing

    tax seal

Refuses in the failure state, while any change is unclassified and while
any staged file has changed since staging. Otherwise turns the stage into
the events of one new log file, which needs the master files to pass for
the business's time zone, written under `.tax/var/` and renamed
into `.tax/logs/`, and asks the vault to seal, which scans, stores the
bytes of every listed file and the tree objects, writes the record and
asks every enabled authority. Prints the seal's id and what each
authority said: complete with its time, pending, or failed with the
reason. The stage is emptied only after the seal succeeds.

    tax seal complete [SEAL]

Asks the authorities of one seal, or of every seal the vault lists as
pending, to finish their pending proofs, and prints what each said.
Abandoned proofs are reported and not asked. A seal leaves the pending
list once none of its proofs is pending; a seal whose completion failed
stays on it.

    tax seal abandon SEAL AUTHORITY --why TEXT

Gives up one proof of one seal by writing the marker file next to it,
after which `complete` and `check` report it as abandoned, and the seal
leaves the pending list if nothing else of it is pending.

## Reading

    tax list [KIND] [--since DATE]
    tax show ENTRY
    tax export ENTRY DIR

`list` prints every entry, or every entry of one kind, in the order
added, from the logs. `show` prints one entry: its kind, fields, comment,
files with their sizes, its amendments, the seals that cover it, and the
events and master data that refer to it. `export` writes the files of
one entry into DIR under their file names, from the bytes in the store,
as the last event of the entry fixed them.

    tax log [--only-pending] [--files] [--no-pager] [PATH]

Prints the seals from the newest back, as git prints commits, one
segment per seal: its title in yellow, `seal 3  2026-12-11
18:24:41+00:00`, then a line per authority with its proof complete,
pending, abandoned or failed, a `---` line, the events of the log the
seal covers, each as its type and its fields, `no log` for a seal that
covers none, and the vault's own events, an authority added, changed or
removed; the changed paths of `--files` follow another `---` line. The
seals are walked from the newest down their `previous` links, one at a
time, and each is read against the one before: the log needs no index
to be found, since it is the one file under `.tax/logs/` that is new in
the seal's tree against the previous seal's, and the tree comparison
descends only into the listings whose digest differs, four for a path
by year, month and day. The proof phases are read with the authorities
as the seal's own tree lists them, so a removed authority still names
its proof. When stdout is a terminal the seals stream into `$PAGER`,
`less -FRX` when unset, so the walk pauses while the pager's pipe is
full and ends when the pager is quit; `--no-pager` prints directly.
`--only-pending` prints the seals the vault's state lists as pending,
the ones `seal complete` and `seal abandon` act on, loaded directly and
not walked. `--files` adds every path added, changed, deleted or moved
against the previous seal, from the same comparison, the log and the
authority files among them. With PATH, only the seals at which that
path changed, appeared or went away are printed, with that change under
each: the history of one file, decided per seal by a descent of the
path's depth into both trees.

    tax fifo [--year YYYY] [--currency CODE]

Computes the FIFO lots of `doc/tax/entries.md` from every log and prints,
per currency other than EUR, the lots still open at the end of the year,
the money pending conversion with its EUR value, every gain or loss
realised in the year with the payment or conversion that realised it and
the lots it consumed, and every amount in the year that no lot covered,
with its date and EUR value, as a finding. The year defaults to the
current one.

## Issuing an invoice

    tax invoice render --from-yaml FILE --to-xrechnung PATH

Writes the invoice described in FILE to PATH in the format the `--to`
option names; `--to-xrechnung` writes XRechnung XML, and a further format
is a further `--to` option, a PDF for a person for example. FILE's blank
form is `.tax/templates/invoice-render.yaml`: the counterparty invoiced,
the number, the dates, the currency, the account to be paid to, a note
and the line items. The seller is the business of `master/business.yaml`
with its address in force on the invoice date, the buyer the counterparty
with its address in force, both from the master files. The result is an
owner's file like any other, which `tax add invoice --issued` records
with `--file-xrechnung`; given the same `--from-yaml` and `--to` options,
that command renders and records at once. The PDF format and the
validation against the business rules are in `ROADMAP.md`.

## Authorities

    tax authority list
    tax authority add NAME --type local-hmac-sha256
    tax authority add NAME --type rfc3161 --url URL --chain FILE
    tax authority add NAME --type opentimestamps --calendar URL
                           --explorer URL
    tax authority disable NAME
    tax authority enable NAME
    tax authority rm NAME

`list` prints every authority by name with its type, whether it is
enabled, and its settings. `add` creates `.tax/.vault/authorities/NAME/`
with `authority.yaml` and the material, generating the key for
`local-hmac-sha256` and copying the chain file for `rfc3161`; an option
the type does not take, or one it needs and did not get, is refused by
name. `disable` and `enable` set the flag. `rm` deletes the directory;
the next seal records it as an authority removed, and the proofs it made
stay verifiable from the seals' trees.
