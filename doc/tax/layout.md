# Layout of a business directory

One directory holds everything about one business. The owner's files live
in it in any layout the owner likes. taxtool adds exactly two entries at
the top level, `.taxignore` and `.tax/`, and writes nowhere else. Inside
`.tax/`, the directory `.vault/` is the vault's home, described in
`doc/vault/layout.md`; the vault receives the data root and this home as
parameters and knows neither the name `.tax` nor taxes. The entries the
business records are in `doc/tax/entries.md`, the master data in
`doc/tax/master.md`, the categories and asset types in `doc/tax/law.md`,
the commands in `doc/tax/cli.md`.

    my_business/                          data root
      <anything>                          the owner's files, any layout
      .taxignore                          paths left out of seals
      .tax/                               written by taxtool
        README.md                         what this directory is
        master/business.yaml              the business, regime, time zone
        master/addresses.yaml             addresses, referred to by id
        master/counterparties.yaml        customers and suppliers
        master/accounts.yaml              accounts money is held in
        law/payment-categories.yaml       what a payment can be for
        law/asset-types.yaml              kinds of assets, useful lives
        logs/<YYYY>/<MM>/<DD>/log_<NNNNNN>.yaml   event logs
        templates/<kind>.yaml             blank parameters of tax add
        templates/invoice-render.yaml     blank parameters of a rendering
        var/stage.yaml                    classifications awaiting a seal
        var/<temporary>                   a log file being written
        env/activate                      puts `tax` on the shell's PATH
        env/bin/tax                       link to the tool's command
        .vault/                           the vault's home

## The owner's files

Any file or directory not named here belongs to the owner: documents,
contracts, spreadsheets, in whatever arrangement and under whatever names
the owner chooses. taxtool prescribes nothing about them and reads an
owner's file only when asked to add it as a document, see
`doc/tax/entries.md`. Every seal fixes the hash of every owner's file,
so a changed contract is as visible as a changed log.

`.taxignore` lists paths relative to the data root, one per line, exact
paths without globs. A listed file, or a listed directory with everything
below it, is left out of seals, and so is `.taxignore` itself, since a
sealed exclusion list would fix the names of the excluded things in every
seal. Listing a path is the same as keeping the file outside the business
directory, a convenience for files the owner wants nearby but not
tracked. `init` creates the file empty, or keeps the one the owner put
there first.

## taxtool's files

Everything taxtool writes is under `.tax/`, and all of it is sealed.
`init` writes it from `src/taxtool/skeleton/`, a directory in the tool
that mirrors `.tax/` with `README.md`, `master/`, `law/` and
`templates/` as they are on the first day, and seals it at once as seal
1, over `.tax/` alone: the owner's files already in the directory are
changes to classify, like every file that comes later. Seal 1 covers a
log like every seal, one `file-added` event per skeleton file, so that
every sealed change has its event from the first seal on.

`README.md` is one page for a person who opens the folder without the
tool: what the directories hold and how to verify a seal with standard
tools. `init` writes it.

`master/` holds master data, one YAML file per kind: `business.yaml` for
the business itself, `addresses.yaml` for the addresses it and the
counterparties use by id, `counterparties.yaml` for customers and
suppliers by id, `accounts.yaml` for the accounts money is held in by id.
`doc/tax/master.md` defines every field. A further kind of master data
gets a further file. Master data is edited in place by the owner and
validated by `tax check master`; an edit is a changed file, which the
owner stages with `tax amend file` before the next seal.

`law/` holds what the bookkeeping has to conform to and the owner does
not decide: `payment-categories.yaml`, the categories a payment can
belong to, named after the lines of Anlage EÜR, and `asset-types.yaml`,
the kinds of assets with their useful lives. `doc/tax/law.md` defines
both. `init`
writes them from the copies the tool ships, the owner edits them, a
useful life to what the adviser says or a type the business needs, and
`tax check law` validates them. A key a log refers to stays.

Every date and time taxtool writes for the owner is local to the
business's time zone: the day in a log path or a document entry, and
every `time` in a log, which is written as the local clock time followed
by its offset from UTC, as in `2026-11-30 18:02:11+01:00`, so that a
person reads the time as it was on the clock and a machine needs no zone
to interpret it. Changing the zone later changes nothing already written.
The vault's own seal records keep UTC, since their time is for the
authorities.

`logs/` holds the event logs, one file per seal. `tax seal` writes the
events it records as one file at `logs/<YYYY>/<MM>/<DD>/log_<NNNNNN>.yaml`,
where the date is the local day of the seal and `<NNNNNN>` counts the
files written on that day from `000001`, and seals immediately after. A
log file is complete when it appears, and it changes afterwards only by
an amendment the owner stages, which the next seal records as an event;
it is listed as a new file by the seal that follows it, and that seal is
the one that covers it. A seal that records no events writes no log. An event is
an action, something added, changed or removed, and carries the time at
which it was recorded. Each directory on the path holds at most one entry
per day, month or year, so no listing grows with the number of events.
The event types are defined with the things they act on;
`doc/tax/entries.md` defines them and the generic file events.

`templates/` holds the blank parameter files: one per entry kind, with
every option of `tax add` of that kind as an empty key, for the owner to
copy, fill in and pass with `--from-yaml`, and `invoice-render.yaml` for
`tax invoice render`. Nobody writes an event by hand; `tax seal` writes
them all from the stage.

`var/` holds what is not yet final: `stage.yaml`, the on-disk state of
the stage, the owner's classifications of the changes since the last seal
as they stand now, which `tax add`, `tax rm`, `tax amend` and `tax reset`
each read, change and write back, and the log file `tax seal` is writing
before it is renamed into `logs/`. Nothing in `var/` is a record: `tax
seal` turns the stage into the events of one log file and empties it, and
`doc/tax/entries.md` describes the loop. No tree ever lists `var/`, and
deleting it loses the stage and nothing else.

`stage.yaml` is written whole on every change, as `stage.yaml.tmp`
renamed over it, and is absent when nothing is staged:

    version: 1
    items:
    - kind: file
      path: notes.xlsx
      change: added
      sha256: 9f86...
      size: 1
      comment: supplier list
    - kind: file
      path: Rechnungen/2026/telekom-12.pdf
      change: moved
      from: Eingang/scan-0042.pdf
      sha256: 5e1a...
      size: 48213
    - kind: file
      path: .tax/master/accounts.yaml
      change: amended
      sha256: 2c26...
      size: 611
      why: new USD account
    - kind: file
      path: alt/entwurf.docx
      change: deleted
      why: draft superseded by Vertraege/buero-2027.pdf
    - kind: log
      path: .tax/logs/2026/12/10/log_000001.yaml
      sha256: 7d86...
      size: 1420
      why: amount of payments/2026/12/10/telekom-11 was 59.59, is 59.95

One list of items, each with its `kind`. A `file` is a plain file with
the vault's kind of change, `added`, `moved`, `amended` or `deleted`,
the file's SHA-256 and size at staging except for a deleted one, a
move's old path under `from`, and the owner's `comment` on an added or
moved file or `why` for an amended or deleted one. A `log` is a log
edited in place, with its digest at staging and the reason. Entries,
their removals and their amendments are further kinds in the same list.

`env/` is this machine's way to the tool: `bin/tax` is a link to the
`tax` command of the checkout that created the business directory, and
`activate`, sourced in a shell, puts `bin/` on its PATH until
`deactivate` takes it off again. The link names
a place on one machine, so no tree lists `env/`, and `tax init-env`
rebuilds it wherever the directory or the tool has moved to.

## Ownership and what a seal covers

Outside `.tax/` the owner owns everything. Inside `.tax/` taxtool owns
everything, and inside `.tax/.vault/` the vault does. The contents of
`.tax/` are meant to be viewed and changed through the command line; the
master and law files are edited by hand until the commands for them
exist.

A seal's tree lists every regular file under the data root except the
vault's object store, whose blobs the seal commits to by hash instead,
the vault's scratch space and state, `.taxignore` and the paths it
names, `.tax/var/`, `.tax/env/`, and the seal's own directory, which the
next seal is the first to cover. The vault's side of this is in
`doc/vault/layout.md`.
