# Entries

An entry is a named record of one thing the business wants to keep as
evidence or as a fact: a document, an invoice, a payment, a conversion,
an asset. Every entry has a kind, which fixes its fields, and every entry
may carry files and a comment. Entries are what events record and what
other entries and master data refer to. An entry is created once, whole,
and removed only whole; its files change only by an amendment, which is
an event of its own.

    kind        what it records                          name prefix
    ----------  ---------------------------------------  ------------
    document    files kept for a person to read          documents/
    invoice     an invoice issued or received            invoices/
    payment     money that moved into or out of the      payments/
                business
    conversion  money exchanged from one currency into   conversions/
                another
    asset       a thing bought to be used for years      assets/

A further kind is added here with its fields and its command when
something cannot be recorded as one of these five. Money moved between
two accounts in the same currency is no entry: it changes nothing the
EÜR or the lots read, and the owner's accounts are not even separated
into business and private.

## Name

An entry is named `<prefix>/<YYYY>/<MM>/<DD>/<name>`: the kind's prefix,
the local day on which the owner added the entry, and a name. The name
has 1 to 63 characters from `a-z`, `0-9` and `-`, starts with a letter
and does not end with a hyphen. It is given with `--name`, or derived
from the first file's name, lowercased, every run of other characters
replaced by one hyphen and the result trimmed to these rules; an entry
without files needs `--name`. Within one day and kind, names are unique;
a derived name that is taken gets `-2`, `-3` and so on. `--name` may also
be the full name of an entry that was removed, which adds that entry
again under its old name, so that everything that referred to it refers
to it again. The full entry name is what logs and master data use, never
a shorter form. Nothing on disk is named after an entry; the entry exists
in the log.

## Files and comment

The files of an entry are the owner's files, at the paths where the owner
keeps them, inside the data root. Each has a type, stated by the owner
when the file is added:

    pdf         a PDF, as received or produced
    txt         a text explaining or transcribing the entry, UTF-8
    xrechnung   an e-invoice XML, bytes unchanged
    blob        anything else, any format

An entry has any number of files of each type. A document has at least
one file; every other kind may have none. The comment is free text of the
owner's, optional for every kind.

An entry's files are fixed by the seal that follows the event naming
them, the entry's `-added` event or an `-amended` one: the seal's tree
lists each file's path with the hash of its bytes, and the seal stores
those bytes in the vault's object store, as it does for every file it
lists, so the content survives whatever the owner later does with the
file. To read a file of an entry as recorded, follow the entry's last
event naming the path, the log file holding that event to the first seal
whose tree lists that log, the seal's tree to the hash, and the hash to
the bytes in the store. The file at its path today holds the same bytes
unless it was changed since, which `tax status` shows as an unclassified
change or a staged amendment.

## Amounts

An amount is written as a plain YAML number with the currency's minor
units, `1190.00` for EUR, `0.00012500` for BTC, and read as an exact
decimal, never as a float: the reader turns every number into a decimal
from its text and rejects exponents and underscores, so what is written
is what is computed with. Nothing is quoted and nothing is tagged.
Arithmetic is exact, and an EUR result is rounded to cents, half up, only
when it is final.

## Document

A document is the kind for anything kept for a person to read: a
contract, a letter from the Finanzamt, a bank statement, a delivery note,
a warranty. It has one field, optional:

    field          required  value
    -------------  --------  ------------------------------------------
    asset          no        the entry name of the asset it concerns

## Invoice

An invoice is a document with the facts an invoice states. It is either
issued by the business or received by it, and which one is said by its
event type, `invoice-issued` or `invoice-received`, not by a field. It is
not a payment: whether and when money moved is a payment entry that
refers to it. No VAT is recorded; a regime that needs it adds its fields
here.

    field          required  value
    -------------  --------  ------------------------------------------
    number         yes       the invoice number as printed
    date           yes       the invoice date, YYYY-MM-DD
    counterparty   yes       an id from master/counterparties.yaml
    currency       yes       an ISO 4217 code
    total          yes       the gross amount
    due            no        the due date, YYYY-MM-DD
    asset          no        the entry name of the asset it concerns

## Payment

A payment is money that moved into or out of the business on an account
it uses, and which of the two is said by its event type, `payment-in` or
`payment-out`, not by a field. It is the fact the profit computation
reads, since the EÜR counts money when it moves, and its category says on
which line of the form it counts.

    field          required         value
    -------------  ---------------  -----------------------------------
    date           yes              the value date, YYYY-MM-DD
    category       yes              a category of the payment's
                                    direction, see below
    amount         yes              in the account's currency
    currency       yes              the account's currency, an ISO 4217
                                    code or an asset code such as BTC
    amount_eur     if not EUR       the amount's value in EUR on the
                                    value date
    account        yes              an id from master/accounts.yaml
    counterparty   no               an id from master/counterparties.yaml
    invoices       no               entry names of the invoices this pays
    asset          see below        the entry name of the asset this
                                    concerns

One payment may pay several invoices and one invoice may be paid by
several payments; `invoices` lists what this payment is for, and nothing
checks that the amounts add up, since partial and combined payments are
ordinary. `amount_eur` is what the EÜR reads for a payment in another
currency, since income and expenses count in EUR at the day they move;
the owner supplies it from the rate of that day and keeps the rate's
source as a file of the entry or names it in the comment. `asset` ties a
payment to the asset it is for, whatever its category: the purchase, a
repair, an insurance, a tax paid abroad. It is required with the
categories `asset-purchase` and `asset-sale` and optional with every
other.

## Categories

A category names what a payment is for in the terms of Anlage EÜR, the
form the EÜR is filed on. The categories are the keys of
`.tax/law/payment-categories.yaml`, defined in `doc/tax/law.md`; each has
the form's own label, so that the adviser filling the declaration matches
a name to a line of that year's form by its label. No line number is
written anywhere, since the numbers move between form years and the names
do not. A payment in takes a category from the file's `in` map, a payment
out one from its `out` map. The categories the tool ships, with labels,
are `src/taxtool/skeleton/law/payment-categories.yaml`, the file `init`
copies; that file is the list, and this document does not repeat it.

`asset-purchase` is the one category that is no line of the form. The
price of an asset is not deducted when paid but through depreciation over
years, so the payment goes to the register of assets, Anlage AVEÜR, as an
addition, and the acquisition cost of an asset is the sum of the EUR
values of the payments with this category that name it. `asset-sale`
names the asset sold. `loan-in` and `loan-out` are no line because a loan
is not profit; they exist so that the money on the accounts is accounted
for. `owner-contribution` and `owner-withdrawal` are the owner's private
money moving into and out of the business; they change no profit, and
the form asks for their sums. `revenue` is the Kleinunternehmer's one
income line; a VAT regime splits it by the invoice's VAT treatment.

Lines of the form through which no money moves have no category: the
flat rates for meals on travel, the home office day rate, a private car's
kilometres and commuting; the fictional income from private use;
reserves; the correction lines; and the VAT lines, which come with the
VAT regime. They are computed at the year's end from the log and from
what the owner states, not recorded as payments.

## Conversion

A conversion is money exchanged from one currency into another between
two of the business's accounts, or within one account that holds both.
It is not income or expense; what it realises is the gain or loss between
what the exchanged money was worth in EUR when it came in and what it is
worth now. That gain or loss is not a field: the owner records the
amounts and the EUR value, and the FIFO lots below compute it, since it
depends on which lots the conversion consumed.

    field          required         value
    -------------  ---------------  -----------------------------------
    date           yes              the value date, YYYY-MM-DD
    from_account   yes              an id from master/accounts.yaml
    from_amount    yes              in from_currency
    from_currency  yes              from_account's currency or asset code
    to_account     yes              an id from master/accounts.yaml
    to_amount      yes              in to_currency
    to_currency    yes              to_account's currency or asset code,
                                    not from_currency
    to_amount_eur  if to is not EUR the value of to_amount in EUR on the
                                    value date
    transaction    no               the exchange's or the chain's id of
                                    the transaction, as a string

When `to_currency` is EUR, `to_amount` is the EUR value and
`to_amount_eur` is absent. A fee the exchange charged is not part of the
conversion; it is a payment out of the account that paid it.

## Asset

An asset is a thing the business bought to use for more than a year: a
laptop, a phone, a desk, a camera. It is recorded because its price is
not an expense of the year it was paid but is depreciated over its useful
life, and because the register of assets, Anlage AVEÜR, is filed with the
EÜR. The entry says what the thing is. The money is in the payments that
name it, and the useful life is in `law/asset-types.yaml` by type, where
the owner keeps what the adviser says it is, not in the entry, so that a
corrected useful life needs no new entry.

    field          required  value
    -------------  --------  ------------------------------------------
    asset_type     yes       a key of law/asset-types.yaml
    description    yes       what the thing is: make, model, serial
                             number if it has one
    acquired       yes       the day it was delivered, YYYY-MM-DD, from
                             which depreciation counts

An asset takes part in no computation of the tool: not in the lots, not
in any sum. Payments, invoices and documents name it through their
`asset` field: the purchase with `asset-purchase`, its invoice, a repair
with `maintenance`, the sale with `asset-sale`, a warranty or a disposal
note as a document. Whatever names an asset belongs to it and is carried
with it, into a snapshot of what is still held and past the expiry of
what is not. Its acquisition cost is the sum of the EUR values of the
payments with category `asset-purchase` that name it. Which assets are
still held and what remains to depreciate is read from the log and the
types file when a year is closed.

## FIFO lots

The business may hold money in currencies other than EUR, and the EÜR
needs every such amount in EUR. The rule is first in, first out: money
that comes into a currency forms a lot, with its amount and its EUR value
at that day; money that leaves the currency consumes the oldest lots
first; and the difference between the EUR value now and the EUR value of
the consumed lots is a gain or a loss in EUR, realised on the day the
money left. Nothing records that gain or loss; it is computed from the
entries whenever it is asked for, usually once a year.

Per currency other than EUR, in order of value date, with ties in the
order the events were recorded, so that a receipt logged late still
covers a payment of a later date:

- a payment `in` adds a lot of `amount` with EUR value `amount_eur`;
- a conversion into the currency adds a lot of `to_amount` with EUR value
  `to_amount_eur`;
- a payment `out` consumes `amount` and realises `amount_eur` minus the
  EUR value of what it consumed;
- a conversion out of the currency consumes `from_amount` and realises
  the EUR value of the `to` side, `to_amount` or `to_amount_eur`, minus
  the EUR value of what it consumed.

A lot consumed in part gives up EUR value in proportion to the amount
taken. When a consumption asks for more than the lots hold, the lots are
consumed to the last unit and the rest is uncovered: the money that left
is split in proportion, the covered share realises its gain or loss
against the lots, and the uncovered share realises nothing, since no lot
gives it a cost. The payment's `amount_eur` counts as income or expense
in full regardless, and the currency's balance is negative from that day
on. A later receipt does not fill the hole; it is a new lot, because the
money that was spent was never the business's and the business owes it
to nobody.

Uncovered money is a finding of `tax fifo`, reported with its date,
amount and EUR value, and never an error: the log is a record of what
happened, not a check of whether it adds up, and money the business never
recorded receiving still paid for what it paid for. The usual cause is
the owner's private money, as when a laptop is paid in a currency the
business never held. Recording an `owner-contribution` of that amount on
that day covers it, and changes no profit.

The lots are computed by reading every log from the beginning; this is
done once a year, for the EÜR, and the cost is accepted. The result for a
year is the realised gains and losses, each with the lots it consumed,
the uncovered amounts, and the lots still open at the year's end, which
is the money pending conversion.

## The stage

Every change since the last seal is classified before it is sealed, and
nothing is sealed unclassified. A change is a file added, changed,
deleted or moved anywhere under the data root outside the vault's home,
the owner's files and taxtool's master and law files alike, and the kind
of change the vault reports says which verb classifies it. An added
file, or a moved one at its new path, is a file of a new entry with `tax
add` of the entry's kind, a file attached to an existing entry with `tax
amend` of that kind, or a plain file with `tax add file`, which says
that the file is what it looks like and nothing the bookkeeping has to
know more about. A changed file is amended: as a file of the entry that
names it with `tax amend` of that kind, as a log with `tax amend log`,
or as a plain file with `tax amend file`. A deleted file is `tax rm
file`. `tax add` refuses a changed file, because what changed was
something before, an entry's evidence or a master file, and is amended
as that; the owner who means a new entry anyway can remove and add, and
the tool does not try to prevent what a cooperating owner would not do.
The vault's own events, an authority added, changed or removed, are not
the owner's changes and need no classification.

The classifications are the stage, whose state on disk is
`.tax/var/stage.yaml`: `tax add`, `tax rm` and `tax amend` read it, add
or change an entry and write it back, `tax reset` removes entries from
it. It is a mutable state, not a log; the logs are written by `tax seal`
alone, which turns the stage into the events of one log file, so
changing one's mind before the seal costs nothing. For every staged file
the stage records the path and the digest of the file at the moment of
staging, and for every staged entry its name, kind, fields and comment.
`.tax/var/` holds nothing but the stage and the files `tax seal` is in
the middle of writing; no seal lists it, and deleting it loses the stage
and nothing else.

`tax status` reads the vault's changes and the stage, not the logs, and
shows every change in one of three groups: staged, with its entry or as
a file change or an amendment; unclassified; and staged but changed
since, for a file whose digest no longer matches the stage. It also
shows the vault's own events since the last seal.

`tax seal` refuses while any change is unclassified and while any staged
file has changed since staging. It then turns the stage into events:
`<kind>-added` for each staged entry, with an invoice's kind split by
direction into `invoice-issued` and `invoice-received` and a payment's
into `payment-in` and `payment-out`; `<kind>-removed` for each staged
removal of an entry; `file-added` or `file-moved` for each staged plain
file, `file-amended` for each amended one and `file-deleted` for each
removed one; `<kind>-amended` for each staged amendment of an entry; and
`log-amended` for each staged amendment of a log. It writes them as one
new log file, complete, first to a
temporary name under `.tax/var/` and then by renaming into place under
`.tax/logs/`, and asks the vault to seal: the vault scans, stores the
bytes of every listed file and the tree objects, and writes the record
and the proofs. Only after the seal succeeds is the stage emptied, so a
seal that fails loses nothing staged.

Between seals, `.tax/logs/` changes only through `tax seal` and `tax
amend`, and each log file is listed as new by exactly one seal. So the
vault's report of changes since the last seal must show nothing under
`.tax/logs/` but staged amendments, and anything else it shows there is a
failure state: a log file not listed by the last seal is a seal that did
not complete, after a crash, since a seal that no authority accepts moves
its log back to `.tax/var/` itself; a listed log file that changed
without a staged amendment, or disappeared, is tampering. `tax status`
reports the state before anything else, and `tax add`, `tax rm` and `tax
seal` refuse while it stands. It is resolved
by `tax reset --hard`, which removes the unlisted file and restores the
listed ones from the store, or by the owner deleting the unlisted file by
hand, after which the stage, still intact, can be sealed again.

## Amendments

An amendment changes what an earlier seal fixed and records that it did.
It exists because a mistake is sometimes noticed months after its seal,
and because the remedy must keep the name: removing an entry and adding
it again would make a second entry, and every payment, master record or
asset that referred to the first would point at a removed one.

An entry's files are amended with `tax amend KIND ENTRY FILES --why
TEXT`. The owner has replaced a file of the entry in place, an
unreadable scan by a readable one, or wants a file the entry did not
name yet, a forgotten rate sheet, to belong to it; the command stages
those files for the entry, and the next seal records a `<kind>-amended`
event with the entry's name, the files with path and type, and the
reason. From then on the entry's files are those of its added event with
the amended ones replacing or joining them, and the bytes of each are in
the seal that follows the event naming it. The entry's fields are not
amended this way; a wrong fact is a new entry.

A log is amended with `tax amend log LOG --why TEXT`. The log is written
once and read as it is; when it holds a mistake that makes it wrong to
read, a typo in an amount or a wrong account, the owner edits the log
file in place and stages the edit. The next seal records a `log-amended`
event with the log's path and the reason and lists the edited file as
changed, so every reader from then on reads the corrected log, and the
version before the edit stays in the store and in the tree of every seal
that covered it, reachable by `checkout` of such a seal. `amend log`
holds the edited file to the rules of a log, well-formed events of known
types with their fields, and refuses it otherwise; what the edit changed
is not judged, and `tax check logs` checks the result like every log.
Deleting a log is not an amendment and stays tampering.

A plain file is amended with `tax amend file PATH --why TEXT`, which
classifies a changed file that belongs to no entry, a master file with a
new account or a contract the owner corrected, and records
`file-amended` with the path and the reason.

An amendment is an event like any other, in a log that later seals
cover, so the history of what was fixed and when is as sealed as the
fix.

## Events

Events are actions. Every event carries `type` and `time`, the time it
was recorded, as the local clock time with its offset. An added entry's
event carries the entry's name, its fields, its files with path and type,
and its comment when there is one. These are the event types.

    - type: document-added
      time: '2026-11-30 18:02:11+01:00'
      entry: documents/2026/11/27/mietvertrag-buero
      comment: office lease from 2027-01-01
      files:
      - path: Vertraege/buero-2027.pdf
        type: pdf

    - type: invoice-received-added
      time: '2026-11-30 18:02:11+01:00'
      entry: invoices/2026/11/27/telekom-11
      number: 2026-11-0042
      date: 2026-11-25
      counterparty: telekom
      currency: EUR
      total: 59.95
      due: 2026-12-09
      files:
      - path: Rechnungen/2026/telekom-11.pdf
        type: pdf
      - path: Rechnungen/2026/telekom-11.txt
        type: txt

    - type: payment-out-added
      time: '2026-12-10 09:15:40+01:00'
      entry: payments/2026/12/10/telekom-11
      date: 2026-12-09
      category: telecom
      amount: 59.95
      currency: EUR
      account: giro
      counterparty: telekom
      invoices:
      - invoices/2026/11/27/telekom-11

    - type: payment-in-added
      time: '2026-12-10 09:15:40+01:00'
      entry: payments/2026/12/10/acme-nov
      date: 2026-12-08
      category: revenue
      amount: 2000.00
      currency: USD
      amount_eur: 1842.17
      account: usd
      counterparty: acme
      invoices:
      - invoices/2026/11/20/acme-2026-11
      files:
      - path: Kurse/ecb-2026-12-08.pdf
        type: pdf

    - type: conversion-added
      time: '2027-01-05 11:00:00+01:00'
      entry: conversions/2027/01/05/usd-to-eur
      date: 2027-01-04
      from_account: usd
      from_amount: 1500.00
      from_currency: USD
      to_account: giro
      to_amount: 1402.80
      to_currency: EUR

    - type: conversion-added
      time: '2027-02-01 09:30:00+01:00'
      entry: conversions/2027/02/01/btc-to-usd
      date: 2027-01-31
      from_account: btc
      from_amount: 0.01000000
      from_currency: BTC
      to_account: usd
      to_amount: 950.00
      to_currency: USD
      to_amount_eur: 880.12
      transaction: 6f1c3e...a9

    - type: asset-added
      time: '2027-03-02 10:12:00+01:00'
      entry: assets/2027/03/02/thinkpad-x1
      asset_type: computer
      description: Lenovo ThinkPad X1 Carbon Gen 13, serial PF1ABC23
      acquired: 2027-03-01

    - type: invoice-received-added
      time: '2027-03-02 10:12:00+01:00'
      entry: invoices/2027/03/02/thinkpad-x1
      number: R-2027-0311
      date: 2027-03-01
      counterparty: notebooksbilliger
      currency: RUB
      total: 90000.00
      asset: assets/2027/03/02/thinkpad-x1
      files:
      - path: Belege/2027/thinkpad-x1.pdf
        type: pdf

    - type: payment-out-added
      time: '2027-03-02 10:12:00+01:00'
      entry: payments/2027/03/02/thinkpad-x1
      date: 2027-03-01
      category: asset-purchase
      amount: 90000.00
      currency: RUB
      amount_eur: 850.00
      account: rub-card
      invoices:
      - invoices/2027/03/02/thinkpad-x1
      asset: assets/2027/03/02/thinkpad-x1

    - type: document-added
      time: '2027-03-09 08:00:00+01:00'
      entry: documents/2027/03/09/thinkpad-x1-warranty
      asset: assets/2027/03/02/thinkpad-x1
      files:
      - path: Belege/2027/thinkpad-x1-garantie.pdf
        type: pdf

    - type: invoice-received-removed
      time: '2026-12-01 08:30:00+01:00'
      entry: invoices/2026/11/27/telekom-11
      why: added twice by mistake

    - type: file-added
      time: '2026-11-30 18:02:11+01:00'
      path: notes.xlsx

    - type: file-amended
      time: '2026-11-30 18:02:11+01:00'
      path: .tax/master/accounts.yaml
      why: new USD account

    - type: file-deleted
      time: '2026-11-30 18:02:11+01:00'
      path: alt/entwurf.docx
      why: draft superseded by Vertraege/buero-2027.pdf

    - type: file-moved
      time: '2026-11-30 18:02:11+01:00'
      from: Eingang/scan-0042.pdf
      to: Rechnungen/2026/telekom-12.pdf

    - type: invoice-amended
      time: '2027-01-20 17:45:00+01:00'
      entry: invoices/2026/11/27/telekom-11
      why: the scan was unreadable, scanned again
      files:
      - path: Rechnungen/2026/telekom-11.pdf
        type: pdf

    - type: log-amended
      time: '2027-02-14 12:00:00+01:00'
      path: .tax/logs/2026/12/10/log_000001.yaml
      why: amount of payments/2026/12/10/telekom-11 was 59.59, is 59.95

`document-removed`, `invoice-issued-removed`, `payment-in-removed`,
`payment-out-removed`, `conversion-removed` and `asset-removed` have the
shape of `invoice-received-removed`; `document-amended`,
`payment-amended`, `conversion-amended` and `asset-amended` the shape of
`invoice-amended`. An invoice's and a payment's direction is in the type
of the added and removed events and not repeated as a field, so that a
reader finds all issued invoices or all expenses by the type alone; the
code treats each pair as one kind with a direction. An amended event
carries no direction, since the entry's name says which entry it is and
the added event says the rest. The asset's type
field is `asset_type`, since `type` is the event's. The day in an entry's
name is the day of `tax add`; the event's time is when `seal` wrote it.
The file events record the owner's changes that are no entry; they carry
the path, or for a move the old and the new path, the comment when the
owner gave one for an added or moved file, the reason for a changed or
deleted one, and nothing else, since the seal's tree holds the hashes.
A move is what the vault reports when a file disappeared at one path and
appeared with the same bytes at another; a file moved and changed at once
is a deletion and an addition, since nothing links the two. Moving a file
of an entry needs no entry change, because the entry records the path at
the time of addition and the seal's tree of that time keeps the hash.

## References and lifecycle

An invoice refers to a counterparty and to an asset, a payment to an
account, to invoices and to an asset, a conversion to two accounts, a
document to an asset, an asset to its type, master data may refer to
entries, and every reference is by id or by full entry name.

An entry exists from its `-added` event on and is void from its
`-removed` event on; adding its name again makes it exist again. Removal
exists for mistakes, an entry added twice or to the wrong business; a
wrong fact is corrected by a new entry, a file that is wrong to read by
amending the entry, and an entry that is nonsense as written by amending
its log. Removal writes the event and nothing else;
the files' bytes stay in the store for as long as a seal's tree lists the
files, which is until those seals expire, as `doc/vault/layout.md`
describes under garbage collection.

Nothing checks a reference to an entry when it is written. `tax add`
records the entry names it is given, `tax rm` checks the kind against
the entry's prefix and stages a removal without looking for what refers
to the entry, and `tax seal` writes what is
staged, because each such check would read every log, and the log is a
record of what happened, not a check of whether it is consistent. Ids
are the exception: a counterparty, an account, a category or an asset
type that is not in the master or law files is refused by `tax add`,
since those files are small and read anyway.

Consistency is checked by `tax check logs`, which reads every sealed log,
ignores the stage and the changes since the last seal, which `tax status`
shows, and reports: a reference to an entry that does not exist or is removed at
the end of the logs; an entry name added twice without a removal between;
a removed entry that something still refers to; an amendment of an entry
that does not exist at that point; a field value that the master or law
files do not define. A mistaken removal found after its
seal is repaired by adding the entry again under its full name, with its
files checked out from the seal that held them or kept where they are,
and sealing; every reference to it resolves again.
