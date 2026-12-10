# Roadmap

What is left to build, by phase, and the decisions the design documents
cannot hold: what was rejected and why. The design itself is written as
if the system existed, in `doc/vault/layout.md` for the vault's home,
`doc/tax/` for the business directory, its entries and its commands, and
`doc/risks.md` for what a seal proves. Each item below is one or more
commits; an item leaves this file when it lands.

## Phase 1: records and seals

- `state/state.yaml` in place of `state/HEAD`: `head`, the newest seal's
  name, and `pending`, the names of the seals with a proof still pending,
  written together as the last step of sealing and rewritten by `seal
  complete` and `seal abandon`, so that the pending seals are found
  without listing `seals/`. The file always exists once seal 1 does;
  missing or malformed it is a critical error that nothing recovers, and
  the layout document says how to restore it by hand. `check` reports a
  pending list that disagrees with the directories. Status shows how many
  seals are pending.
- One terminal formatter for every command: segments separated by blank
  lines, headings, one colour palette, green for added and complete,
  yellow for changed and pending, red for deleted, failed and findings,
  cyan for moved, dim for abandoned and paths. Colour only when stdout
  is a terminal, never with `NO_COLOR`, overridden by
  `--color=auto|always|never`.
- `log`: a stream from HEAD down the chain, one seal at a time, never the
  whole history in memory, into `$PAGER`, `less -FRX` by default, when
  stdout is a terminal, so the walk pauses when the pager's pipe is full
  and ends when the pager is quit; `--no-pager` prints directly. Per seal
  the proof phases, the log it covers, found as the added file under
  `.tax/logs/` in the tree diff against the seal before, the vault's own
  events in that diff, `--files` for every changed path, PATH for one
  path's history, `--only-pending` for the seals `seal complete` and
  `seal abandon` act on.
- `check logs`: every sealed log parses and holds events of known types
  with the required fields; every id and category resolves; every entry
  name refers to an entry that exists and is not removed; no name added
  twice without a removal between; no amendment of a missing entry;
  every file an entry names listed by the seal covering the log.
- Entries of five kinds, document, invoice, payment, conversion and
  asset, each with files and a comment, payments categorised by the
  names in `.tax/law/`: `add` of each kind, from options or from a
  parameter file; `amend` of an entry's files; `rm` of an entry; `list`,
  `show`, `export`; and `fifo` for the currency lots. One table of kinds
  with their fields, from which the options, the templates, the
  validation and the events derive, so a sixth kind is one table row.
  See `doc/tax/entries.md` and `doc/tax/cli.md`.

## Phase 2: hand-over and housekeeping

- `export csv` in the consultant's two-table layout; `export euer`;
  `export fifo`.
- `export gobd`: CSV plus `index.xml` validated against the GDPdU DTD.
- `checkout` of the data root as it was at a seal, into a separate
  directory; `diff` between two seals or a seal and the working tree,
  line by line for text, by hash and size for documents, with colour
  like git's; `checkpoint`, `archive` and `expire` per subtree, `expire`
  removing a seal past its retention with everything only it reaches;
  `gc` keeping every blob some seal's tree still reaches.
- `seal collect`, `seal attach`.
- `aiohttp` imported where it is used, if the start-up time, a third of
  which it is, ever matters.

## Phase 3: e-invoices

- `invoice render --from-yaml FILE --to-xrechnung PATH`: from a parameter
  file and the master data, produce the structured XML; then `--to-pdf`
  for the human PDF (ZUGFeRD as PDF/A-3 with the XML embedded); then
  `add invoice --issued` with the same options, rendering and recording
  at once.
- Validate locally before storing: schema plus the German business rules
  (Schematron). Candidates: Mustangproject CLI for generation and
  validation, or the KoSIT validator for validation only. Both need a
  Java runtime, which becomes an optional dependency of this phase only.
  Pure-Python libraries (factur-x, drafthorse) can generate but validate
  against the schema only.
- Store PDF, XML and the text sidecar side by side, each a file of the
  invoice entry. The XML is the legal original for a recipient under the
  e-invoice obligation and must be kept byte-identical.
- Receiving side: `add invoice --received` recognises an incoming
  XRechnung or ZUGFeRD file, validates it, extracts its text into the
  sidecar.

## Later

- Textual terminal UI over the same library functions.
- Rate fetching (`rate SOURCE DATE`) with evidence files saved
  automatically.
- A snapshot at a year's start: the assets still held with the payments
  and documents that name them, and the open FIFO lots, so that a year's
  computation starts from the snapshot instead of the first log. It
  needs an event that marks an asset as disposed, which comes with it.
  Reading every log once a year is accepted until a business measures it
  slow.
- `verify --backup PATH` and `backup --check`.
- Recovering a lost `state/HEAD` from the seal directories and the chain,
  which is a critical error until then.

## Rejected

Alternatives considered and dropped, so that nobody re-derives them.

- A full manifest per seal, for size, and a list of changes per seal,
  because it puts each file's hash in exactly one seal, where one lost
  record hides an alteration. Tree objects, git's model, took their
  place; deduplication lives in the store below the proof, so the
  storage encoding can change without touching a seal.
- Refs, names pinning blobs: an event's path plus the covering seal's
  tree is the same binding, and the tree pins the bytes.
- Tags on a seal record, key-value pairs the application could read
  back, for finding the log a seal covers: the tree diff finds it.
- Listing `seals/` in the trees, so that the newest seal covers every
  older record and proof: one directory per seal grows every tree's
  listing of `seals/` with every seal, quadratic over the life of the
  books, for a protection the chain of records already gives. The seals
  are an unsealed path; each record lists the proof files of the seal
  before it instead, which is the whole of re-stamping.
- Sharding `seals/` by thousands against the growing listing: bounds the
  listing but keeps it in every tree.
- The store as the archive of the seals, with `seals/` holding only the
  newest seal and the pending ones and older directories removed after
  the next seal lists them: it made the store the only holder of old
  records and proofs, needed an index under `state/` to find an old
  seal's final state without a linear walk, and asked the auditor to
  extract proofs from the store by hash instead of opening a directory.
- A general covering rule, each record naming a tree object per seal
  directory whose proofs were still open: the one list of the previous
  seal's proof files covers the only authority type that ages, since an
  RFC 3161 token is complete when the next seal lists it, and the type
  that completes later, OpenTimestamps, does not age.
- `check stage`: `status` reports a staged file changed since staging and
  `seal` refuses it.
- Period directories under `.tax/`: periods are date ranges over the
  logs, and the FIFO ledger is replayed from them.
- Treating taxtool's own files as exempt from classification: it would
  break the rule that an edited master file is amended. `init` seals
  `.tax/` alone instead, as the baseline.
- Reading the stat cache or HEAD from the seal directories at each run:
  the vault's state is its own under `state/`, and no seal lists it.
