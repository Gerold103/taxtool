# Layout of the vault's home

The vault receives two directories: the data root, whose files it seals,
and its home inside the data root, where it keeps everything it writes.
In a business directory the home is `.tax/.vault/`; the vault does not
know that name. The vault is a library; the commands that drive it belong
to the application.

    <home>/
      objects/<ab>/<cdef...>          content-addressed blobs
      seals/<NNNNNN>/seal.yaml        seal record
      seals/<NNNNNN>/proof/<authority>/   one proof per authority asked
      authorities/<name>/authority.yaml   type, settings, enabled flag
      authorities/<name>/<material>   key, certificate chain
      var/objects/                    a blob before it is renamed in
      var/seals/new/                  the seal being made
      var/authorities/<name>/         an authority being built or rebuilt
      state/state.yaml                the newest seal, the pending seals
      state/cache                     stat cache of the last scan

The vault works with three kinds of things. A blob is a piece of content
stored under its own hash. A tree object is a blob that lists one
directory of the data root, so that one hash stands for every file below
it. A seal is a signed statement that the data root had a given root tree
at a given time. The sections below define each in turn, then the
authorities that sign, the changes the vault reports, and garbage
collection.

## The object store

`objects/` is the content-addressed store. A blob lives at
`objects/<ab>/<cdef...>`, the first two hex digits of its SHA-256 as the
directory and the remaining sixty-two as the file name, and is read-only.
The file holds the content's bytes exactly as hashed, with no header, no
compression and no metadata, so `sha256sum` on the file prints the
directory name and the file name joined, which is how anyone checks a
blob without the tool. What the bytes are is a property of whatever
names the blob, not of the blob: a file of the data root through a tree
entry of kind `file`, a tree object through a tree entry of kind `tree`.
Writing is atomic: the content goes to a temporary file under
`var/objects/` that is renamed into place, so a crash never leaves a
half blob under a valid name.
Storing content whose blob already exists re-reads that blob; if it no
longer hashes to its name the store reports it corrupt, and if it is
intact but differs from the new content the store reports a hash
collision and keeps the blob it has.

The store holds two kinds of content and does not distinguish them: the
bytes of every file a seal lists, and the tree objects that list them.
Sealing stores both: for each file in the tree whose hash is not in the
store, a copy of its bytes goes in, deduplicated by hash. So the store
holds every version of every file that was ever sealed, and the state of
the data root at any seal can be rebuilt from the store and that seal's
tree alone. A file's content survives whatever the owner later does with
the file, and it is found through the hash that a seal's tree lists for
the file's path. The store is therefore a full copy of the business
directory plus the past versions of changed files; losing it loses the
copies and the tree objects, but no proof, since every hash is in the
seal records and their trees, and no record or proof, since those live
in `seals/` and nowhere else. The authority directories are listed and
stored like the caller's files. That includes an authority's secret key,
which therefore exists as the file and as a read-only blob, both under
the home, and stays in the store for as long as a seal lists the file,
which is for good.

Reading a file as it was at a seal means following the seal's tree to
the file's hash and taking the blob from the store. If the store lacks
the blob, the file at the same path in the data root is taken instead,
provided it still hashes to the listed value; otherwise the file's bytes
at that seal are lost and the vault reports that. Verification reads an
authority's material this way, and the application's export and
checkout read documents and whole seals this way.

Blobs are not listed in any seal's tree, yet a seal commits to their
content: a file's copy through the tree entry for its path, and a tree
object through the parent listing that names it, up to the root in the
seal record. A tree entry for a blob would only repeat the hash that is
its name. The one kind of blob no seal commits to is an orphan that
nothing names, and that is exactly what garbage collection removes.

## Tree objects

A tree object is the YAML listing of one directory of the data root. Each
entry is a name with the kind of thing it names, a file or another tree,
and the SHA-256 and size of that thing's bytes: for a file, the file's
content; for a tree, the child listing's YAML.

    entries:
      2026:
        kind: tree
        sha256: 5e1a...
        size: 212
      readme.txt:
        kind: file
        sha256: 9f86...
        size: 1
    version: 1

Entries are sorted by name and the YAML is deterministic, so the same
directory contents always produce the same object. The listing is stored
in the object store like any blob, and the root listing's digest stands
for the whole data root: from it, every file is reached through the
listings on its path, each verified against the hash its parent recorded.

Between two seals only the directories on the path to a changed file get
a new listing. Every unchanged subtree keeps its hash and is the same
object in the store, shared by both seals. A directory that never
changes again costs one entry in its parent's listing per seal, however
large it is. A subtree together with the listings on its path to the
root is a self-contained proof of that subtree, which can be handed over
on its own. The same sharing makes two trees cheap to compare: the
comparison descends only into the listings whose digests differ, so
what changed between two seals costs the listings on the paths to the
changes, not the size of the data root. A single directory or file is
read the same way, by the listings on its path alone.

## Seals

`seals/<NNNNNN>/` is one seal, numbered from `000001` in six digits so
that directories sort. `seal.yaml` is the record:

    version: 1
    id: '000003'
    time: '2026-11-27T10:00:00+00:00'
    tree:
      sha256: <root tree object>
      size: <its size in bytes>
    previous:
      seal: '000002'
      sha256: <sha256 of seal 2's seal.yaml>
      proofs:
        local/token.yaml:
          sha256: <sha256 of seals/000002/proof/local/token.yaml>
          size: <its size in bytes>
        ots/stamp.yaml:
          sha256: ...
          size: ...
        ots/root.pending.ots:
          sha256: ...
          size: ...
    authorities:
    - local
    - ots

`id` is the seal's directory name. On disk a seal is always named that
way, in `id`, in `previous` and in the state file, so that the form can
change later while existing vaults stay readable; in memory it is a
number.
`tree` names the root tree object of the data root as scanned at that
moment. `previous` names the seal before this one by its directory name
and by the hash of its record, `null` for seal 1: the hash makes the
seals one signed chain, and the name makes walking it from the newest
seal down a matter of path joins, so the numbering of the directories is
a naming convention and nothing the code relies on. `previous.proofs`
lists every file under the previous seal's `proof/` as it is at this
moment, by path relative to that directory, with its digest: it claims
only that these bytes existed by this seal, which is what keeps an RFC
3161 token trustworthy after its certificate has expired, since this
seal's own, newer token vouches for the older one, and the next seal's
for this one. A proof that completes later adds files the list lacks,
which verification allows; the one type that completes later,
OpenTimestamps, is also the one whose proof never ages. `authorities`
names every authority asked, so that a missing proof is a finding and
not an unknown. The SHA-256 of the record's bytes is the root hash the
authorities stamp, so one proof covers the tree, the time and the chain
link. The record is written read-only and never changed. Its time is
UTC, since it is for the authorities.

A seal's tree lists every regular file under the data root except
`objects/`, `seals/`, `var/` and `state/` in the home and the paths the
caller excludes. Symbolic links and special files are errors. `seals/`
is in no tree: a record is protected by its own proofs and by the hash
the next record names, a proof file by its authority's verification and
by the list the next record carries, and so one directory per seal costs
no tree anything, however many seals there are. Every authority
directory and every file of the caller is protected by the tree of the
seal after it, and every blob by the tree entry or tree object that
names it.

Creating a seal builds the directory under `var/seals/new/`: the record
is written there and every enabled authority stamps into it. At least
one must accept the root hash, complete or pending; if none does, the
error names every failure and the attempt stays in the scratch space
until the next use wipes it, so `seals/` never holds a seal without a
proof attempt behind it. Then two renames: `var/seals/new/` becomes
`seals/<NNNNNN>/`, and `state/state.yaml` is written, naming the new
seal as the newest and, if any of its proofs came back pending, as
pending. A seal is complete exactly when the state names it or a later
one. A crash between the two renames leaves a complete directory the
state does not name; the next sealing finds its name taken and refuses,
saying so, and the owner either removes the directory or, after `check
seal` on it, writes its name as `head`. Nothing else looks for such a
directory, since nothing lists `seals/`.

`seals/<NNNNNN>/proof/<authority>/` holds what the named authority wrote,
one directory per name in the record's `authorities`. By type:
`local-hmac-sha256` writes `token.yaml`; `rfc3161` writes `request.tsq`
and `token.tsr`; `opentimestamps` writes `stamp.yaml` and
`root.pending.ots` at sealing, then `root.ots` and `block-header.bin`
when the proof completes. `abandoned.yaml`, with `time` and `why`, marks
a proof the owner gave up; a proof so marked is reported as abandoned and
not asked again. Files are added to a proof directory, never rewritten or
removed. A seal directory is never removed by the vault.

## Authorities

`authorities/<name>/` is one authority, named by its directory, the name
being one path component. `authority.yaml` holds `type`, `enabled` and
the settings of that type:

    type: rfc3161
    enabled: true
    url: https://freetsa.org/tsr

The material next to it depends on the type: `local-hmac-sha256` has
`key`, the hex-encoded secret of at least 32 bytes, and no settings;
`rfc3161` has `chain.pem`, the authority's certificate chain, and the
setting `url`; `opentimestamps` has no material and the settings
`calendar` and `explorer`. `enabled` defaults to true when absent.

A new authority is built under `var/authorities/<name>/`, with its
config and its files, and loaded there as every later run will load it;
only then is the directory moved into `authorities/` in one rename. So
`authorities/` never receives a directory that does not load, and a
creation that fails leaves nothing behind.

The directory serves new work only. Creating a seal asks every enabled
authority in it, and completing a pending proof takes the explorer from
it, while the calendar comes from the pending attestation inside the
proof file. Verification never reads the directory: for a proof of seal
N it takes the authority's `authority.yaml` and material from the tree of
seal N, through the store, rebuilds the directory under `var/` and loads
it from there, so a proof is verified with the type, key and certificate
chain that were in force when it was made. A rotated key or
a renewed chain leaves every older proof verifiable against its own
material. An authority is retired for new seals by setting `enabled:
false`, or by deleting its directory, which the next seal records as an
authority removed and which makes nothing unverifiable.

## State

`state/` holds what the vault knows about itself between runs, and
nothing in it is a record; no seal covers it.

`state.yaml` holds the two things about the seals that a listing of
`seals/` would otherwise be needed for:

    head: '000003'
    pending:
    - '000002'

`head` is the directory name of the newest seal, so that finding it is
one small read, and every walk over the seals starts there and follows
each record's `previous`. `pending` names every seal with a proof still
pending, so that finishing them is a matter of those directories alone.
The file is written as `state.yaml.tmp` renamed into place: as the last
step of sealing, with the new seal as `head` and added to `pending` when
any of its proofs came back pending; and after completing or abandoning
a proof, dropping a seal from `pending` once none of its proofs is
pending any more. A proof whose completion failed, for an authority that
is not configured or did not answer, keeps its seal pending.

The file exists from seal 1 on. Missing or malformed while `seals/`
exists, it is a critical error: the newest seal is unknown, nothing
reads `seals/` to guess it, and nothing recovers it. The format above is
the whole of it, so it is restored by hand: `head` is the highest
directory name under `seals/`, unless that directory is a seal whose
last step did not finish, which `check seal` on it tells; `pending`
lists the seals whose proofs `check seal` reports as pending.
Verification holds `pending` against the proofs it meets: a seal with a
pending proof that the list lacks, a listed seal whose every proof is
complete or abandoned, and a listed seal the chain does not reach are
each a finding at that seal. A failed proof decides nothing, being a
finding of its own.

`cache` holds, for every file of the last scan, its size, modification
time and hash, so that an unchanged file is not hashed again. It is
derived data: deleting it costs one full scan and changes nothing else.

## Scratch space

`var/` holds what is being built: `var/objects/` a blob until it is
renamed into the store, `var/seals/new/` the seal being made until it is
renamed into `seals/`, `var/authorities/<name>/` a new authority
directory until it is moved into place, or one rebuilt from a seal's
tree for the time its proof is verified. Each user of `var/` empties its
own directory before it starts, so whatever a crash left there is gone
at the next use and the owner never cleans internal leftovers. Nothing
reads `var/` and no seal covers it.

## Changes since a seal

The vault reports what differs between the newest seal's tree and the
data root as events, one per changed path. For a change to an authority
directory in its own home it knows what the change means; for everything
else it reports the fact about the file and the application decides what
it means. The seals are in no tree, so nothing about them is ever an
event; a seal directory altered is verification's finding.

    authority added, changed, removed        authorities/<name>/
    file added, changed, deleted, moved      any other path

An authority event names the authority. A file is moved when it
disappeared at one path and a file with the same hash appeared at
another; when several deleted and added paths share one hash they are
paired in path order, and what is left over stays a deletion or an
addition. A file moved and changed at once is a deletion and an
addition, since nothing links the two. A move is one event only when
neither end is an authority's file; otherwise the authority end is that
directory's event and the other end the deletion or the addition it
means.

An authority event is about its directory, whatever happened inside: the
authority is added when the seal lists no file under `authorities/<name>/`
and the data root has one, removed when the seal lists files there and
the data root has none, and changed in every other case, a key rotated,
a chain renewed, the config rewritten or deleted. The events never fail
on a directory that will not load; collecting the authorities does, when
the next seal needs them. An empty directory holds no file, so neither a
seal nor an event records it.

The phase each proof is in, pending, complete or abandoned, is read from
the names of the files in its directory without verifying anything, so
that a status can be shown offline and cheaply; whether a proof holds is
verification's question.

Verification walks from the newest seal the state names down the
`previous` links, each a directory by name, and lists nothing; a
directory the links do not name is not seen. It reports findings about
the whole: the state file missing or unreadable, a record missing,
unreadable or naming the wrong id, a chain link whose
`previous` does not match the record before it, a proof file the next
record lists that is gone or altered, a tree object missing or corrupt,
a blob missing or corrupt; and for every proof what the authority's type
and material,
read from that seal's own tree, say about it offline: complete with its
time, pending, abandoned, or failed with the reason, which includes
material that the tree lists but that neither the store nor the data
root can produce. An auditor without the tool follows the same links by
hand: the record's SHA-256 is the hash inside the token, the record's
`tree` is a blob in the store, each tree object lists its files and
subtrees by hash, and each file's bytes are a blob under that hash.

## Garbage collection

Garbage collection deletes blobs that nothing needs. It keeps a blob if
either holds, and deletes it otherwise:

- a tree object reachable from any seal's root is the blob;
- a file listed in any seal's tree has the blob's hash, so that a file's
  bytes stay as long as a seal names that file.

Everything else in the store is an orphan that no seal commits to. Seal
directories and authority directories are never touched by garbage
collection; a seal leaves through the application's expiry of its
retention, which is a separate operation.
