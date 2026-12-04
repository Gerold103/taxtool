# This is a taxtool business directory

The files next to `.tax/` are the owner's: documents, contracts, invoices,
in any layout. `.taxignore` lists the few paths left out of the records.
Everything under `.tax/` is written by taxtool, a local bookkeeping tool
for small German businesses, and is readable without it:

    master/      the business, its addresses, counterparties and accounts
    law/         payment categories and asset types the books conform to
    logs/        the event logs, one YAML file per seal, by day
    templates/   blank parameter files for recording entries
    var/         work in progress: the stage, a log being written
    env/         `activate` and `bin/tax`, this machine's way to the tool
    .vault/      the sealed record of everything above and of the owner's
                 files

## What a seal is

From time to time the owner seals. A seal fixes the content of every
file in this directory at that moment, and independent timestamp
authorities sign the result, so that nobody, the owner included, can
change or backdate a file afterwards without it showing.

`.vault/seals/<N>/seal.yaml` is seal N: the time, the hash of a tree
object that lists every file, and the hash of the previous seal's record.
`.vault/seals/<N>/proof/<authority>/` holds what each authority signed.
`.vault/objects/<ab>/<cdef...>` holds a copy of every sealed file and of
every tree object, named by its SHA-256. `.vault/authorities/<name>/`
holds each authority's settings and material.

## Checking a seal with standard tools

The hash the authorities signed is the hash of the record itself:

    sha256sum .tax/.vault/seals/000003/seal.yaml

A blob is intact when it hashes to its own name, the directory joined
with the file name:

    sha256sum .tax/.vault/objects/ab/cdef...

A tree object is a readable YAML listing of one directory: each entry
names a file or a child listing with its SHA-256. The record's `tree`
names the root listing, and from it every file is reached and checked,
so a file in this directory is unchanged since seal N when its hash is
the one that seal's listings give for its path.

An RFC 3161 token is checked against the authority's certificate chain
as it was at that seal, which the seal's own tree lists under
`.vault/authorities/<name>/chain.pem`:

    openssl ts -verify -digest <sha256 of seal.yaml> -sha256 \
        -in .tax/.vault/seals/000003/proof/<name>/token.tsr \
        -CAfile .tax/.vault/authorities/<name>/chain.pem

An OpenTimestamps proof, `root.ots`, is checked with any OpenTimestamps
client against the Bitcoin block header it names. A `local-hmac-sha256`
proof is the owner's own and proves nothing to anyone else.

`tax check` does all of this for every seal at once.
