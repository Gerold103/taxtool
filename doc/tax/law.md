# Law

`.tax/law/` holds what the owner's bookkeeping has to conform to and does
not decide: the categories a payment can belong to and the kinds of
assets with their useful lives. Both come from the authorities, the
categories from the lines of Anlage EÜR, the form the EÜR is filed on,
and the useful lives from the official table of useful lives and the
ministry's letters. The owner's copy is the owner's to edit, a useful
life to what the adviser says or a type the business needs, and a seal
fixes it like every file under `.tax/`. `init` writes both files from the
copies the tool ships in `src/taxtool/skeleton/law/`, which are the lists
themselves; a later version of the tool ships more keys, which the owner
copies in.
`tax check law` validates both files against the rules below.

Keys follow the rule of ids in `doc/tax/master.md`: 1 to 63 characters
from `a-z`, `0-9` and `-`, starting with a letter and not ending with a
hyphen, and never reused for something else, since logs keep referring to
them. Nothing in these files is a line number. The names are the tool's
and do not change; the labels are the form's own, so that the adviser
filling the declaration matches a name to the line of that year's form by
its label. A line the form renames or splits gets a new name, never a
changed one, so that old logs keep meaning what they meant.

## payment-categories.yaml

    version: 1
    payment_categories:
      in:
        revenue:
          label: Betriebseinnahmen als umsatzsteuerlicher Kleinunternehmer
      out:
        telecom:
          label: Aufwendungen für Telekommunikation
        asset-purchase:
          label: Zugang im Anlageverzeichnis, Anlage AVEÜR
          requires: asset

Two maps, `in` for the categories a payment in may carry and `out` for a
payment out; a name is a key of one of them. Each category has:

    field      required  value
    ---------  --------  -----------------------------------------------
    label      yes       the form's label for the line, as printed
    requires   no        asset, for a category whose payment must name
                         an asset
    comment    no        anything the owner wants to note

`requires: asset` is set on `asset-purchase` and `asset-sale`. Those two
keys stay whatever else the owner edits, since the tool computes the
register of assets from the payments that carry them; `tax check law`
reports them missing or without `requires: asset`.

## asset-types.yaml

    version: 1
    asset_types:
      computer:
        years: 1
        comment: computer hardware and software, BMF letter of 2021
      mobile-phone:
        years: 5
        comment: AfA table AV, Mobilfunkendgeräte
      office-furniture:
        years: 13
        comment: AfA table AV, Büromöbel

    field      required  value
    ---------  --------  -----------------------------------------------
    years      yes       the useful life in whole years, at least 1
    comment    no        where the years come from, or anything else

An asset type is a kind of thing with the useful life over which it is
depreciated. `init` writes the types a small business commonly has, with
the years from the official table of useful lives, the AfA-Tabelle für
die allgemein verwendbaren Anlagegüter, and from the ministry's letter
that gives computer hardware and software one year. The owner adds a type
the business needs and changes the years to what the adviser says they
are. The years are read when a year is closed, for the assets that refer
to the type, and are kept nowhere else, so a change here is a change for
every asset of the type. An asset entry refers to a type by its key, as
`doc/tax/entries.md` describes.
