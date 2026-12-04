# Master data

Master data is what entries refer to by id and what reports print: the
business itself, the addresses, the counterparties, the accounts money is
held in. It lives in `.tax/master/`, one YAML file per kind, each with a
`version` key for its format. `init` writes every file from
`src/taxtool/skeleton/master/`, with the placeholder `<replace>` wherever
the owner has to supply a value. The owner edits the files with an
editor; `tax check master` validates them against the rules below,
reports every `<replace>` left, and
every seal fixes them like any other file. What the owner does not
decide, the categories of payments and the useful lives of assets, is
not master data; it lives in `.tax/law/`, see `doc/tax/law.md`.

Ids are the keys of the maps in `addresses.yaml`, `counterparties.yaml`
and `accounts.yaml`. An id has 1 to 63 characters from `a-z`, `0-9` and
`-`, starts with a letter and does not end with a hyphen. An id is never
reused for something else, since old logs keep referring to it; an entry
that is no longer needed stays in the file.

Amounts are in EUR everywhere the tax law reads them, and the fiscal
year is the calendar year, so neither is a field. No VAT is recorded; a
regime that needs it adds its fields.

## addresses.yaml

    version: 1
    addresses:
      berlin-mitte:
        street: Musterstrasse 1
        postal_code: '10115'
        city: Berlin
        country: Germany
      london:
        street: 1 Example Road
        postal_code: EC1A 1BB
        city: London
        country: United Kingdom

    field          required  value
    -------------  --------  -------------------------------------------
    street         yes       street and number, as printed
    postal_code    yes       text, quoted: YAML reads an unquoted 01067
                             as a number and drops the zero
    city           yes       the city as printed
    country        yes       the country's name in English

An address is a place and never changes once an entry has referred to
it; a move or a correction is a new address under a new id. Who was at
an address and when is said by the business and the counterparties that
refer to it, each with a list of periods:

    addresses:
    - address: berlin-mitte
      from: 2024-01-01
      to: 2026-06-30
    - address: berlin-kreuzberg
      from: 2026-07-01

`from` is required and `to` is absent for an address still in use.
Several addresses may be in use at once, offices in two cities for
example; the first one in the list without `to` is the one printed on
documents. The address in force on a date is the one whose period
contains it. `tax check master` checks that every period names an
address of `addresses.yaml`, has a `from`, and has no `to` before it.

## business.yaml

    version: 1
    name: Max Mustermann IT-Beratung
    owner: Max Mustermann
    kind: freiberuf
    tax_number: 12/345/67890
    profit_method: euer
    timezone: Europe/Berlin
    addresses:
    - address: berlin-mitte
      from: 2024-01-01

    field           required  value
    --------------  --------  -------------------------------------------
    version         yes       1
    name            yes       the name the business uses on invoices
    owner           yes       the natural person who is the taxpayer
    kind            yes       freiberuf or gewerbe
    tax_number      yes       the Steuernummer as the Finanzamt issued it
    profit_method   yes       euer
    timezone        yes       an IANA zone name, such as Europe/Berlin
    addresses       yes       periods as above, at least one in use

`profit_method` has one allowed value; a further regime adds a value and
the code that handles it, and `tax check master` rejects a value it does
not know.

## counterparties.yaml

    version: 1
    counterparties:
      telekom:
        name: Telekom Deutschland GmbH
        addresses:
        - address: telekom-bonn
          from: 2024-01-01
      acme:
        name: ACME Ltd
        addresses:
        - address: london
          from: 2025-03-01

    field      required  value
    ---------  --------  -----------------------------------------------
    name       yes       the counterparty's name as printed on documents
    addresses  no        periods as above

An address in force on the invoice date is required before an invoice can
be issued to a counterparty, since the recipient's address is a required
element of an invoice; `tax add invoice --issued` refuses a counterparty
without one, and `tax check logs` reports an issued invoice whose
counterparty had none. The master files cannot say who is a customer, so
`tax check master` does not. A supplier needs only a name.

## accounts.yaml

    version: 1
    accounts:
      giro:
        kind: bank
        name: Geschaeftskonto Sparkasse
        iban: DE02120300000000202051
        currency: EUR
      kasse:
        kind: cash
        name: Bargeld
        currency: EUR
      paypal:
        kind: service
        name: PayPal
        currency: EUR
      usd:
        kind: bank
        name: USD account
        iban: DE89370400440532013000
        currency: USD
      btc:
        kind: crypto
        name: Bitcoin wallet
        wallet: bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
        broker: kraken
        currency: BTC

    field      required         value
    ---------  ---------------  ----------------------------------------
    kind       yes              bank, cash, service or crypto
    name       yes              how the account is shown
    iban       for kind bank    the IBAN, with or without spaces; it is
                                read without them and its check digits
                                are verified
    wallet     for kind crypto  the wallet's address or id, as the chain
                                or the custodian shows it
    broker     no, crypto only  an id from counterparties.yaml, the
                                exchange or custodian that holds the
                                wallet
    currency   yes              an ISO 4217 code, or the asset's code
                                such as BTC for a crypto account

An account is one place money is held or moves through: a bank account,
the cash box, a payment service such as PayPal or Stripe, or a crypto
wallet. Its currency is the currency or asset the account is kept in; an
account in anything other than EUR is where the FIFO lots of
`doc/tax/entries.md` track that currency.
