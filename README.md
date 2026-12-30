# asice

A small, framework-agnostic Go library for assembling and inspecting **ASiC-E**
(`.asice`) containers that hold **XAdES** signatures, per
[ETSI EN 319 162-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/01.01.00_30/en_31916201v010100v.pdf)
(ASiC) and ETSI EN 319 132-1 (XAdES).

```
go get github.com/gmb-lib/go-asice
```

See [`CHANGELOG.md`](./CHANGELOG.md) for what each release changed, and what it means for code that
already uses this library, before you bump.

It is the reusable packaging core. By design it does **no network I/O, no authentication, no
HTTP**, and performs **no cryptographic signature verification** — that SHALL BE
delegated to an external validator (example: `EU DSS`). The only checks here are
over **file digests and XAdES references** (hashing + XML reading), which keeps
the dependency surface to the standard library.

## API

| Function | Purpose |
|---|---|
| `BuildContainer(docs, signatures, opts) ([]byte, error)` | Assemble a new `.asice` from 1..N documents + 1..N XAdES signatures. Validates names as `BuildUnsigned` does, also with `SkipReferenceCheck`. |
| `BuildUnsigned(docs) ([]byte, error)` | Assemble a signature-less `.asice` holding 1..N documents (mimetype + data objects + manifest, no `signatures*.xml`). Fixes the data-object order up front; the first signature is then added like any parallel one (`AddSignature` / `CoSign`). Validates names (safe, non-reserved, unique — `ErrBadDocumentName`). |
| `AddSignature(container, newSignature) ([]byte, error)` | Add a parallel (co-) signature to an existing `.asice` — including one with **zero** signatures so far; derives the next `signatures*.xml` index itself. A new signature that names a file by SHA-1 is refused (`ErrSHA1Digest`), by `CoSign` too; the signatures already there are not judged. |
| `CoSign(original, fileless) ([]byte, error)` | Add the signature(s) from a fileless (hash-only) container as parallel co-signature(s) on a complete container; one-call `ExtractSignatures` + `AddSignature`. |
| `AddDocuments(container, docs) ([]byte, error)` | Complete a fileless (hash-signed) container by inserting the data objects; verifies filename and digest before inserting. Keeps every other entry the container holds; validates the supplied names as `BuildUnsigned` does. |
| `ExtractSignatures(container) ([]File, error)` | Return the XAdES signature files from a container (including a fileless one); output is suitable for `AddSignature`. |
| `DataObjects(container) ([]File, error)` | Return the container-root data objects (signed files) with their bytes; use to recompute the digests a co-signature must reference. |
| `Inspect(container) (Manifest, []SignatureInfo, []DataObject, error)` | Enumerate manifest, signatures, and data objects. |
| `Coverage(container) (ContainerCoverage, error)` | Say for every file how many of the signatures cover it, and which files a signature names that are not there. |
| `CheckReferences(docs, signatures) error` | Verify signatures reference exactly the supplied documents (count + filename + SHA-2 digest). A file named with a SHA-1 digest is refused (`ErrSHA1Digest`, also `ErrUnsupportedDigest`), by `BuildContainer` too; a container already signed that way is still read and filled. Two documents of one name are refused (`ErrBadDocumentName`). |
| `Sniff(data) error` | Strict outer-shape check for untrusted bytes: ZIP magic at offset 0 (rejects prefixed/polyglot files) + a `mimetype` first entry, stored uncompressed, with the exact ASiC-E media type. Shape only — no signature or crypto checks, and entry names are not compared there: `Inspect` does that. |
| `IsZip(data) bool` | ZIP local-file-header magic at offset 0 (byte check only). Combine with `Sniff` to tell "plain ZIP" apart from "ASiC-E". |

### Reading untrusted containers — decompression limits

Every container-reading function (`Inspect`, `Coverage`, `DataObjects`, `ExtractSignatures`,
`AddSignature`, `CoSign`, `AddDocuments`, `Sniff`) decompresses entries under
**limits**, so a crafted archive (a "zip bomb") cannot exhaust memory: a
per-entry cap, a total cap across the operation, an entry-count cap, which also
bounds the rows of the manifest, a cap on the signatures read, and two on the XML
of the signature files and the manifest, all of them together: bytes, and elements
and attributes. `AddSignature`, `CoSign` and `BuildContainer` write no container
that would be over the last two.
Enforcement wraps the readers themselves — the ZIP headers' declared sizes are
never trusted. Defaults (`DefaultLimits`: 64 MiB per entry, 128 MiB total,
512 entries, 1000 signatures, 48 MiB of XML with 100,000 elements and attributes) suit real
containers, also a signature with a large revocation list in it. A small file made to cost much is
still read for up to a second under them; where anybody may send one, set `MaxXMLBytes` lower.
Override per call:

```go
_, _, _, err := asice.Inspect(data, asice.WithLimits(asice.Limits{MaxEntryBytes: 8 << 20}))
// errors.Is(err, asice.ErrTooLarge) / errors.Is(err, asice.ErrTooManyEntries)
// errors.Is(err, asice.ErrTooManySignatures)
```

A non-positive field in `WithLimits` keeps its default, so raising one limit
never silently disables the others.

A ZIP may hold two entries of one name, and a reader could then check one and
hand out the other. Every function above except `Sniff` refuses such a container
(`ErrInvalidContainer` and `ErrDuplicateEntry`). Names are compared with
backslashes read as slashes and the path cleaned (`a.pdf` and `./a.pdf` are one
name), letter case kept; folder entries are left out.

A ZIP also names its files in more than one place: in front of each file, and in
the directory at the end. In a made archive these differ, and a validator that
reads from the front checks another document than this library, which goes by the
directory, hands out. The same functions therefore take an archive only in the
plain form that every reader reads alike, and refuse any other
(`ErrInvalidContainer` and `ErrAmbiguousArchive`): one file behind the other from
the first byte on, each as the directory says, then the directory and its end,
with nothing between or behind them.

### Example

```go
docs := []asice.File{
    {Name: "contract.pdf", Data: pdfBytes},
}
sigs := []asice.File{
    {Name: "xades.xml", Data: xadesBytes}, // detached XAdES from CSC / wallet
}

// Optional: validate references explicitly (BuildContainer also does this
// unless BuildOptions.SkipReferenceCheck is set).
if err := asice.CheckReferences(docs, sigs); err != nil {
    log.Fatal(err)
}

container, err := asice.BuildContainer(docs, sigs, nil)
if err != nil {
    log.Fatal(err)
}
// `container` is the raw .asice — hand it to external validation service to validate.

// Later, a second party co-signs the same data objects:
updated, err := asice.AddSignature(container, secondXadesBytes)
```

### Which files the signatures cover

A container may hold a file that not every signature names, for instance one put
in after the first signature. `Coverage` gives the number of signatures; for every
file how many of them cover it (`Covered`: named, and the digest fits), whether
one names it with a digest that does not fit (`Changed`) and how many name it with
a digest this library cannot compute (`Unchecked`: an unknown algorithm, or a
digest over a transformed file); and the names the signatures have that the
container has not (`Missing`: no entry of that name at all). Only data objects
are held against their digests. Its methods answer the two questions a caller
has: `NotCoveredByAll` gives the files that at least one signature does not name,
and `Altered` says that a file was changed or is missing. `Unread` counts
signature files of a form this library does not read (CAdES, `.p7s`): nothing is
known of what they cover. Only digests are
compared; the signatures themselves are for the validator.

### Which entries are signature files

The rule is the European validator's (DSS): an entry under `META-INF/`, at any
depth, with `signature` in its name and without `Manifest`, ending `.xml`
(XAdES, read here) or `.p7s` (CAdES, not read); `IsSignatureFile` answers for a
name. A file named `META-INF/*signatures*.xml` has to hold a signature; another
XML file that the rule takes and that holds none is left alone.

A signature that is merged into a container carries the namespaces it stood
under; what that makes is held to the Limits (`ErrTooLarge`,
`ErrTooManyEntries`). A signature file nested deeper than 256 elements is refused.

## What it produces

A standards-shaped ASiC-E ZIP:

- `mimetype` — **first entry, stored uncompressed**, value
  `application/vnd.etsi.asic-e+zip`, written with a clean local header (no data
  descriptor) so it can be read as the container's leading bytes.
- the original document(s) in the container root.
- `META-INF/manifest.xml` — OpenDocument-style manifest; root file-entry
  media-type is always the ASiC-E type, then one entry per data object.
- `META-INF/signatures0.xml`, `signatures1.xml`, … — each a `XAdESSignatures`
  wrapper around one detached `ds:Signature`. (No `ASiCManifest.xml`: for the
  XAdES profile the per-file references live inside the signature.)

`AddSignature` copies all existing entries **byte-for-byte** (preserving
compressed bytes and CRC) and only appends a new signature file, so previously
valid signatures are never disturbed. The input container is treated as
immutable.

### National profile: validated-by-construction

The library does not hand-tune profile specifics beyond the manifest rule above.
A container is considered conformant once it passes validation through external validation service, `EU DSS` for example. 

## Errors

Mismatches return sentinel errors (use `errors.Is`):

`ErrFileCountMismatch`, `ErrFilenameMismatch`, `ErrDigestMismatch`,
`ErrSignatureTargetMismatch` (parallel signing), `ErrMalformedXAdES`,
`ErrUnsupportedDigest`, `ErrSHA1Digest` (with `ErrUnsupportedDigest`), `ErrInvalidContainer`, `ErrNoDocuments`,
`ErrNoSignatures`, `ErrBadDocumentName` (document name validation),
`ErrDuplicateEntry` (two entries of one name, with `ErrInvalidContainer`),
`ErrAmbiguousArchive` (an archive with two readings, with `ErrInvalidContainer`),
`ErrTooLarge` / `ErrTooManyEntries` (decompression and XML limits).

## Scope / non-goals

- No key handling, no signature *creation* — the signer signs externally
  (wallet / CSC / own tools).
- No in-process signature cryptography — validation SHALL BE delegated to external validation service, `EU DSS` for example.
- Countersignatures are out of scope (parallel/co-signatures only).

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) names the gate a
change has to pass, what a change to this library needs, and the sign-off every commit carries.

Suspected vulnerabilities go through the private route in [SECURITY.md](SECURITY.md) — never a
public issue.

## License

MIT — see [LICENSE](./LICENSE).
