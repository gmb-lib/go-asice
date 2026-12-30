# Changelog

Notable changes to this library, newest first. Versions are git tags; this file is written
for whoever bumps the dependency — what changed, and what it means for code that already
uses it.

## v1.8.0

**A new signature that names a file by a SHA-1 digest is no longer taken, and the XML read in one
operation is bounded.** `CheckReferences`, and `BuildContainer`, which runs it, passed such a
signature, though the check is documented as one of SHA-2 digests, and `AddSignature` and `CoSign`
added it. And a small container whose signature files are full of XML took seconds and gigabytes of
allocations to read. Bump if you read containers you did not build.

### Added

- **`Limits.MaxXMLBytes`** (48 MiB) and **`Limits.MaxXMLElements`** (100,000 elements and
  attributes, added up) bound the signature files and the manifest of one operation, all of them
  together. The elements and attributes are counted before a file is decoded. A caller who sets only
  other fields has these defaults.

### Refused now, accepted before

- **A SHA-1 digest of a file** is refused by `CheckReferences`, `BuildContainer`, `AddSignature` and
  `CoSign` with the new `ErrSHA1Digest`, which `errors.Is` also takes for `ErrUnsupportedDigest`. The
  text names the file and SHA-1. Only the digests of files are looked at, not the algorithm of the
  signature itself. If your signer still makes such signatures, move it to SHA-256 or stronger before
  you bump. `BuildContainer` with `SkipReferenceCheck` builds as before.
- **More XML than the bounds** is refused with `ErrTooLarge` by every function that reads signature
  files or the manifest. `CheckReferences` and `BuildContainer` take no options and hold to the
  defaults. If you raised `MaxEntryBytes` to read signature files of more than 48 MiB, raise
  `MaxXMLBytes` too. A manifest of very many rows is now refused with `ErrTooLarge` before its rows
  are counted against `MaxEntries`.
- **A merge that would write more than the bounds** is refused with `ErrTooLarge` and writes nothing:
  `AddSignature` and `CoSign` count the signature files and the manifest already in the container
  with what they add, `BuildContainer` what it writes. So a container that already stands at a bound
  takes no further signature.

Containers already signed with SHA-1 are read and filled as before: `Inspect`, `Coverage`,
`ExtractSignatures`, `DataObjects` and `AddDocuments` take them, and `AddSignature` and `CoSign` add a
good new signature beside the old one.

### Fixed

- `MaxEntryBytes` or `MaxTotalBytes` set to `math.MaxInt64` refused every container.

## v1.7.0

**A container that two readers could read differently is now refused.** A ZIP may hold two entries
called `contract.pdf`: the reference check compared one of them with the signature, while a caller
reading the file by name could be handed the other. And a ZIP names its files in more than one
place, in front of each file and in the directory at its end: in a made archive a validator that
reads from the front checks one document, and this library, which goes by the directory, hands out
another. Bump if you read containers you did not build.

### Added

- **`Coverage`** says for every file of a container how many of its signatures cover it
  (`Covered`, `Changed`, `Unchecked`) and which files a signature names that are not there
  (`Missing`). `Inspect` gives the names a signature has, not whether the files still fit them.
  `NotCoveredByAll` and `Altered` on the result answer which files not every signature covers, and
  whether the container was changed after signing; `Unread` counts signature files of a form the
  library does not read.

### Refused now, accepted before

- **A signature file whose signed references are not in the XML-DSIG form** is refused with
  `ErrMalformedXAdES` by every function that reads signatures, and so is one nested deeper than
  256 elements.
- **A merged signature is held to the Limits** (`ErrTooLarge`, `ErrTooManyEntries`): `AddSignature`,
  `CoSign` and `BuildContainer`.
- **A manifest that lists more files than `Limits.MaxEntries`,** beside the row of the container
  itself, is refused with `ErrTooManyEntries`.
- **More than `Limits.MaxSignatures` signatures** (new, 1000 unless set) in one container or one
  call are refused with the new `ErrTooManySignatures`. A signature inside another counts too.
- **Signature files are what the European validator takes for them:** under `META-INF/` at any
  depth, `signature` in the name, no `Manifest`, ending `.xml`. Containers that looked unsigned, or
  had fewer signatures, may now show more. `IsSignatureFile` answers for a name.
- **Reading a signature file costs no more than its size asks** for files made to cost more.
- **`Inspect`, `DataObjects`, `ExtractSignatures`, `AddSignature`, `CoSign` and `AddDocuments`**
  refuse a container with two entries of one name: documents, signature files, the manifest or the
  `mimetype`. Folder entries are not compared. The error wraps `ErrInvalidContainer` and the new
  `ErrDuplicateEntry`, and names the entry.
- **The same functions take an archive only in the plain form that every reader reads alike**:
  files from the first byte on, one behind the other, each with the name, sizes and packing the
  directory gives it, then the directory, then its end, once. Refused are a file left out of the
  directory, bytes in front of, between or behind the parts, a second size or name, an encrypted
  file, a packing other than none or Deflate, and a name that is not UTF-8. The error wraps
  `ErrInvalidContainer` and the new `ErrAmbiguousArchive`. To see where a file ends, its data is
  unpacked and not kept; past 1 GiB in all the answer is `ErrTooLarge`. A file that does not fit its
  checksum is refused with `ErrInvalidContainer`, also by `Inspect`.
- **Two names are one** when they are equal after backslashes are read as slashes and the path is
  cleaned: `contract.pdf`, `./contract.pdf` and `.\contract.pdf`. Letter case is kept, so `A.txt`
  and `a.txt` remain two names.
- **`CheckReferences`, `BuildContainer` and `AddDocuments`** refuse two documents of one name with
  `ErrBadDocumentName`.
- **`AddDocuments`** compares a document with what every signature in the container records for it, not with the
  last one alone, and does so for a document the container already holds (`ErrDigestMismatch`). One
  that no signature refers to is refused (`ErrFilenameMismatch`).
- **`BuildContainer` and `AddDocuments`** hold document names to the rules `BuildUnsigned` already
  had (safe, not reserved, not a folder's), `BuildContainer` also with `SkipReferenceCheck`.
  `BuildUnsigned` now compares and reserves names by the rule above.

### Fixed

- **`AddDocuments` no longer drops what the container already held.** Data objects that were there,
  folder entries and other files under `META-INF/` are kept byte for byte; before, only the
  `mimetype`, the supplied documents, the manifest and `signatures*.xml` were written.

- **Signature files are read under every name the ASiC-E form allows, `META-INF/*signatures*.xml`.** Only
  `signatures.xml` and `signatures<N>.xml` were read, so a container whose files are called
  `edoc-signatures-S1.xml`, as signing programs in use write them, looked unsigned to `Inspect` and
  gave `ErrNoSignatures` from `ExtractSignatures`. `CheckReferences` and `AddDocuments` see these
  signatures too. A caller that counts signatures will find more of them in such files.

### What a caller has to do

- Nothing for containers that signing programs write. A caller that maps errors gets
  `ErrInvalidContainer` as before, and can tell these cases with `errors.Is` and
  `ErrDuplicateEntry` or `ErrAmbiguousArchive`: both are worth a security event.
- A program that writes containers with Go's `archive/zip` should write the `mimetype` with
  `CreateRaw`: through `CreateHeader` an entry that is not packed gets its size behind it, which some
  readers cannot read, and which is refused here.
- **`Sniff` does not compare names** and still passes such a container: follow it with `Inspect`.
- A caller that builds containers from uploaded files should expect `ErrBadDocumentName` for two
  uploads of one name.

## v1.6.6

**Requires Go 1.27.5** (was 1.27.4), so a consumer on an older toolchain will not build this version. No source change and no dependency change: every exported symbol, signature and behaviour is as in v1.6.5.

## v1.6.5

**Requires Go 1.27.4** (was 1.27.3), so a consumer on an older toolchain will not build this version. No source change and no dependency change: every exported symbol, signature and behaviour is as in v1.6.4.

## v1.6.4

No library code changed. The module now requires Go 1.27.3 (was 1.27.2); CI follows the version
in `go.mod`.

## v1.6.3

No library code changed since v1.6.2, so nothing this library does behaves differently. There is
one thing to act on before you bump: **it now needs Go 1.27.2**.

### Changed

- **The module declares `go 1.27.2`** (was `1.27.0`), so your own module has to be on Go 1.27.2
  before it can build against this one. No vulnerability in Go 1.27.0 reached this library's code
  (`govulncheck` found none before the move either). The minimum moves with the other gmb-lib
  libraries, which do need the 1.27.2 security fixes, so a consumer has one Go version to meet.
  Raise your own module's `go` directive to `1.27.2`; from there the go command downloads and uses
  that toolchain by itself. CI that reads `go-version-file: go.mod` follows with no workflow edit.

  This library still has **no module dependencies at all**.

### Notes

- CI's pinned GitHub Actions moved to their current commits. No code changed with it.

- **CI's linter moved to golangci-lint v2.14.0** (was v2.13.1). The earlier release cannot read Go 1.27.2's
  compiled standard library and stops before linting anything. No code changed with it.

- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**, and both fuzz targets for 30 seconds
  each with no failing input; `govulncheck` finds nothing.

## v1.6.2

No library code changed since v1.6.1, so nothing this library does behaves differently. There is
one thing to act on before you bump: **it now needs Go 1.27**.

### Changed

- **The module declares `go 1.27.0`** (was `1.26.6`), so your own module has to be on Go 1.27
  before it can build against this one. A dependency's `go` line does **not** make the go command
  fetch a newer toolchain for you — measured both ways: a consumer whose own `go` directive is
  lower stops with a `requires go >= 1.27.0 (running go 1.26.6)` error, and it stops there with
  `GOTOOLCHAIN` on its `auto` default just as it does under `local`. Raise your own `go` directive
  to `1.27.0` first; from there the go command downloads and uses the 1.27 toolchain by itself, so
  nobody has to install Go by hand. CI that reads `go-version-file: go.mod` follows the bump with
  no workflow edit — a workflow naming a Go version in the YAML needs that line changed.

  This library still has **no module dependencies at all**: the standard library is the whole
  dependency surface, as it has been since v1.2.0.

### Notes

- **The copyright holder is now named in full** — `SIA "Go Make Bytes"` instead of
  `go-make-bytes`. Same MIT licence, same terms; only the holder's legal name is spelled out. Worth
  a glance if you carry the licence text in a notices file.

- The repository gained the open-source kit it was missing — `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, a secret-scan configuration and the README sections pointing at them —
  plus this file. The advisory DCO workflow was removed now that the sign-off is enforced by the
  organisation's app together with a branch ruleset; what a contribution has to carry is unchanged.
  CI now also runs on pushes to `develop`, and its `setup-go` and `golangci-lint` pins were rolled
  forward. No code changed with any of it.

- The gate is green on Go 1.27: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`, and
  `go test -race` with **0 races**; `govulncheck` finds nothing.

---

The entries below were **reconstructed from git history** rather than written at the time, so they
say what each tag contains, not why it was decided. They cover what a consumer would have to act on;
releases that only moved build plumbing are named as such.

## v1.6.1

Housekeeping. No library code changed — the `go` directive moved to 1.26.6 and the CI workflows
were reworked.

## v1.6.0

Additive: existing code compiles and behaves unchanged.

### Added

- **`BuildUnsigned(docs []File) ([]byte, error)`** assembles a signature-less `.asice` — mimetype,
  data objects and manifest, with no `signatures*.xml`. It fixes the data-object order up front, so
  the first signature is then added exactly like any parallel one, through `AddSignature` or
  `CoSign`. This is what lets a container exist before anyone has signed it.

- **Document names are validated** when a container is built: safe, non-reserved and unique, with
  `ErrBadDocumentName` when they are not. A name that would escape the container, or collide with a
  reserved entry, is refused at build time rather than producing a container a reader has to defend
  against.

## v1.5.0

Behaviour arrives on bump with nothing to opt into: **every container-reading function now
decompresses under limits**, so a crafted archive cannot exhaust memory.

### Added

- **Decompression limits.** `Limits` (`MaxEntryBytes`, `MaxTotalBytes`, `MaxEntries`),
  `DefaultLimits`, and the `WithLimits(Limits) Option` that overrides them per call. Enforcement
  wraps the readers themselves, so the ZIP headers' declared sizes are never trusted. Two new
  sentinels report a breach: **`ErrTooLarge`** (decompressed content exceeds a cap) and
  **`ErrTooManyEntries`**.

- **`Sniff(data []byte) error`** — a strict outer-shape check for untrusted bytes: ZIP magic at
  offset 0, which rejects prefixed and polyglot files, plus a `mimetype` first entry stored
  uncompressed carrying the exact ASiC-E media type. Shape only; no signature or crypto checks.
  **`IsZip(data []byte) bool`** answers the narrower "is this a ZIP at all" question.

### Changed

- `Inspect`, `DataObjects`, `ExtractSignatures`, `AddSignature`, `CoSign` and `AddDocuments` all
  read under `DefaultLimits` unless you pass your own. A container larger than those defaults that
  used to be read now returns `ErrTooLarge` or `ErrTooManyEntries` — raise the caps with
  `WithLimits` where that is legitimate traffic rather than removing the guard.

## v1.4.0

No new API. One change is visible to code that inspects errors.

### Changed

- **The XAdES parse errors wrap their cause instead of formatting it.** `ErrMalformedXAdES` was
  joined to the underlying XML error with `%v`, which flattened it into text; it now uses `%w`, so
  `errors.Is` and `errors.As` reach the `encoding/xml` error underneath. Code matching on
  `ErrMalformedXAdES` is unaffected — that half already worked.

- Build plumbing otherwise: the CI workflows were extended, dependency review added, and the `go`
  directive moved to 1.26.5.

## v1.3.0

Additive: existing code compiles and behaves unchanged. This is the release that made **fileless
(hash-only) signing** a one-call job instead of a sequence the caller had to assemble.

### Added

- **`CoSign(original, fileless []byte) ([]byte, error)`** adds the signature(s) carried by a
  fileless container — the hash-only result a signing service returns when it never held the file
  bytes — as parallel co-signature(s) on an existing, complete container. It is the one-call form
  of `ExtractSignatures` followed by `AddSignature`, so the caller never has to crack the fileless
  result itself. The co-signature has to reference exactly the data objects the original already
  holds (same filenames, same digests) or the call fails with `ErrSignatureTargetMismatch`; the
  original's data objects and prior signatures are copied byte for byte, so signatures that were
  valid stay valid.

- **`DataObjects(container []byte) ([]File, error)`** returns the container-root data objects with
  their bytes — use it to recompute the digests a co-signature has to reference.

### Fixed

- **Namespace injection no longer breaks the XML it repairs.** `injectNamespaces` formatted the
  inherited namespace declarations incorrectly when splicing them into a signature element.

## v1.2.0

Initial code. The reusable ASiC-E packaging core: `BuildContainer`, `AddSignature`, `Inspect`,
`CheckReferences`, `ExtractSignatures` and `AddDocuments`, working over digests and XAdES
references only — no network I/O, no authentication, no HTTP, and no cryptographic signature
verification, which is delegated to an external validator.
