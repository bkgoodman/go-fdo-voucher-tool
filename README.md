# go-fdo-voucher-tool

Repository `github.com/bkgoodman/go-fdo-voucher-tool`, command `fdo-voucher-tool` (named like
`go-fdo-meta-tool` / `fdo-meta-tool`; formerly `fdo-voucher`).

Inspect, sign over and push FDO ownership vouchers, addressing the next owner
by DID (FDO Voucher Transfer). A small CLI on the go-fdo library (`go-fdo`
submodule) for manufacturers, resellers and voucher services.

```text
fdo-voucher-tool inspect [-json] VOUCHER
fdo-voucher-tool resolve [-json] [-pin SHA256] DID
fdo-voucher-tool extend  -key OWNER.pem -to DID|PUB.pem [-pin SHA256] [-o OUT] [-json] VOUCHER
fdo-voucher-tool push    (-key KEY.pem | -token TOKEN) (-to DID | -url URL) [-pin SHA256]
                         [-serial S] [-model M] [-order O] [-reference R] [-json] VOUCHER
```

- **inspect**: GUID, device info, manufacturer key, owner chain (SPKI SHA-256
  of each key), entry signature check. PEM (`OWNERSHIP VOUCHER`, or the older
  `FDO OWNERSHIP VOUCHER`) or raw CBOR.
- **resolve**: a `did:web` (fetches the DID document) or `did:key`: key type,
  SPKI SHA-256, did:key form, `FDOVoucherRecipient` / `FDOVoucherHolder` URLs,
  display name (`fido-device-onboarding.name`) if the document has one.
- **extend**: signs the voucher over from its current owner (`-key` must be the
  last owner key, checked first) to the next owner, given as a DID or a public
  key / certificate PEM. Writes PEM.
- **push**: multipart POST of the PEM voucher to the DID's
  `FDOVoucherRecipient` (or `-url`). Authenticates with FDOKeyAuth using
  `-key` (with a DID, the receiver must also prove it holds the DID key) or a
  bearer `-token`. Refuses a voucher not signed over to the DID's key. Failures
  report the HTTP status (`-json`: `status_code`). Optional form fields:
  `-serial`, `-model`, and sales metadata `-order` (the seller's order
  number) and `-reference` (the purchaser's reference, e.g. a PO number), which
  the receiver may use to match the machine to an order (not signed).
- **-pin**: expected SHA-256 of the key's DER SubjectPublicKeyInfo
  (`openssl pkey -pubin -outform DER | sha256sum`); any other key is refused.

TLS certificates are not verified (vouchers carry their own signatures; pin
the key instead).

## Example: a reseller hands a voucher to a customer

```bash
fdo-voucher-tool resolve did:web:orchestrator.example.com
fdo-voucher-tool extend -key reseller.pem -to did:web:orchestrator.example.com -o out.fdoov in.fdoov
fdo-voucher-tool push   -key reseller.pem -to did:web:orchestrator.example.com -serial SN123 out.fdoov
```

## Build

```bash
git submodule update --init
CGO_ENABLED=0 go build -o fdo-voucher-tool .     # Go 1.25
```
