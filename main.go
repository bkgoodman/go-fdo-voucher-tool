// SPDX-FileCopyrightText: (C) 2026 Dell Technologies
// SPDX-License-Identifier: Apache 2.0

// fdo-voucher-tool: inspect, sign over (extend) and push FDO ownership vouchers,
// addressing the next owner by DID (FDO Voucher Transfer).
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/fido-device-onboard/go-fdo"
	"github.com/fido-device-onboard/go-fdo/cbor"
	"github.com/fido-device-onboard/go-fdo/did"
	"github.com/fido-device-onboard/go-fdo/transfer"
)

const usage = `fdo-voucher-tool: inspect, sign over and push FDO ownership vouchers

Usage:
  fdo-voucher-tool inspect [-json] VOUCHER
  fdo-voucher-tool resolve [-json] DID
  fdo-voucher-tool extend  -key OWNER.pem -to DID|PUB.pem [-pin SHA256] [-o OUT] [-json] VOUCHER
  fdo-voucher-tool push    (-key KEY.pem | -token TOKEN) (-to DID | -url URL) [-pin SHA256]
                           [-serial S] [-model M] [-order O] [-reference R] [-json] VOUCHER

  inspect  GUID, device info, manufacturer key, owner chain of a voucher (PEM or CBOR)
  resolve  public key (SPKI SHA-256, did:key) and voucher push URL of a did:web / did:key
  extend   sign the voucher over from its current owner (-key, must be the last owner key)
           to the next owner: a DID (resolved) or a public key PEM; writes PEM (-o or stdout)
  push     send the voucher (PEM, multipart) to the owner's FDOVoucherRecipient URL
           (from the did:web, or -url); authenticates with FDOKeyAuth using -key, or a
           bearer -token. With a DID, FDOKeyAuth also checks the receiver holds the DID key.

  -pin     expected SHA-256 (hex) of the next owner's DER SubjectPublicKeyInfo
           (openssl pkey -pubin -outform DER | sha256sum); refuses any other key.

TLS certificates are not checked (vouchers carry their own signatures; pin the key).
Exit codes: 0 ok, 1 error, 2 usage; push failures print the HTTP status.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "inspect":
		err = cmdInspect(os.Args[2:])
	case "resolve":
		err = cmdResolve(os.Args[2:])
	case "extend":
		err = cmdExtend(os.Args[2:])
	case "push":
		err = cmdPush(os.Args[2:])
	case "-h", "-help", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(os.Stderr, "fdo-voucher-tool %s: %v\n", os.Args[1], err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "fdo-voucher-tool %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

type usageError string

func (e usageError) Error() string { return string(e) }

// parse parses flags that may come before or after the positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError(err.Error())
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func oneArg(fs *flag.FlagSet, args []string, what string) (string, error) {
	pos, err := parse(fs, args)
	if err != nil {
		return "", err
	}
	if len(pos) != 1 {
		return "", usageError("expected one " + what + " argument")
	}
	return pos[0], nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// --- inspect ---

type voucherSummary struct {
	GUID            string   `json:"guid"`
	DeviceInfo      string   `json:"device_info"`
	Version         uint16   `json:"version"`
	ManufacturerKey keyInfo  `json:"manufacturer_key"`
	Entries         int      `json:"entries"`
	OwnerKey        keyInfo  `json:"owner_key"`
	EntriesValid    bool     `json:"entries_valid"`
	EntriesError    string   `json:"entries_error,omitempty"`
	OwnerChain      []string `json:"owner_chain_spki_sha256"`
}

type keyInfo struct {
	Type         string `json:"type"`
	SPKISHA256   string `json:"spki_sha256"`
	DIDKey       string `json:"did_key,omitempty"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
}

func describeKey(pub crypto.PublicKey) keyInfo {
	ki := keyInfo{Type: keyTypeName(pub)}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		sum := sha256.Sum256(der)
		ki.SPKISHA256 = hex.EncodeToString(sum[:])
		ki.PublicKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	if dk, err := did.FormatDIDKey(pub); err == nil {
		ki.DIDKey = dk
	}
	return ki
}

func keyTypeName(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "EC " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	default:
		return fmt.Sprintf("%T", pub)
	}
}

func summarize(v *fdo.Voucher) (*voucherSummary, error) {
	mfg, err := v.Header.Val.ManufacturerKey.Public()
	if err != nil {
		return nil, fmt.Errorf("manufacturer key: %w", err)
	}
	owner, err := v.OwnerPublicKey()
	if err != nil {
		return nil, fmt.Errorf("owner key: %w", err)
	}
	s := &voucherSummary{
		GUID:            hex.EncodeToString(v.Header.Val.GUID[:]),
		DeviceInfo:      v.Header.Val.DeviceInfo,
		Version:         v.Version,
		ManufacturerKey: describeKey(mfg),
		Entries:         len(v.Entries),
		OwnerKey:        describeKey(owner),
		EntriesValid:    true,
	}
	s.OwnerChain = append(s.OwnerChain, s.ManufacturerKey.SPKISHA256)
	for _, e := range v.Entries {
		pub, err := e.Payload.Val.PublicKey.Public()
		if err != nil {
			return nil, fmt.Errorf("entry key: %w", err)
		}
		s.OwnerChain = append(s.OwnerChain, describeKey(pub).SPKISHA256)
	}
	if err := v.VerifyEntries(); err != nil {
		s.EntriesValid, s.EntriesError = false, err.Error()
	}
	return s, nil
}

func cmdInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	path, err := oneArg(fs, args, "voucher")
	if err != nil {
		return err
	}
	v, err := readVoucher(path)
	if err != nil {
		return err
	}
	s, err := summarize(v)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(s)
	}
	fmt.Printf("GUID:              %s\n", s.GUID)
	fmt.Printf("Device info:       %s\n", s.DeviceInfo)
	fmt.Printf("Protocol version:  %d\n", s.Version)
	fmt.Printf("Manufacturer key:  %s, SPKI SHA-256 %s\n", s.ManufacturerKey.Type, s.ManufacturerKey.SPKISHA256)
	fmt.Printf("Entries:           %d\n", s.Entries)
	fmt.Printf("Owner key:         %s, SPKI SHA-256 %s\n", s.OwnerKey.Type, s.OwnerKey.SPKISHA256)
	for i, fp := range s.OwnerChain {
		fmt.Printf("  chain[%d]         %s\n", i, fp)
	}
	if s.EntriesValid {
		fmt.Println("Entry signatures:  valid")
	} else {
		fmt.Printf("Entry signatures:  INVALID (%s)\n", s.EntriesError)
	}
	return nil
}

// --- resolve ---

type resolved struct {
	DID          string  `json:"did"`
	Name         string  `json:"name,omitempty"`
	Key          keyInfo `json:"key"`
	VoucherPush  string  `json:"voucher_recipient_url,omitempty"`
	VoucherPull  string  `json:"voucher_holder_url,omitempty"`
	ResolvedFrom string  `json:"resolved_from,omitempty"`
}

func resolveDID(didURI, pin string) (*resolved, crypto.PublicKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := (&did.Resolver{}).Resolve(ctx, didURI) // nil HTTPClient: no TLS verification
	if err != nil {
		return nil, nil, fmt.Errorf("resolving %s: %w", didURI, err)
	}
	r := &resolved{DID: didURI, Name: res.Name, Key: describeKey(res.PublicKey), VoucherPush: res.VoucherRecipientURL}
	if strings.HasPrefix(didURI, "did:web:") {
		r.ResolvedFrom, _ = did.WebDIDToURL(didURI)
	}
	if res.Document != nil {
		for _, svc := range res.Document.Service {
			if svc.Type == "FDOVoucherHolder" {
				r.VoucherPull = svc.ServiceEndpoint
			}
		}
	}
	if err := checkPin(r.Key.SPKISHA256, pin); err != nil {
		return nil, nil, err
	}
	return r, res.PublicKey, nil
}

func checkPin(fp, pin string) error {
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(pin), "sha256:"))
	if want != "" && want != fp {
		return fmt.Errorf("key SPKI SHA-256 %s does not match -pin %s", fp, want)
	}
	return nil
}

func cmdResolve(args []string) error {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	pin := fs.String("pin", "", "expected SPKI SHA-256 of the key")
	d, err := oneArg(fs, args, "DID")
	if err != nil {
		return err
	}
	r, _, err := resolveDID(d, *pin)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(r)
	}
	fmt.Printf("DID:               %s\n", r.DID)
	if r.Name != "" {
		fmt.Printf("Name:              %s\n", r.Name)
	}
	if r.ResolvedFrom != "" {
		fmt.Printf("Document:          %s\n", r.ResolvedFrom)
	}
	fmt.Printf("Key:               %s, SPKI SHA-256 %s\n", r.Key.Type, r.Key.SPKISHA256)
	fmt.Printf("did:key:           %s\n", r.Key.DIDKey)
	if r.VoucherPush != "" {
		fmt.Printf("Push URL:          %s\n", r.VoucherPush)
	}
	if r.VoucherPull != "" {
		fmt.Printf("Pull URL:          %s\n", r.VoucherPull)
	}
	return nil
}

// --- extend ---

// nextOwnerKey resolves -to: a DID, or a PEM file with a public key or certificate.
func nextOwnerKey(to, pin string) (crypto.PublicKey, string, error) {
	if strings.HasPrefix(to, "did:") {
		r, pub, err := resolveDID(to, pin)
		if err != nil {
			return nil, "", err
		}
		return pub, r.VoucherPush, nil
	}
	pub, err := loadPublicKey(to)
	if err != nil {
		return nil, "", err
	}
	if err := checkPin(describeKey(pub).SPKISHA256, pin); err != nil {
		return nil, "", err
	}
	return pub, "", nil
}

func extend(v *fdo.Voucher, owner crypto.Signer, next crypto.PublicKey) (*fdo.Voucher, error) {
	cur, err := v.OwnerPublicKey()
	if err != nil {
		return nil, fmt.Errorf("current owner key: %w", err)
	}
	if !samePublicKey(cur, owner.Public()) {
		return nil, fmt.Errorf("-key is not the voucher's current owner key (owner SPKI SHA-256 %s, -key %s)",
			describeKey(cur).SPKISHA256, describeKey(owner.Public()).SPKISHA256)
	}
	switch k := next.(type) {
	case *ecdsa.PublicKey:
		return fdo.ExtendVoucher(v, owner, k, nil)
	case *rsa.PublicKey:
		return fdo.ExtendVoucher(v, owner, k, nil)
	default:
		return nil, fmt.Errorf("unsupported next owner key type %T", next)
	}
}

func samePublicKey(a, b crypto.PublicKey) bool {
	ea, err1 := x509.MarshalPKIXPublicKey(a)
	eb, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && string(ea) == string(eb)
}

func cmdExtend(args []string) error {
	fs := flag.NewFlagSet("extend", flag.ContinueOnError)
	keyFile := fs.String("key", "", "current owner private key PEM")
	to := fs.String("to", "", "next owner: DID or public key PEM file")
	pin := fs.String("pin", "", "expected SPKI SHA-256 of the next owner key")
	out := fs.String("o", "", "output file (default stdout)")
	asJSON := fs.Bool("json", false, "print a JSON summary to stdout (requires -o)")
	path, err := oneArg(fs, args, "voucher")
	if err != nil {
		return err
	}
	if *keyFile == "" || *to == "" {
		return usageError("-key and -to are required")
	}
	if *asJSON && *out == "" {
		return usageError("-json requires -o")
	}
	v, err := readVoucher(path)
	if err != nil {
		return err
	}
	owner, err := loadPrivateKey(*keyFile)
	if err != nil {
		return err
	}
	next, _, err := nextOwnerKey(*to, *pin)
	if err != nil {
		return err
	}
	nv, err := extend(v, owner, next)
	if err != nil {
		return err
	}
	data, err := fdo.FormatVoucherPEM(nv)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return err
	}
	s, err := summarize(nv)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(s)
	}
	fmt.Fprintf(os.Stderr, "Signed over %s to %s (SPKI SHA-256 %s), %d entries: %s\n",
		s.GUID, keyTypeName(next), s.OwnerKey.SPKISHA256, s.Entries, *out)
	return nil
}

// --- push ---

type pushResult struct {
	GUID       string `json:"guid"`
	URL        string `json:"url"`
	Auth       string `json:"auth"`
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
}

func cmdPush(args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	keyFile := fs.String("key", "", "FDOKeyAuth private key PEM (the sender's key)")
	token := fs.String("token", "", "bearer token instead of FDOKeyAuth")
	to := fs.String("to", "", "owner DID (gives the push URL and the receiver key)")
	pushURL := fs.String("url", "", "voucher push URL (overrides the DID's)")
	pin := fs.String("pin", "", "expected SPKI SHA-256 of the owner (DID) key")
	serial := fs.String("serial", "", "serial number form field")
	model := fs.String("model", "", "model number form field")
	order := fs.String("order", "", "order number form field (the seller's order)")
	reference := fs.String("reference", "", "reference form field (the purchaser's reference, e.g. PO number)")
	asJSON := fs.Bool("json", false, "JSON output")
	path, err := oneArg(fs, args, "voucher")
	if err != nil {
		return err
	}
	if (*keyFile == "") == (*token == "") {
		return usageError("exactly one of -key or -token is required")
	}
	if *to == "" && *pushURL == "" {
		return usageError("-to or -url is required")
	}
	v, err := readVoucher(path)
	if err != nil {
		return err
	}
	var serverKey crypto.PublicKey
	dest := *pushURL
	if *to != "" {
		r, pub, err := resolveDID(*to, *pin)
		if err != nil {
			return err
		}
		serverKey = pub
		if dest == "" {
			dest = r.VoucherPush
		}
		if !samePublicKey(pub, mustOwner(v)) {
			return fmt.Errorf("voucher is not signed over to %s (owner SPKI SHA-256 %s, DID key %s); run extend first",
				*to, describeKey(mustOwner(v)).SPKISHA256, r.Key.SPKISHA256)
		}
	}
	if dest == "" {
		return fmt.Errorf("%s has no FDOVoucherRecipient service; use -url", *to)
	}
	res := pushResult{GUID: hex.EncodeToString(v.Header.Val.GUID[:]), URL: dest, Auth: "bearer"}
	err = push(v, dest, *keyFile, *token, serverKey, transfer.VoucherInfo{SerialNumber: *serial, ModelNumber: *model, OrderNumber: *order, Reference: *reference})
	if *keyFile != "" {
		res.Auth = "fdokeyauth"
	}
	var pe *transfer.PushError
	switch {
	case err == nil:
		res.OK, res.StatusCode = true, 200
	case errors.As(err, &pe):
		res.StatusCode, res.Error = pe.StatusCode, strings.TrimSpace(pe.Body)
	default:
		res.Error = err.Error()
	}
	if *asJSON {
		if perr := printJSON(res); perr != nil {
			return perr
		}
	} else if res.OK {
		fmt.Printf("Pushed %s to %s (%s): HTTP 200\n", res.GUID, res.URL, res.Auth)
	}
	if !res.OK {
		if res.StatusCode != 0 {
			return fmt.Errorf("push to %s: HTTP %d: %s", dest, res.StatusCode, res.Error)
		}
		return fmt.Errorf("push to %s: %s", dest, res.Error)
	}
	return nil
}

func mustOwner(v *fdo.Voucher) crypto.PublicKey {
	pub, _ := v.OwnerPublicKey()
	return pub
}

// info carries the optional form fields (serial, model, order, reference).
func push(v *fdo.Voucher, dest, keyFile, token string, serverKey crypto.PublicKey, info transfer.VoucherInfo) error {
	if keyFile != "" {
		key, err := loadPrivateKey(keyFile)
		if err != nil {
			return err
		}
		// FDOKeyAuth endpoints are {push URL}/auth/hello and /auth/prove.
		u, err := url.Parse(dest)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid push URL %q", dest)
		}
		res, err := (&transfer.FDOKeyAuthClient{
			CallerKey:       key,
			BaseURL:         u.Scheme + "://" + u.Host,
			PathPrefix:      strings.TrimRight(u.Path, "/"),
			ServerPublicKey: serverKey,
		}).Authenticate()
		if err != nil {
			return fmt.Errorf("FDOKeyAuth: %w", err)
		}
		token = res.SessionToken
	}
	raw, err := cbor.Marshal(v)
	if err != nil {
		return err
	}
	info.GUID, info.DeviceInfo = hex.EncodeToString(v.Header.Val.GUID[:]), v.Header.Val.DeviceInfo
	data := &transfer.VoucherData{
		VoucherInfo: info,
		Voucher:     v,
		Raw:         raw,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return (&transfer.HTTPPushSender{}).Push(ctx, transfer.PushDestination{URL: dest, Token: token}, data)
}

// --- files ---

// readVoucher reads a voucher as PEM (OWNERSHIP VOUCHER, or the older FDO
// OWNERSHIP VOUCHER label) or raw CBOR.
func readVoucher(path string) (*fdo.Voucher, error) {
	data, err := os.ReadFile(path) //nolint:gosec // user-supplied path is the point
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(data); blk != nil {
		if blk.Type != "OWNERSHIP VOUCHER" && blk.Type != "FDO OWNERSHIP VOUCHER" {
			return nil, fmt.Errorf("%s: unexpected PEM block %q", path, blk.Type)
		}
		data = blk.Bytes
	}
	v, err := fdo.ParseVoucherCBOR(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func loadPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	for rest := data; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, fmt.Errorf("%s: no private key PEM block", path)
		}
		switch blk.Type {
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(blk.Bytes)
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(blk.Bytes)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("%s: unsupported key type %T", path, k)
			}
			return s, nil
		}
	}
}

func loadPublicKey(path string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	switch blk.Type {
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(blk.Bytes)
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		return c.PublicKey, nil
	default:
		s, err := loadPrivateKey(path)
		if err != nil {
			return nil, fmt.Errorf("%s: no public key, certificate or private key", path)
		}
		return s.Public(), nil
	}
}
