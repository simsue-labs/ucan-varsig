// Command vectors checks the UCAN varsig interop vectors with a Go implementation that
// shares no code with the JavaScript reference.
//
// What it proves, and what it does not. It recomputes the EIP-712 digest of every vector
// from the typed data alone (type strings, domain, message), recovers the signer with
// go-ethereum's secp256k1, and compares both with the file. That is the portable half of
// interoperability: if a Go program reaches the same 32 bytes and the same address, the
// encoding is a specification rather than an artifact of one library. The authorisation
// half — expiry, capability escalation, audience, replay — is the verifier's job, and the
// vectors state the outcome it must reach; this consumer prints that expectation beside
// what it could check itself instead of pretending to re-implement it.
//
// Usage:
//
//	go run ./interop/go vectors/vectors.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

type field struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type vector struct {
	Name      string                     `json:"name"`
	Kind      string                     `json:"kind"`
	Domain    map[string]any             `json:"domain"`
	Types     map[string][]field         `json:"types"`
	Message   map[string]any             `json:"message"`
	Signature string                     `json:"signature"`
	Digest    string                     `json:"digest"`
	Signer    string                     `json:"signer"`
	Expect     map[string]any             `json:"expect"`
	Plain      map[string]any             `json:"messagePlain"`
	ChainNames []string                   `json:"chainNames"`
}

type file struct {
	Now      int64    `json:"now"`
	Audience string   `json:"audience"`
	Vectors  []vector `json:"vectors"`
}

// encodeType is the EIP-712 type string: the struct, then every referenced struct in
// alphabetical order, each as `Name(type field, ...)` with no spaces.
func encodeType(types map[string][]field, primary string) string {
	seen := map[string]bool{}
	var gather func(name string)
	gather = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		for _, f := range types[name] {
			base := strings.TrimSuffix(f.Type, "[]")
			if _, ok := types[base]; ok {
				gather(base)
			}
		}
	}
	gather(primary)
	deps := []string{}
	for name := range seen {
		if name != primary {
			deps = append(deps, name)
		}
	}
	sort.Strings(deps)
	parts := []string{primary}
	parts = append(parts, deps...)
	out := make([]string, 0, len(parts))
	for _, name := range parts {
		fields := types[name]
		fs := make([]string, 0, len(fields))
		for _, f := range fields {
			fs = append(fs, f.Type+" "+f.Name)
		}
		out = append(out, name+"("+strings.Join(fs, ",")+")")
	}
	return strings.Join(out, "")
}

func word(b *big.Int) []byte {
	out := make([]byte, 32)
	b.FillBytes(out)
	return out
}

func hexBytes(s string) ([]byte, error) {
	return hex.DecodeString(strings.TrimPrefix(s, "0x"))
}

// hashStruct is keccak256(typeHash || encodeData(values)).
func hashStruct(types map[string][]field, primary string, values map[string]any) ([]byte, error) {
	typeHash := crypto.Keccak256([]byte(encodeType(types, primary)))
	body := []byte{}
	for _, f := range types[primary] {
		enc, err := encodeValue(types, f.Type, values[f.Name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		body = append(body, enc...)
	}
	return crypto.Keccak256(append(typeHash, body...)), nil
}

func encodeValue(types map[string][]field, typ string, value any) ([]byte, error) {
	switch {
	case strings.HasSuffix(typ, "[]"):
		base := strings.TrimSuffix(typ, "[]")
		items, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("expected an array for %s", typ)
		}
		body := []byte{}
		for _, item := range items {
			enc, err := encodeValue(types, base, item)
			if err != nil {
				return nil, err
			}
			if base == "bytes32" || base == "uint64" || base == "string" {
				if base == "string" {
					enc = crypto.Keccak256([]byte(item.(string)))
				}
			}
			body = append(body, enc...)
		}
		return crypto.Keccak256(body), nil
	case typ == "string":
		s, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("expected a string, got %T", value)
		}
		return crypto.Keccak256([]byte(s)), nil
	case typ == "bytes32":
		s, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("expected a hex string, got %T", value)
		}
		raw, err := hexBytes(s)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("bad bytes32 %q", s)
		}
		return raw, nil
	case strings.HasPrefix(typ, "uint") || strings.HasPrefix(typ, "int"):
		// JSON numbers arrive as float64; the vector file also carries decimal strings in
		// messagePlain, so accept both and refuse anything that is not integral.
		var n big.Int
		switch v := value.(type) {
		case float64:
			if v != float64(int64(v)) {
				return nil, fmt.Errorf("non-integral number %v", v)
			}
			n.SetInt64(int64(v))
		case string:
			if _, ok := n.SetString(v, 10); !ok {
				return nil, fmt.Errorf("bad integer %q", v)
			}
		default:
			return nil, fmt.Errorf("expected a number, got %T", value)
		}
		return word(&n), nil
	default:
		// A struct type: recurse into its own hashStruct.
		if _, ok := types[typ]; !ok {
			return nil, fmt.Errorf("unknown type %s", typ)
		}
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("expected an object for %s", typ)
		}
		return hashStruct(types, typ, obj)
	}
}

func domainSeparator(domain map[string]any) ([]byte, error) {
	types := map[string][]field{"EIP712Domain": {}}
	order := []string{}
	for _, k := range []string{"name", "version", "chainId", "verifyingContract", "salt"} {
		if _, ok := domain[k]; !ok {
			continue
		}
		typ := "string"
		switch k {
		case "chainId":
			typ = "uint256"
		case "verifyingContract":
			typ = "address"
		case "salt":
			typ = "bytes32"
		}
		types["EIP712Domain"] = append(types["EIP712Domain"], field{Name: k, Type: typ})
		order = append(order, k)
	}
	_ = order
	return hashStruct(types, "EIP712Domain", domain)
}

func addressOf(did string) string {
	parts := strings.Split(did, ":")
	return parts[len(parts)-1]
}

func main() {
	path := "vectors/vectors.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	// A second argument runs the WebAuthn vectors instead: a passkey signs the same digest
	// through a different signature scheme, and both must agree with the reference.
	authMode := len(os.Args) > 2 && os.Args[2] == "--auth"
	if len(os.Args) > 2 && !authMode {
		os.Exit(checkWebauthn(os.Args[2]))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var data file
	if err := json.Unmarshal(raw, &data); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if authMode {
		os.Exit(checkDecisions(data, path))
	}

	failed := 0
	for _, v := range data.Vectors {
		problems := []string{}

		sep, err := domainSeparator(v.Domain)
		if err != nil {
			problems = append(problems, "domain: "+err.Error())
		} else {
			primary := v.Kind
			body, err := hashStruct(v.Types, primary, v.Message)
			if err != nil {
				problems = append(problems, "message: "+err.Error())
			} else {
				digest := crypto.Keccak256(append([]byte{0x19, 0x01}, append(sep, body...)...))
				if "0x"+hex.EncodeToString(digest) != strings.ToLower(v.Digest) {
					problems = append(problems, fmt.Sprintf("digest 0x%s != %s", hex.EncodeToString(digest), v.Digest))
				}
				sig, err := hexBytes(v.Signature)
				if err != nil || len(sig) != 65 {
					problems = append(problems, "signature is not 65 bytes")
				} else {
					// ethers writes v as 27/28; go-ethereum recovers with 0/1.
					if sig[64] >= 27 {
						sig[64] -= 27
					}
					pub, err := crypto.SigToPub(digest, sig)
					if err != nil {
						problems = append(problems, "recover: "+err.Error())
					} else {
						got := crypto.PubkeyToAddress(*pub).Hex()
						want := addressOf(v.Signer)
						if !strings.EqualFold(got, want) {
							problems = append(problems, fmt.Sprintf("signer %s != %s", got, want))
						}
					}
				}
			}
		}

		if len(problems) > 0 {
			failed++
			fmt.Printf("FAIL %-28s %s\n", v.Name, strings.Join(problems, "; "))
			continue
		}
		expect := "accepted"
		if r, ok := v.Expect["chain"].(string); ok && r == "rejected" {
			expect = "rejected"
			if why, ok := v.Expect["reason"].(string); ok {
				expect += " (" + why + ")"
			}
		} else if r, ok := v.Expect["invocation"].(string); ok && r == "rejected" {
			expect = "rejected"
			if why, ok := v.Expect["reason"].(string); ok {
				expect += " (" + why + ")"
			}
		}
		fmt.Printf("ok   %-28s digest+signer portable; verifier must %s\n", v.Name, expect)
	}

	if failed > 0 {
		fmt.Printf("%d of %d vectors failed\n", failed, len(data.Vectors))
		os.Exit(1)
	}
	fmt.Printf("all %d vectors ok (digest and signer recomputed in Go, no shared code with the JS reference)\n", len(data.Vectors))
}
