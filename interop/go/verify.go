package main

// The authorisation half: do the Go implementation's accept/reject decisions match the
// reference's, on the same vectors and for the same stated reasons?
//
// The digest half (`main.go`) proves the bytes are portable. This file proves the *rules*
// are: expiry and its boundaries, a delegation that starts in the future, escalation,
// attenuation on a two-link chain, the invocation's own window, audience, proof linkage and
// caveat narrowing. Each check returns the reference implementation's reason string, because
// rejecting the right vector for the wrong reason is still getting the rules wrong.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

func hexOf(b []byte) string { return hex.EncodeToString(b) }

type envelope struct {
	Payload map[string]any `json:"payload"`
	Sig     string         `json:"sig"`
}

func decodeEnvelope(raw any) (envelope, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return envelope{}, err
	}
	var e envelope
	err = json.Unmarshal(b, &e)
	return e, err
}

// ------------------------------------------------------------------ canonical JSON

// canonicalJSON is the preimage the codec hashes: keys sorted, no whitespace, integers as
// decimal digits, non-integers as plain decimals. (NFC normalisation is not implemented
// here; the vectors contain no decomposed strings, and that gap is recorded in
// docs/DIVERGENCES.md rather than hidden.)
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, err := json.Marshal(t)
		if err != nil {
			return err
		}
		buf.Write(b)
	case float64:
		if t == float64(int64(t)) {
			fmt.Fprintf(buf, "%d", int64(t))
		} else {
			s := fmt.Sprintf("%v", t)
			if strings.ContainsAny(s, "eE") {
				return fmt.Errorf("number %v cannot be written without an exponent", t)
			}
			buf.WriteString(s)
		}
	case json.Number:
		buf.WriteString(t.String())
	case []any:
		buf.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, t[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("canonical JSON does not know %T", v)
	}
	return nil
}

func caveatHash(v any) (string, error) {
	c, err := canonicalJSON(v)
	if err != nil {
		return "", err
	}
	return "0x" + hexOf(crypto.Keccak256(c)), nil
}

// ------------------------------------------------------------------ typed data rebuild

// structFromPayload turns a UCAN payload into the EIP-712 struct the digest is computed over:
// the caveat and argument objects become the bytes32 hashes of their canonical JSON.
func structFromPayload(kind string, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range payload {
		out[k] = v
	}
	switch kind {
	case "Delegation":
		att, _ := payload["att"].([]any)
		hashed := make([]any, 0, len(att))
		for _, c := range att {
			cap, _ := c.(map[string]any)
			nb, err := caveatHash(cap["nb"])
			if err != nil {
				return nil, err
			}
			hashed = append(hashed, map[string]any{"with": cap["with"], "can": cap["can"], "nb": nb})
		}
		out["att"] = hashed
	case "Invocation":
		cap, _ := payload["cap"].(map[string]any)
		nb, err := caveatHash(cap["nb"])
		if err != nil {
			return nil, err
		}
		out["cap"] = map[string]any{"with": cap["with"], "can": cap["can"], "nb": nb}
		args, err := caveatHash(payload["args"])
		if err != nil {
			return nil, err
		}
		out["args"] = args
	}
	return out, nil
}

func envDigest(kind string, e envelope, domain map[string]any, types map[string][]field) ([]byte, error) {
	msg, err := structFromPayload(kind, e.Payload)
	if err != nil {
		return nil, err
	}
	sep, err := domainSeparator(domain)
	if err != nil {
		return nil, err
	}
	body, err := hashStruct(types, kind, msg)
	if err != nil {
		return nil, err
	}
	return crypto.Keccak256(append([]byte{0x19, 0x01}, append(sep, body...)...)), nil
}

func signerOf(kind string, e envelope, domain map[string]any, types map[string][]field) (string, error) {
	dg, err := envDigest(kind, e, domain, types)
	if err != nil {
		return "", err
	}
	sig, err := hexBytes(e.Sig)
	if err != nil || len(sig) != 65 {
		return "", fmt.Errorf("signature is not 65 bytes")
	}
	if sig[64] >= 27 {
		sig[64] -= 27
	}
	pub, err := crypto.SigToPub(dg, sig)
	if err != nil {
		return "", err
	}
	return strings.ToLower(crypto.PubkeyToAddress(*pub).Hex()), nil
}

func addressFromDid(did string) string {
	parts := strings.Split(did, ":")
	return strings.ToLower(parts[len(parts)-1])
}

// ------------------------------------------------------------------ capability rules

func matchResourceAction(parent, child string) bool {
	if parent == child {
		return true
	}
	if strings.HasSuffix(parent, "*") {
		return strings.HasPrefix(child, strings.TrimSuffix(parent, "*"))
	}
	return false
}

func capabilityCovers(parent, child map[string]any) bool {
	if !matchResourceAction(asString(parent["with"]), asString(child["with"])) {
		return false
	}
	if !matchResourceAction(asString(parent["can"]), asString(child["can"])) {
		return false
	}
	return caveatSubset(parent["nb"], child["nb"])
}

func caveatSubset(parent, child any) bool {
	pm, ok := parent.(map[string]any)
	if !ok {
		return parent == nil && child == nil
	}
	cm, ok := child.(map[string]any)
	if !ok {
		return false
	}
	for key, cv := range cm {
		pv, exists := pm[key]
		if !exists {
			return false
		}
		switch {
		case strings.HasPrefix(key, "max") || strings.HasPrefix(key, "limit") ||
			key == "until" || strings.HasSuffix(key, "At"):
			c, ok1 := cv.(float64)
			p, ok2 := pv.(float64)
			if !ok1 || !ok2 || c > p {
				return false
			}
		case strings.HasSuffix(key, "Allow") || strings.HasSuffix(key, "Allowlist"):
			ca, ok1 := cv.([]any)
			pa, ok2 := pv.([]any)
			if !ok1 || !ok2 {
				return false
			}
			for _, v := range ca {
				found := false
				for _, w := range pa {
					if asString(v) == asString(w) {
						found = true
						break
					}
				}
				if !found {
					return false
				}
			}
		case isBool(cv):
			if asBool(cv) != asBool(pv) {
				return false
			}
		default:
			cc, err1 := canonicalJSON(cv)
			pc, err2 := canonicalJSON(pv)
			if err1 != nil || err2 != nil || !bytes.Equal(cc, pc) {
				return false
			}
		}
	}
	return true
}

func isBool(v any) bool { _, ok := v.(bool); return ok }
func asBool(v any) bool { b, _ := v.(bool); return b }
func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

func asNum(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case json.Number:
		n, _ := t.Int64()
		return n
	}
	return 0
}

// ------------------------------------------------------------------ chain and invocation

func validateChain(chain []envelope, now int64, domain map[string]any,
	types map[string][]field) (envelope, error) {
	if len(chain) == 0 {
		return envelope{}, fmt.Errorf("empty delegation chain")
	}
	for _, env := range chain {
		signer, err := signerOf("Delegation", env, domain, types)
		if err != nil {
			return envelope{}, fmt.Errorf("delegation signature does not match iss")
		}
		if signer != addressFromDid(asString(env.Payload["iss"])) {
			return envelope{}, fmt.Errorf("delegation signature does not match iss")
		}
		if asNum(env.Payload["exp"]) <= now {
			return envelope{}, fmt.Errorf("delegation %s expired at %d",
				asString(env.Payload["nnc"]), asNum(env.Payload["exp"]))
		}
		if env.Payload["nbf"] != nil && asNum(env.Payload["nbf"]) > now {
			return envelope{}, fmt.Errorf("delegation %s not valid before %d",
				asString(env.Payload["nnc"]), asNum(env.Payload["nbf"]))
		}
	}
	for i := 1; i < len(chain); i++ {
		parent, child := chain[i-1], chain[i]
		if addressFromDid(asString(child.Payload["iss"])) != addressFromDid(asString(parent.Payload["aud"])) {
			return envelope{}, fmt.Errorf("delegation chain is not linked: child issuer is not the parent audience")
		}
		parentDigest, err := envDigest("Delegation", parent, domain, types)
		if err != nil {
			return envelope{}, err
		}
		if !proofContains(child.Payload["prf"], parentDigest) {
			return envelope{}, fmt.Errorf("child delegation does not name its parent proof")
		}
		if asNum(child.Payload["exp"]) > asNum(parent.Payload["exp"]) {
			return envelope{}, fmt.Errorf("child delegation outlives its parent")
		}
		if asNum(child.Payload["nbf"]) < asNum(parent.Payload["nbf"]) {
			return envelope{}, fmt.Errorf("child delegation starts before its parent")
		}
		caps, _ := child.Payload["att"].([]any)
		pcaps, _ := parent.Payload["att"].([]any)
		for _, c := range caps {
			cm, _ := c.(map[string]any)
			covered := false
			for _, p := range pcaps {
				pm, _ := p.(map[string]any)
				if capabilityCovers(pm, cm) {
					covered = true
					break
				}
			}
			if !covered {
				return envelope{}, fmt.Errorf("delegation escalated capability %s on %s",
					asString(cm["can"]), asString(cm["with"]))
			}
		}
	}
	return chain[len(chain)-1], nil
}

func proofContains(prf any, digest []byte) bool {
	list, _ := prf.([]any)
	want := "0x" + hexOf(digest)
	for _, p := range list {
		if strings.EqualFold(asString(p), want) {
			return true
		}
	}
	return false
}

func validateInvocation(inv envelope, chain []envelope, audience string, now int64,
	dDomain map[string]any, dTypes map[string][]field,
	iDomain map[string]any, iTypes map[string][]field) error {
	leaf, err := validateChain(chain, now, dDomain, dTypes)
	if err != nil {
		return err
	}
	signer, err := signerOf("Invocation", inv, iDomain, iTypes)
	if err != nil || signer != addressFromDid(asString(inv.Payload["iss"])) {
		return fmt.Errorf("signature does not match")
	}
	if addressFromDid(asString(inv.Payload["iss"])) != addressFromDid(asString(leaf.Payload["aud"])) {
		return fmt.Errorf("invocation issuer is not the audience of its delegation")
	}
	if audience != "" && addressFromDid(asString(inv.Payload["aud"])) != addressFromDid(audience) {
		return fmt.Errorf("invocation is addressed to a different service")
	}
	if asNum(inv.Payload["exp"]) <= now {
		return fmt.Errorf("invocation expired")
	}
	if inv.Payload["nbf"] != nil && asNum(inv.Payload["nbf"]) > now {
		return fmt.Errorf("invocation not valid before %d", asNum(inv.Payload["nbf"]))
	}
	if asNum(inv.Payload["exp"]) > asNum(leaf.Payload["exp"]) {
		return fmt.Errorf("invocation outlives the delegation it names")
	}
	leafDigest, err := envDigest("Delegation", leaf, dDomain, dTypes)
	if err != nil {
		return err
	}
	if !proofContains(inv.Payload["prf"], leafDigest) {
		return fmt.Errorf("invocation does not name the leaf delegation as proof")
	}
	icap, _ := inv.Payload["cap"].(map[string]any)
	lcaps, _ := leaf.Payload["att"].([]any)
	covered := false
	granted := []map[string]any{}
	for _, p := range lcaps {
		pm, _ := p.(map[string]any)
		if matchResourceAction(asString(pm["with"]), asString(icap["with"])) &&
			matchResourceAction(asString(pm["can"]), asString(icap["can"])) {
			granted = append(granted, pm)
		}
		if capabilityCovers(pm, icap) {
			covered = true
		}
	}
	if !covered {
		return fmt.Errorf("invocation uses a capability the delegation did not grant: %s on %s",
			asString(icap["can"]), asString(icap["with"]))
	}
	for _, pm := range granted {
		if caveatSubset(pm["nb"], icap["nb"]) {
			return nil
		}
	}
	return fmt.Errorf("invocation caveats exceed the delegated scope")
}
