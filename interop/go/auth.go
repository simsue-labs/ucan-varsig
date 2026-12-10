package main

// `--auth`: compare this implementation's accept/reject decisions with the ones the vector
// file states, and require the same reason. The digest half proves the bytes travel; this
// half proves the rules do.

import (
	"fmt"
	"os"
	"strings"
)

type authResult struct {
	name   string
	accept bool
	reason string
	want   string
}

func checkDecisions(data file, path string) int {
	if data.Now == 0 {
		fmt.Fprintln(os.Stderr, "the vector file carries no `now`")
		return 2
	}

	byName := map[string]vector{}
	for _, v := range data.Vectors {
		byName[v.Name] = v
	}

	failed := 0
	accepted, rejected := 0, 0
	for _, v := range data.Vectors {
		env, err := decodeEnvelope(map[string]any{"payload": v.Plain, "sig": v.Signature})
		if err != nil {
			fmt.Printf("FAIL %-32s cannot read the envelope: %v\n", v.Name, err)
			failed++
			continue
		}

		// Each vector states the moment it is checked at: an "expired" vector is the same
		// envelope at a later time, not a different envelope.
		now := data.Now
		if n, ok := v.Expect["now"].(float64); ok {
			now = int64(n)
		}

		var accept bool
		var reason string
		switch v.Kind {
		case "Delegation":
			names := v.ChainNames
			if len(names) == 0 {
				names = []string{v.Name}
			}
			chain, dtypes, err := buildChain(names, byName)
			if err != nil {
				fmt.Printf("FAIL %-32s %v\n", v.Name, err)
				failed++
				continue
			}
			_, err = validateChain(chain, now, dtypes.Domain, dtypes.Types)
			accept, reason = err == nil, reasonOf(err)
		case "Invocation":
			names := v.ChainNames
			if len(names) == 0 {
				names = []string{"delegation:valid"}
			}
			chain, dtypes, err := buildChain(names, byName)
			if err != nil {
				fmt.Printf("FAIL %-32s %v\n", v.Name, err)
				failed++
				continue
			}
			// The chain is delegations and the envelope is an invocation, so each is read
			// with its own type set.
			err = validateInvocation(env, chain, data.Audience, now, dtypes.Domain, dtypes.Types, v.Domain, v.Types)
			accept, reason = err == nil, reasonOf(err)
		default:
			// A receipt is evidence of what a service decided, not an authorisation; the
			// decisions for it live in the service, not in this verifier.
			continue
		}

		want := "accepted"
		if v.Expect["chain"] == "rejected" || v.Expect["invocation"] == "rejected" {
			want = "rejected"
		}
		wantReason, _ := v.Expect["reason"].(string)

		switch {
		case accept && want == "accepted":
			accepted++
			fmt.Printf("ok   %-32s accepted, as the vector says\n", v.Name)
		case !accept && want == "rejected" && (wantReason == "" ||
			strings.Contains(strings.ToLower(reason), strings.ToLower(wantReason))):
			rejected++
			fmt.Printf("ok   %-32s rejected: %s\n", v.Name, reason)
		case !accept && want == "rejected":
			failed++
			fmt.Printf("FAIL %-32s rejected for %q, the vector wants %q\n", v.Name, reason, wantReason)
		default:
			failed++
			fmt.Printf("FAIL %-32s %s; the decision is %s\n", v.Name, reasonOrAccepted(accept), want)
		}
	}

	if failed > 0 {
		fmt.Printf("%d decision(s) disagree with the vectors\n", failed)
		return 1
	}
	fmt.Printf("all %d decisions match the vectors (%d accepted, %d rejected, reasons included)\n",
		accepted+rejected, accepted, rejected)
	return 0
}

func buildChain(names []string, byName map[string]vector) ([]envelope, vector, error) {
	out := make([]envelope, 0, len(names))
	var first vector
	for i, name := range names {
		v, ok := byName[name]
		if !ok {
			return nil, vector{}, fmt.Errorf("vector names an unknown chain member: %s", name)
		}
		if i == 0 {
			first = v
		}
		e, err := decodeEnvelope(map[string]any{"payload": v.Plain, "sig": v.Signature})
		if err != nil {
			return nil, vector{}, err
		}
		out = append(out, e)
	}
	return out, first, nil
}

func reasonOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func reasonOrAccepted(accept bool) string {
	if accept {
		return "accepted"
	}
	return "rejected"
}
