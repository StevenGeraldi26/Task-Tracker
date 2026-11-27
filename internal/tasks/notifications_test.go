package tasks

import (
	"slices"
	"testing"
)

func TestParseMentions(t *testing.T) {
	cases := map[string][]string{
		"@ann please check":                 {"ann"},
		"cc @Ann and @bob.smith, thanks":    {"ann", "bob.smith"},
		"ping @john.":                       {"john.", "john"}, // sentence end: both tried, DB keeps the real one
		"mail ops@corp.com for access":      nil,               // e-mail is not a mention
		"@ab too short, @ann @ann repeated": {"ann"},
		"no mentions here":                  nil,
	}
	for in, want := range cases {
		if got := ParseMentions(in); !slices.Equal(got, want) {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
}
