package server

import "testing"

func TestHighlightMentions(t *testing.T) {
	const b = `<strong class="font-semibold text-info">`
	cases := map[string]string{
		"hi @ann, see @bob.smith":     "hi " + b + "@ann</strong>, see " + b + "@bob.smith</strong>",
		"ping @john.":                 "ping " + b + "@john</strong>.",
		"mail ops@corp.com":           "mail ops@corp.com",
		"@ab too short":               "@ab too short",
		`<script>@ann</script>`:       "&lt;script&gt;" + b + "@ann</strong>&lt;/script&gt;",
		`@ann" onmouseover="alert(1)`: b + "@ann</strong>&#34; onmouseover=&#34;alert(1)",
	}
	for in, want := range cases {
		if got := string(highlightMentions(in)); got != want {
			t.Errorf("%q:\n got %s\nwant %s", in, got, want)
		}
	}
}
