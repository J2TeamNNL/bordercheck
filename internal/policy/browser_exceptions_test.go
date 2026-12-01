package policy

import (
	"slices"
	"testing"
	"time"
)

func TestEffectiveChecksBrowserExceptions(t *testing.T) {
	const target = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	deadline := "2026-12-30"
	p, err := Parse([]byte(`{
		"checks": {
			"extensions": {"allow_all_sites": ["old@extension"], "block": ["blocked@extension"]},
			"browser-passwords": {"allow_browsers": ["firefox"]}
		},
		"browser_exceptions": [
			{"target_kind": "allow-all-sites", "target_id": "`+target+`", "approved_until": "`+deadline+`"},
			{"target_kind": "allow-browser", "target_id": "chrome", "approved_until": null}
		]
	}`), "cached policy")
	if err != nil {
		t.Fatal(err)
	}
	last := time.Date(2026, 12, 30, 23, 59, 59, 0, time.UTC)
	c := p.EffectiveChecks(last)
	if !slices.Equal(c.Extensions.AllowAllSites, []string{"old@extension", target}) ||
		!slices.Equal(c.Extensions.Block, []string{"blocked@extension"}) ||
		!slices.Equal(c.BrowserPasswords.AllowBrowsers, []string{"firefox", "chrome"}) {
		t.Fatalf("exceptions should apply only to their rule, alongside the role options: %+v %+v", c.Extensions, c.BrowserPasswords)
	}
	c = p.EffectiveChecks(last.Add(time.Second))
	if !slices.Equal(c.Extensions.AllowAllSites, []string{"old@extension"}) ||
		!slices.Equal(c.BrowserPasswords.AllowBrowsers, []string{"firefox", "chrome"}) {
		t.Fatalf("only the dated exception should expire: %+v %+v", c.Extensions, c.BrowserPasswords)
	}
	if len(p.Checks.Extensions.AllowAllSites) != 1 || len(p.Checks.BrowserPasswords.AllowBrowsers) != 1 {
		t.Fatal("building effective checks changed the source policy")
	}
}

// A portal newer than this build may send a type or a browser it does not
// know: the policy must still load, and only what is understood applies.
func TestUnknownBrowserExceptionsAreSkipped(t *testing.T) {
	const target = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	p, err := Parse([]byte(`{"browser_exceptions":[
		{"target_kind":"allow-all-sites","target_id":"*","approved_until":null},
		{"target_kind":"allow-something-new","target_id":"x","approved_until":null},
		{"target_kind":"allow-browser","target_id":"a-browser-from-the-future","approved_until":null},
		{"target_kind":"allow-unpacked","target_id":"`+target+`","approved_until":"not a date"},
		{"target_kind":"allow-unpacked","target_id":"`+target+`","approved_until":null}
	]}`), "policy")
	if err != nil {
		t.Fatalf("an exception this build does not know must not refuse the policy: %v", err)
	}
	c := p.EffectiveChecks(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if len(c.Extensions.AllowAllSites) != 0 || len(c.BrowserPasswords.AllowBrowsers) != 0 || !slices.Equal(c.Extensions.AllowUnpacked, []string{target}) {
		t.Fatalf("only the valid entry applies: %+v %+v", c.Extensions, c.BrowserPasswords)
	}
}
