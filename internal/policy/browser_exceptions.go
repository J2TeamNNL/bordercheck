package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

var chromeExtensionID = regexp.MustCompile(`^[a-p]{32}$`)

// BrowserException excuses one browser finding. Until is the last day in
// UTC and is nil only for a permanent approval.
type BrowserException struct {
	Kind  string  `json:"target_kind"`
	ID    string  `json:"target_id"`
	Until *string `json:"approved_until"`
}

func (e BrowserException) Validate() error {
	switch e.Kind {
	case "allow-unpacked", "allow-all-sites":
		if !chromeExtensionID.MatchString(e.ID) {
			return errors.New("an exact Chrome extension ID is required")
		}
	case "allow-browser":
		if !slices.Contains(BrowserIDs, e.ID) {
			return errors.New("a supported browser ID is required")
		}
	default:
		return fmt.Errorf("unknown browser exception type %q", e.Kind)
	}
	if e.Until != nil {
		if _, err := time.Parse(DateFormat, *e.Until); err != nil {
			return errors.New("browser exception deadline must be YYYY-MM-DD")
		}
	}
	return nil
}

// EffectiveChecks applies the exception to its specific rule. The cached
// policy still stops honouring a dated approval on time when offline.
//
// An entry this build does not know (a type or a browser a later portal
// added) or cannot read is skipped, never an error: the rest of the policy,
// with its role changes, waivers and revocations, must still arrive. Skipping
// only ever leaves a finding counted.
func (p Policy) EffectiveChecks(at time.Time) Checks {
	c := p.Checks
	day := at.UTC().Format(DateFormat)
	for _, e := range p.BrowserExceptions {
		if e.Validate() != nil || (e.Until != nil && *e.Until < day) {
			continue
		}
		switch e.Kind {
		case "allow-unpacked":
			c.Extensions.AllowUnpacked = append(slices.Clone(c.Extensions.AllowUnpacked), e.ID)
		case "allow-all-sites":
			c.Extensions.AllowAllSites = append(slices.Clone(c.Extensions.AllowAllSites), e.ID)
		case "allow-browser":
			c.BrowserPasswords.AllowBrowsers = append(slices.Clone(c.BrowserPasswords.AllowBrowsers), e.ID)
		}
	}
	return c
}
