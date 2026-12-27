package detect

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSuppressedSubjectsAreStillJudged(t *testing.T) {
	e := NewEngine(time.Now)
	got := e.Process("s", ev("file.changed", "suppressed 9", attrSuppressed, "9",
		"subjects", "/srv/a.yml | /etc/passwd", "subjects_2", "/root/.ssh/authorized_keys", "subjects_omitted", "4"), StaticContext{})
	rules := ids(got)
	for _, want := range []string{"volume.suppressed", "file.accounts"} {
		if !slices.Contains(rules, want) {
			t.Errorf("%v lacks %s", rules, want)
		}
	}
	if len(got) < 3 {
		t.Errorf("findings %v", rules)
	}
	if !strings.Contains(got[0].Title, "/etc/passwd") {
		t.Errorf("title %q", got[0].Title)
	}
}
