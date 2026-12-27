package detect

import (
	"fmt"
	"strings"

	"warden/internal/core"
)

func ruleSuppressed() Rule {
	return Rule{
		ID: "volume.suppressed", Severity: low, Volume: true,
		// The dropped events carry no source, user or path, so their number is
		// all there is to go on: it raises a score and opens nothing.
		Match: func(in *Input) (Finding, bool) {
			kind, n := in.Event.GetKind(), suppressed(in.Event)
			title := fmt.Sprintf("%s of %s suppressed because there were too many", plural(n, "event"), quote(kind))
			if kind == core.EventLoginFailed {
				title = plural(n, "more failed login") + ", source unknown"
			}
			if names := subjects(in.Event); len(names) > 0 {
				var shown []string
				for _, v := range names[:min(len(names), 3)] {
					shown = append(shown, quote(v))
				}
				title += ": " + strings.Join(shown, ", ")
			}
			return Finding{Subject: kind, ScoreOnly: true, Title: title}, true
		},
		Must:    []Example{{Name: "summary", Event: ev(core.EventLoginFailed, "suppressed 7", attrSuppressed, "7")}},
		MustNot: []Example{{Name: "one failure", Event: ev(core.EventLoginFailed, "root", core.AttrUser, "root")}},
	}
}
