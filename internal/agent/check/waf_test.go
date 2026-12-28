package check

import (
	"testing"
)

func TestParseAlerts(t *testing.T) {
	out := `[{"created_at":"2026-01-02T03:04:05Z","scenario":"crowdsecurity/vpatch-x","message":"WAF block","events_count":2,"source":{"ip":"192.0.2.1"}},
		{"events_count":"many"},
		{"start_at":"t","source":{"value":"192.0.2.2"}}]`
	f, err := parseAlerts([]byte(out))
	if err != nil || len(f) != 3 {
		t.Fatal(f, err)
	}
	u := f[0].Untrusted
	if u["at"] != "2026-01-02T03:04:05Z" || u["rule"] != "crowdsecurity/vpatch-x" || u["source_ip"] != "192.0.2.1" || u["events"] != "2" || u["message"] != "WAF block" {
		t.Error(u)
	}
	if f[1].Untrusted["source_ip"] != "192.0.2.2" || f[2].Level != LevelWarning {
		t.Error(f[1:])
	}
	if f, err := parseAlerts([]byte("null\n")); err != nil || len(f) != 0 {
		t.Error(f, err)
	}
	for _, bad := range []string{"", "{}", "[", "level=fatal msg=x"} {
		if _, err := parseAlerts([]byte(bad)); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func FuzzParseAlerts(f *testing.F) {
	f.Add([]byte(`[{"scenario":"a","source":{"ip":"1"},"events_count":1}]`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[null,1,"x",{"source":null}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		findings, err := parseAlerts(b)
		if err != nil {
			return
		}
		if len(findings) > maxAlerts+1 {
			t.Fatal(len(findings))
		}
		for _, x := range findings {
			for _, v := range x.Untrusted {
				if len(v) > maxValue {
					t.Fatal("unbounded value")
				}
			}
		}
	})
}
