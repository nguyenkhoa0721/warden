package detect

import (
	"fmt"
	"maps"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

// Values of the indicator attribute of a miner event; several may be joined by
// commas.
const (
	IndicatorKnownHash    = "known_hash"
	IndicatorPool         = "pool_connection"
	IndicatorArguments    = "miner_args"
	IndicatorTempExe      = "temp_or_deleted_exe"
	IndicatorHighCPU      = "high_cpu_new"
	IndicatorFakeKernel   = "fake_kernel_thread"
	IndicatorSpawnedByWeb = "web_or_cron_child"
)

const (
	minerAlertScore  = 50
	minerFreezeScore = 100
)

func minerScore(indicator string) int {
	switch indicator {
	case IndicatorKnownHash:
		return 100
	case IndicatorPool, IndicatorArguments:
		return 60
	case IndicatorTempExe, IndicatorFakeKernel:
		return 40
	case IndicatorHighCPU:
		return 30
	case IndicatorSpawnedByWeb:
		return 20
	}
	return 0
}

func indicatorsOf(in *Input) []string {
	var out []string
	if in.is(core.EventMinerIndicator) {
		for s := range strings.SplitSeq(in.attr(core.AttrIndicator), ",") {
			if s = strings.TrimSpace(s); minerScore(s) > 0 {
				out = append(out, s)
			}
		}
	}
	if in.is(core.EventMinerIndicator, core.EventProcessSuspicious) && !in.packageRun() &&
		tempOrDeleted(in.attr(core.AttrExecutable)) {
		out = append(out, IndicatorTempExe)
	}
	return out
}

// workload identifies what the indicators are about, so that they add up.
func workload(in *Input) string {
	if id := in.attr(core.AttrContainerID); id != "" {
		return "container " + id
	}
	if pid := in.attr(core.AttrPID); pid != "" {
		return "pid " + pid + "/" + in.attr(core.AttrStartTicks)
	}
	if exe := in.attr(core.AttrExecutable); exe != "" {
		return "exe " + exe
	}
	return "subject " + in.subject()
}

// matchMiner adds the event's indicators to its workload's score. It reports
// only when a new indicator leaves the score at or above the alert level.
func matchMiner(in *Input) (Finding, bool) {
	found := indicatorsOf(in)
	if len(found) == 0 {
		return Finding{}, false
	}
	what := workload(in)
	key := in.ServerID + "\x00" + what
	seen, _ := in.state.miners.get(key)
	seen = maps.Clone(seen)
	if seen == nil {
		seen = map[string]time.Time{}
	}
	maps.DeleteFunc(seen, func(_ string, at time.Time) bool { return in.At.Sub(at) > Window })
	added := false
	for _, s := range found {
		_, old := seen[s]
		added = added || !old
		seen[s] = in.At
	}
	in.state.miners.put(key, seen)

	total := 0
	for s := range seen {
		total += minerScore(s)
	}
	if !added || total < minerAlertScore {
		return Finding{}, false
	}
	_, known := seen[IndicatorKnownHash]
	freeze := total >= minerFreezeScore && (len(seen) >= 2 || known)
	severity := high
	if freeze {
		severity = critical
	}
	name := in.attr(core.AttrExecutable)
	if name == "" {
		name = in.subject()
	}
	return Finding{
		Subject: what, Severity: severity, Score: total, Freeze: freeze,
		Title:   fmt.Sprintf("Suspected crypto miner (score %d): %s", total, quote(name)),
		Actions: append(in.processActions(), isolate(in.ServerID)),
	}, true
}

func ruleMiner() Rule {
	sign := func(indicators string, kv ...string) *wardenv1.Event {
		return ev(core.EventMinerIndicator, "w", append([]string{core.AttrIndicator, indicators, core.AttrPID, "42"}, kv...)...)
	}
	return Rule{
		ID: "process.miner", Severity: high,
		Match: matchMiner,
		Must: []Example{
			{Name: "known hash", Event: sign(IndicatorKnownHash)},
			{Name: "pool", Event: sign(IndicatorPool)},
			{Name: "adds up", Prior: []*wardenv1.Event{sign(IndicatorHighCPU)}, Event: sign(IndicatorSpawnedByWeb)},
		},
		MustNot: []Example{
			{Name: "cpu only", Event: sign(IndicatorHighCPU)},
			{Name: "tmp only", Event: sign(IndicatorTempExe)},
			{Name: "repeated", Prior: []*wardenv1.Event{sign(IndicatorPool)}, Event: sign(IndicatorPool)},
			{Name: "unknown indicator", Event: sign("bogus")},
		},
	}
}
