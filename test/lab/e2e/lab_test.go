//go:build lab

package e2e

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The test binary runs in three places: on the lab machine, where it builds the
// network and re-executes itself in the person's namespace; there, where the
// scenarios run; and inside nodes, as small helpers.
func TestMain(m *testing.M) {
	if role := os.Getenv("WLE2E_ROLE"); role != "" {
		runRole(role)
		return
	}
	if os.Getenv("WLE2E_INNER") != "" {
		os.Exit(m.Run())
	}
	if os.Geteuid() != 0 || os.Getenv("BUILD") == "" {
		// `make lab` compiles every lab package and runs it bare: this one
		// needs a built release and the network run.sh sets up.
		fmt.Println("skipped: the end-to-end suite is run by test/lab/e2e/run.sh, as root on a disposable machine")
		os.Exit(0)
	}
	os.Exit(outer())
}

func outer() int {
	down := func() {
		if os.Getenv("KEEP") != "1" {
			c := exec.Command("sh", "env.sh", "down")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			_ = c.Run()
		}
	}
	// The rules of the lab machine itself must come out as they went in.
	before := machineRules()
	defer down()
	up := exec.Command("sh", "env.sh", "up", os.Getenv("BUILD"))
	up.Stdout, up.Stderr = os.Stdout, os.Stderr
	if err := up.Run(); err != nil {
		fmt.Println("environment:", err)
		return 1
	}
	self, _ := os.Executable()
	self, _ = filepath.Abs(self)
	cmd := exec.Command("ip", append([]string{"netns", "exec", "wle2e-admin", self}, os.Args[1:]...)...)
	cmd.Env = append(os.Environ(), "WLE2E_INNER=1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	code := 0
	if err := cmd.Run(); err != nil {
		code = 1
	}
	if after := machineRules(); after != before {
		fmt.Printf("--- FAIL: the lab machine's own nftables rules changed\nbefore:\n%s\nafter:\n%s\n", before, after)
		code = 1
	}
	return code
}

// machineRules is the ruleset of the namespace of the lab machine, without
// counters.
func machineRules() string {
	out, _ := exec.Command("nft", "--stateless", "list", "tables").Output()
	for _, t := range []string{"inet warden", "inet warden_isolate"} {
		args := append([]string{"--stateless", "list", "table"}, splitFields(t)...)
		if o, err := exec.Command("nft", args...).Output(); err == nil {
			out = append(out, o...)
		}
	}
	return string(out)
}

func runRole(role string) {
	switch role {
	case "lapi":
		// A CrowdSec Local API that says what the file holds, so that the agent
		// has a real source of decisions.
		http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			serveDecisions(w, r)
		})
		_ = http.ListenAndServe("127.0.0.1:8080", nil)
	default:
		scenarioRole(context.Background(), role)
	}
}
