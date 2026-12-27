package main

import "testing"

func TestParse(t *testing.T) {
	for _, args := range [][]string{nil, {"apply"}, {"rollback"}, {"rollback", "--revision", "0"}, {"rollback", "--revision", "-1"},
		{"rollback", "--revision", "1", "extra"}, {"boot", "--revision", "1"}, {"boot", "--state-dir", ""}} {
		if _, err := parse(args); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	c, err := parse([]string{"rollback", "--revision", "12", "--state-dir", "/x"})
	if err != nil || c.revision != 12 || c.stateDir != "/x" {
		t.Errorf("%+v %v", c, err)
	}
}
