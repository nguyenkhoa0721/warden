package runtime

import (
	"fmt"
	"io"
	"path/filepath"
	"time"

	"warden/internal/agent/update"
)

// WriteStatus prints what the files in stateDir say, without contacting
// anything and without printing anything secret.
func WriteStatus(w io.Writer, stateDir string) error {
	id, err := loadIdentity(stateDir)
	if err != nil {
		return err
	}
	_, leaf, _ := id.credentials()
	var leader struct{ URL string }
	var crashes crashData
	var journal journalData
	for name, v := range map[string]any{"leader.json": &leader, "crashes.json": &crashes, "command-state.json": &journal} {
		if err := loadJSON(filepath.Join(stateDir, name), v); err != nil {
			return err
		}
	}
	if leader.URL == "" {
		leader.URL = defaultLeader(id.endpoints())
	}
	st, err := update.New(update.Options{StateDir: stateDir}).State()
	if err != nil {
		return err
	}
	if st.Status == "" {
		st.Status = "none"
	}
	_, err = fmt.Fprintf(w, "server: %s\nhub: %s\ncertificate expires: %s\nleadership term: %d\nrunning: %t\nrecent crashes: %d\nupdate: %s\n",
		id.serverID, leader.URL, leaf.NotAfter.UTC().Format(time.RFC3339), journal.Term, crashes.Running, len(crashes.Crashes), st.Status)
	return err
}
