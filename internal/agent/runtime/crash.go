package runtime

import (
	"path/filepath"
	"slices"
	"time"
)

const (
	crashWindow = 10 * time.Minute
	crashLimit  = 3
)

type crashData struct {
	Running bool        `json:"running"`
	Started time.Time   `json:"started"`
	Crashes []time.Time `json:"crashes,omitempty"`
}

// recordStart counts a previous run that never said goodbye as a crash and
// reports whether there have been too many to run everything.
func recordStart(stateDir string, now time.Time) (safe bool, err error) {
	path := filepath.Join(stateDir, "crashes.json")
	var d crashData
	loadErr := loadJSON(path, &d)
	if d.Running {
		d.Crashes = append(d.Crashes, d.Started)
	}
	d.Crashes = slices.DeleteFunc(d.Crashes, func(t time.Time) bool { return now.Sub(t) > crashWindow || t.After(now) })
	if len(d.Crashes) > 16 {
		d.Crashes = d.Crashes[len(d.Crashes)-16:]
	}
	d.Running, d.Started = true, now
	if err := saveJSON(path, d); err != nil {
		return len(d.Crashes) >= crashLimit, err
	}
	return len(d.Crashes) >= crashLimit, loadErr
}

// recordStop marks an orderly end.
func recordStop(stateDir string) error {
	path := filepath.Join(stateDir, "crashes.json")
	var d crashData
	if err := loadJSON(path, &d); err != nil {
		return err
	}
	d.Running = false
	return saveJSON(path, d)
}
