package runtime

import (
	"path/filepath"
	"slices"
	"sync"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
)

const maxRecent = 64

type journalEntry struct {
	ID     string                        `json:"id"`
	Kind   string                        `json:"kind,omitempty"`
	Status wardenv1.CommandResult_Status `json:"status,omitempty"`
	Error  string                        `json:"error,omitempty"`
}

type journalData struct {
	command.State
	Inflight *journalEntry `json:"inflight,omitempty"`
	// Background is what still runs beside the worker.
	Background []journalEntry `json:"background,omitempty"`
	Recent     []journalEntry `json:"recent,omitempty"`
}

// journal is the verifier's state store. The accepted sequence and the fact
// that a command is about to run are written in the same rename, so no crash
// can leave one without the other.
type journal struct {
	path string

	mu     sync.Mutex
	data   journalData
	intent *journalEntry
}

func openJournal(stateDir string) (*journal, error) {
	j := &journal{path: filepath.Join(stateDir, "command-state.json")}
	if err := loadJSON(j.path, &j.data); err != nil {
		return nil, err
	}
	return j, nil
}

// Load implements command.StateStore.
func (j *journal) Load() (command.State, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.data.State, nil
}

// Save implements command.StateStore.
func (j *journal) Save(s command.State) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	next := j.data
	next.State, next.Inflight = s, j.intent
	return j.commit(next)
}

func (j *journal) commit(next journalData) error {
	if err := saveJSON(j.path, next); err != nil {
		return err
	}
	j.data = next
	return nil
}

// begin names the command the next Save belongs to.
func (j *journal) begin(id, kind string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.intent = &journalEntry{ID: id, Kind: kind}
}

func (j *journal) abandon() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.intent = nil
}

// detach moves the accepted command out of the worker's way.
func (j *journal) detach() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.data.Inflight == nil {
		return nil
	}
	next := j.data
	next.Background = append(slices.Clone(next.Background), *next.Inflight)
	next.Inflight, j.intent = nil, nil
	return j.commit(next)
}

// interrupted lists what was accepted and never finished.
func (j *journal) interrupted() []journalEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := slices.Clone(j.data.Background)
	if j.data.Inflight != nil {
		out = append(out, *j.data.Inflight)
	}
	return out
}

func (j *journal) finish(e journalEntry) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	// Another command may be on its way through at the same time.
	if j.intent != nil && j.intent.ID == e.ID {
		j.intent = nil
	}
	next := j.data
	if next.Inflight != nil && next.Inflight.ID == e.ID {
		next.Inflight = nil
	}
	next.Background = slices.DeleteFunc(slices.Clone(next.Background), func(b journalEntry) bool { return b.ID == e.ID })
	next.Recent = append(slices.Clone(next.Recent), e)
	if len(next.Recent) > maxRecent {
		next.Recent = next.Recent[len(next.Recent)-maxRecent:]
	}
	return j.commit(next)
}

func (j *journal) lookup(id string) (journalEntry, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for i := len(j.data.Recent) - 1; i >= 0; i-- {
		if j.data.Recent[i].ID == id {
			return j.data.Recent[i], true
		}
	}
	return journalEntry{}, false
}
