package detect

import (
	"strconv"
	"strings"

	wardenv1 "warden/gen/warden/v1"
)

// maxSubjects bounds what one summary of suppressed events can make the rules
// look at.
const maxSubjects = 200

// subjects are those an agent kept of the events a summary stands for: the
// attributes "subjects" and "subjects_2" to "subjects_8", joined by " | ".
func subjects(event *wardenv1.Event) []string {
	var out []string
	for i := 1; i <= 8; i++ {
		key := "subjects"
		if i > 1 {
			key += "_" + strconv.Itoa(i)
		}
		for _, v := range strings.Split(event.GetAttributes()[key], " | ") {
			if v != "" && len(out) < maxSubjects {
				out = append(out, v)
			}
		}
	}
	return out
}

// hidden are the events a summary can be judged by again: those whose subject
// is what the rules read. A login or a process has more to it than a name.
func hidden(event *wardenv1.Event) []*wardenv1.Event {
	kind := event.GetKind()
	if !strings.HasPrefix(kind, "file.") {
		return nil
	}
	var out []*wardenv1.Event
	for _, path := range subjects(event) {
		out = append(out, &wardenv1.Event{Id: event.GetId(), At: event.GetAt(), Kind: kind, Subject: path,
			Attributes: map[string]string{"path": path}})
	}
	return out
}
