// Package command signs and verifies the instructions a hub sends to agents.
//
// It is the trust boundary of the system: an agent runs as root and obeys
// whatever this package accepts. Keep it small and free of dependencies on the
// rest of the code base.
package command

import (
	"google.golang.org/protobuf/reflect/protoreflect"

	wardenv1 "warden/gen/warden/v1"
)

// automatic lists the commands a hub may sign without a person approving them.
// Anything missing here needs approval, so a command added to the protocol
// and forgotten here fails safe.
var automatic = map[protoreflect.Name]bool{
	"sync_bans":         true,
	"freeze_workload":   true,
	"test_path":         true,
	"collect_snapshot":  true,
	"run_check":         true,
	"confirm_firewall":  true,
	"rollback_firewall": true,
}

// Kind returns the protocol name of the command's body, or "" when it has none.
func Kind(cmd *wardenv1.Command) string {
	m := cmd.ProtoReflect()
	field := m.WhichOneof(m.Descriptor().Oneofs().ByName("body"))
	if field == nil {
		return ""
	}
	return string(field.Name())
}

// ClassOf returns the authority needed to issue the command.
func ClassOf(cmd *wardenv1.Command) wardenv1.CommandClass {
	if automatic[protoreflect.Name(Kind(cmd))] {
		return wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC
	}
	return wardenv1.CommandClass_COMMAND_CLASS_APPROVED
}
