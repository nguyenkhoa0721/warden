// Package runtime is the agent process: enrollment, the connections to the
// hubs, command dispatch, module supervision and safe mode.
//
// Protection never waits for the hub. The firewall is reconciled first, then
// the watchers start, and only then is a hub dialled. Everything on the way to
// the hub is a bounded queue: the spool on disk for events and metrics, a small
// set of files for command results, and channels that drop when full.
package runtime
