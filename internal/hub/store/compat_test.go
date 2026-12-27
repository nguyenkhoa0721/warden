package store_test

import (
	"warden/internal/hub/adapter/coolify"
	"warden/internal/hub/alert"
	"warden/internal/hub/store"
)

var (
	_ alert.Persistence       = (*store.Store)(nil)
	_ coolify.ChangeCompleter = (*store.Store)(nil)
)
