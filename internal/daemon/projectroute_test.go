package daemon

import (
	"path/filepath"
	"testing"

	"falar.dev/falar/internal/paths"
)

// WaitingMachine is a machine whose daemon waits to join a project, for tests
// that reach it over its real sockets.
type WaitingMachine struct {
	Dirs    paths.Dirs
	Project string
	// LetIn has another machine add it, and Joins counts the joins the relay
	// has open.
	LetIn func()
	Joins func() int
}

func NewWaitingMachine(t *testing.T) WaitingMachine {
	t.Helper()
	pn, na, ng := beforeJoin(t)
	na.stop()
	pn.add(ng)
	eventually(t, "the join", func() bool { return pn.openJoins() == 1 })
	_, admin := serveNode(t, ng, nil)
	return WaitingMachine{Dirs: paths.Dirs{Runtime: filepath.Dir(admin)}, Project: pn.id, Joins: pn.openJoins,
		LetIn: func() { na.start(); pn.state(ng, ProjectActive) }}
}
