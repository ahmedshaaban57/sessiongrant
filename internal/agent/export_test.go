package agent

import "github.com/ahmedshaaban57/sessiongrant/internal/enforce"

// SetBackend swaps the data plane of an agent under test.
func SetBackend(a *Agent, b enforce.Backend) { a.backend = b }

// Remembered counts what the agent keeps about grants it does not hold.
func Remembered(a *Agent) int {
	return len(a.specs) + len(a.expired) + len(a.revAcked) + len(a.revUnchecked) + len(a.removeFailed) + len(a.endDone) + len(a.failed)
}
