package store

// ReconCompletion records coverage, not merely whether the worker exited.
// Only completed stages of a whole-program snapshot may mark hosts absent.
// Attempt is an assignment generation, not an authentication credential.
type ReconCompletion struct {
	Attempt             int64
	EnumerationComplete bool
	ProbeComplete       bool
	CaptureStatus       string
}
