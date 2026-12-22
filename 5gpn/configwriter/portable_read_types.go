package configwriter

// Reconciliation is an observation only; it never implies a save or runtime
// apply. The Linux broker fills it from a verified fixed-file read.
type Reconciliation struct {
	Revision       string `json:"revision"`
	BaselineMatch  bool   `json:"baseline_match"`
	CandidateKnown bool   `json:"candidate_known"`
	CandidateMatch bool   `json:"candidate_match"`
}
