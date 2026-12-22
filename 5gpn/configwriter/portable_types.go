package configwriter

// ConfigCheck is a read-only receipt bound to one exact candidate and the
// startup-pinned runtime Core. Accepted is meaningful only with the complete
// full compatibility scope; it never represents persistence or runtime apply.
type ConfigCheck struct {
	Version               int    `json:"version"`
	Accepted              bool   `json:"accepted"`
	Revision              string `json:"revision"`
	CoreSHA256            string `json:"core_sha256"`
	Scope                 string `json:"scope"`
	CompatibilityComplete bool   `json:"compatibility_complete"`
}

func validDigest256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validAssetGeneration(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ImportPreview is an independently validated candidate, never a save receipt.
// Its candidate revision is useful for a later observation, not an idempotency
// key. Import still revalidates under its own CAS transaction on Linux.
type ImportPreview struct {
	Revision          string     `json:"revision"`
	CandidateRevision string     `json:"candidate_revision"`
	Added             []string   `json:"added"`
	Nodes             []NodeView `json:"nodes"`
}
