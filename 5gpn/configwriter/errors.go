package configwriter

import "errors"

// ErrConflict is shared by every platform's fail-closed writer boundary. The
// Linux transaction and broker may attach a verified current revision; other
// platforms never inspect a config or fabricate one.
var ErrConflict = errors.New("configuration revision conflict")

// RevisionConflictError exposes only a verified current revision. Unsupported
// platforms do not construct this value because they cannot observe the fixed
// managed file through this package.
type RevisionConflictError struct{ Current string }

func (e *RevisionConflictError) Error() string { return ErrConflict.Error() }
func (e *RevisionConflictError) Unwrap() error { return ErrConflict }
