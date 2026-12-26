package filter

import (
	"errors"
	"io"
	"net/http"
	"sync"
)

// defaultSpoolBudgetBytes is the most temp-file space the filter's body
// inspectors may hold at once, across every request in flight.
//
// Each inspected upload (build context, image load, container archive, plugin)
// is capped per request at up to 512 MiB, but nothing bounded the sum, so a
// client permitted one such route could open enough overlapping uploads to
// fill the volume holding the temp directory and fail every other client's
// archive operation. The budget is shared by all of them: eight maximum-size
// uploads at once, which no honest workload on one proxy comes near.
const defaultSpoolBudgetBytes int64 = 4 << 30

// maxBuildSpoolBytes is the part of that budget build contexts may hold until
// the daemon has read them. Large contexts are common and can come several at a
// time, so builds never get all of the space.
const maxBuildSpoolBytes int64 = 3 << 30

// MaxImageLoadBodyBytesCeiling is the highest request_body.image_load
// max_body_bytes may be set to, so one load can't take all of the budget.
const MaxImageLoadBodyBytesCeiling int64 = 3 << 30

// spoolReserveChunk is the step a spooling request reserves budget in as its
// file grows, so space is claimed as bytes arrive and a client that declares a
// large body and sends little holds little.
const spoolReserveChunk int64 = 1 << 20

// reasonCodeSpoolBudgetExceeded is the reason code a request is refused under
// when the shared temp-storage budget has no room for its body.
const reasonCodeSpoolBudgetExceeded = "request_body_spool_unavailable"

const spoolBudgetExceededReason = "request denied: temporary storage for body inspection is fully reserved by other requests, retry shortly"

const noTempStorageReason = "request denied: no temporary storage is available for body inspection"

// spoolBudget is a byte budget shared by every body spool. With a parent, it's
// a share of that budget, and what it reserves counts against both.
type spoolBudget struct {
	parent *spoolBudget

	mu    sync.Mutex
	limit int64
	used  int64
}

func newSpoolBudget(limit int64) *spoolBudget { return &spoolBudget{limit: limit} }

// processSpoolBudget is the budget every spool draws from unless a test hands
// its ioDeps another.
var processSpoolBudget = newSpoolBudget(defaultSpoolBudgetBytes)

// processBuildSpoolBudget is the share of it build contexts draw from.
var processBuildSpoolBudget = processSpoolBudget.share(maxBuildSpoolBytes)

func (b *spoolBudget) share(limit int64) *spoolBudget {
	return &spoolBudget{parent: b, limit: limit}
}

func (b *spoolBudget) reserve(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n < 0 || b.used+n > b.limit || b.parent != nil && !b.parent.reserve(n) {
		return false
	}
	b.used += n
	return true
}

func (b *spoolBudget) release(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used = max(b.used-n, 0)
	if b.parent != nil {
		b.parent.release(n)
	}
}

func (io_ ioDeps) spoolBudget() *spoolBudget {
	if io_.SpoolBudget != nil {
		return io_.SpoolBudget
	}
	return processSpoolBudget
}

// forBuild returns the dependencies with the build share as the budget.
func (io_ ioDeps) forBuild() ioDeps {
	if io_.SpoolBudget == nil {
		io_.SpoolBudget = processBuildSpoolBudget
	}
	return io_
}

// noTempStorageRejection is what a spool returns when it can't create its
// file. It is hard for the same reason spoolBudgetRejection is.
func noTempStorageRejection(cause error) error {
	return &requestRejectionError{
		status:     http.StatusForbidden,
		reasonCode: reasonCodeRequestBodyInspectionFailed,
		reason:     noTempStorageReason,
		hard:       true,
		cause:      cause,
	}
}

var errSpoolBudgetExceeded = errors.New("spool budget exceeded")

// spoolBudgetRejection is what a caller returns for a spool that found no
// room. It is hard: warn and audit rollout must not forward a body that was
// never inspected.
func spoolBudgetRejection() error {
	return &requestRejectionError{
		status:     http.StatusServiceUnavailable,
		reasonCode: reasonCodeSpoolBudgetExceeded,
		reason:     spoolBudgetExceededReason,
		hard:       true,
	}
}

// copyWithBudget copies up to limit bytes of src into dst, reserving budget in
// spoolReserveChunk steps ahead of each write. It returns the bytes copied and
// the bytes still reserved for them, which the caller owns and must release.
// Reservation the copy did not use is released before returning. A copy that
// finds the budget empty returns errSpoolBudgetExceeded.
func copyWithBudget(dst io.Writer, src io.Reader, limit int64, budget *spoolBudget) (copied, reserved int64, err error) {
	for copied < limit {
		step := min(spoolReserveChunk, limit-copied)
		if !budget.reserve(step) {
			return copied, reserved, errSpoolBudgetExceeded
		}
		reserved += step
		n, copyErr := io.CopyN(dst, src, step)
		copied += n
		if copyErr != nil {
			if errors.Is(copyErr, io.EOF) {
				copyErr = nil
			}
			budget.release(reserved - copied)
			return copied, copied, copyErr
		}
	}
	budget.release(reserved - copied)
	return copied, copied, nil
}
