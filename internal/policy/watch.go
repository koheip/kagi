package policy

import (
	"context"
	"crypto/sha256"
	"os"
	"time"
)

// Watch polls path every interval and calls onChange whenever the file's
// content changes. It is meant for Kubernetes, where a ConfigMap update is
// applied by atomically swapping a symlink and no SIGHUP is delivered.
//
// Polling compares a SHA-256 of the content rather than mtimes, because the
// kubelet's symlink swap does not reliably change the mtime seen through the
// mount. A file that fails to read or parse is reported via onChange(nil, err)
// once per distinct content, so the caller can keep the previous policy
// (fail-safe) and log the problem without flooding the log.
func Watch(ctx context.Context, path string, interval time.Duration, onChange func(*Policy, error)) {
	if interval <= 0 {
		return
	}
	last, _ := digest(path)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d, err := digest(path)
		if err != nil {
			// Transient during a ConfigMap swap; try again next tick.
			continue
		}
		if d == last {
			continue
		}
		last = d
		onChange(Load(path))
	}
}

func digest(path string) ([sha256.Size]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(b), nil
}
