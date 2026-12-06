package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Simulates the kubelet's ConfigMap update: the visible file is a symlink
// that is atomically repointed at a new data directory.
func TestWatchFollowsSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "policy.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	swap := func(name string) {
		tmp := filepath.Join(dir, "..data_tmp")
		os.Remove(tmp)
		if err := os.Symlink(name, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	write("v1", good)
	swap("v1")
	if err := os.Symlink("..data/policy.json", filepath.Join(dir, "policy.json")); err != nil {
		t.Fatal(err)
	}

	type result struct {
		p   *Policy
		err error
	}
	ch := make(chan result, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, filepath.Join(dir, "policy.json"), 10*time.Millisecond, func(p *Policy, err error) {
		ch <- result{p, err}
	})

	next := func() result {
		select {
		case r := <-ch:
			return r
		case <-time.After(2 * time.Second):
			t.Fatal("no change detected")
			return result{}
		}
	}

	// Nothing changed yet: no callback.
	select {
	case r := <-ch:
		t.Fatalf("unexpected callback: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}

	// A valid update drops the second grant.
	write("v2", strings.Replace(good, `,
   {"secret": "db-password", "max_ttl": "5m"}`, "", 1))
	swap("v2")
	r := next()
	if r.err != nil {
		t.Fatal(r.err)
	}
	if _, ok := r.p.Grant("yata", "secret:db-password"); ok {
		t.Fatal("reloaded policy still has the removed grant")
	}

	// An invalid update is reported once; the caller keeps the old policy.
	write("v3", `{"unknown_field": true}`)
	swap("v3")
	if r := next(); r.err == nil || r.p != nil {
		t.Fatalf("invalid policy accepted: %+v", r)
	}
	select {
	case r := <-ch:
		t.Fatalf("invalid policy reported twice: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestWatchDisabled(t *testing.T) {
	done := make(chan struct{})
	go func() {
		Watch(context.Background(), "does-not-matter", 0, func(*Policy, error) { t.Error("called") })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Watch with interval 0 should return immediately")
	}
}
