package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

func touch(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultHierarchy(t *testing.T) {
	v2 := t.TempDir()
	touch(t, filepath.Join(v2, "cgroup.controllers"))
	if got := DefaultHierarchy(v2); got != v2 {
		t.Fatalf("v2: %s", got)
	}

	hybrid := t.TempDir()
	touch(t, filepath.Join(hybrid, "memory", "memory.limit_in_bytes"))
	touch(t, filepath.Join(hybrid, "unified", "cgroup.controllers"))
	if got := DefaultHierarchy(hybrid); got != filepath.Join(hybrid, "unified") {
		t.Fatalf("hybrid: %s", got)
	}

	v1 := t.TempDir()
	touch(t, filepath.Join(v1, "memory", "memory.limit_in_bytes"))
	if got := DefaultHierarchy(v1); got != v1 {
		t.Fatalf("v1: %s", got)
	}
}

func TestDisableFanotifyUsesWalker(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	m, err := NewMonitorWithOptions(dir, Options{DisableFanotify: true})
	if err != nil {
		t.Fatal(err)
	}
	id, err := inode(filepath.Join(dir, "a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Resolve(id); got != filepath.Join(dir, "a", "b") {
		t.Fatalf("resolved %q", got)
	}
	if _, ok := m.inner.(*walkerMonitor); !ok {
		t.Fatalf("expected walker monitor, got %T", m.inner)
	}
}
