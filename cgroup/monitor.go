package cgroup

import (
	"errors"
	"log"
	"os"
	"path/filepath"
)

// ErrCgroupIDMapUnsupported is returned when cgroup id map is not available
var ErrCgroupIDMapUnsupported = errors.New("cgroup change subscription failed (fanotify not available)")

// ChangeNotification is the notification returned by cgroup monitor when a subscribed
// cgroup has been added or removed
type ChangeNotification struct {
	ID     int
	Path   string
	Remove bool
}

type monitor interface {
	Resolve(id int) string
	SubscribeCgroupChange(ch chan<- ChangeNotification) error
}

// Monitor resolves cgroup ids into their respective paths
type Monitor struct {
	inner monitor
}

// Options tune cgroup discovery
type Options struct {
	// DisableFanotify forces walk-based discovery, for kernels before 6.6 or
	// when fanotify on the cgroup mount is not wanted.
	DisableFanotify bool
}

// DefaultHierarchy returns the directory of the hierarchy that
// bpf_get_current_cgroup_id() ids belong to: the root on cgroup v2, the
// "unified" mount on hybrid hosts (v1 controllers plus a v2 tree), and the
// root itself otherwise. Walking only that tree avoids scanning every v1
// controller tree and makes resolved paths match the ids.
func DefaultHierarchy(root string) string {
	if exists(filepath.Join(root, "cgroup.controllers")) {
		return root
	}
	if u := filepath.Join(root, "unified"); exists(filepath.Join(u, "cgroup.controllers")) {
		return u
	}
	return root
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// NewMonitor returns a new cgroup monitor for a given path
func NewMonitor(path string) (*Monitor, error) {
	return NewMonitorWithOptions(path, Options{})
}

// NewMonitorWithOptions returns a new cgroup monitor for the default
// hierarchy below path
func NewMonitorWithOptions(path string, opts Options) (*Monitor, error) {
	path = DefaultHierarchy(path)

	if opts.DisableFanotify {
		log.Printf("Using on-demand resolution for cgroups (fanotify disabled by flag) below %s", path)

		wm, err := newWalkerMonitor(path)
		if err != nil {
			return nil, err
		}

		return &Monitor{inner: wm}, nil
	}

	fm, err := newFanotifyMonitor(path)
	if err != nil {
		log.Printf("Using on-demand resolution for cgroups (fanotify not available)")

		wm, err := newWalkerMonitor(path)
		if err != nil {
			return nil, err
		}

		return &Monitor{inner: wm}, nil
	}

	return &Monitor{inner: fm}, nil
}

// Resolve resolves an id to a path for a cgroup
func (m *Monitor) Resolve(id int) string {
	return m.inner.Resolve(id)
}

// SubscribeCgroupChange receives cgroup change notifications. This requires
// kernel with fanotify support for cgroup
func (m *Monitor) SubscribeCgroupChange(ch chan<- ChangeNotification) error {
	return m.inner.SubscribeCgroupChange(ch)
}
