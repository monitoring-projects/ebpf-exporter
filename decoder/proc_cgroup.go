package decoder

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/cloudflare/ebpf_exporter/v2/config"
)

// ProcCGroup is a decoder that transforms a process id (tgid) into the cgroup
// path of that process read from /proc/<pid>/cgroup. It is the way to get
// container attribution on cgroup v1 and hybrid hosts, where the cgroup id a
// program sees belongs to the unified hierarchy and does not identify the
// container. On v1 the memory controller path is used, on v2 the unified one.
type ProcCGroup struct {
	procfs string
}

// Decode transforms a pid into a cgroup path, or "unknown_pid" when the
// process is gone or unreadable
func (c *ProcCGroup) Decode(in []byte, _ config.Decoder) ([]byte, error) {
	pid, err := strconv.Atoi(string(in))
	if err != nil {
		return nil, err
	}

	b, err := os.ReadFile(fmt.Sprintf("%s/%d/cgroup", c.procfs, pid))
	if err != nil {
		return []byte("unknown_pid"), nil
	}

	return []byte(procCgroupPath(string(b))), nil
}

// procCgroupPath picks the memory controller path (v1) or the unified path (v2)
func procCgroupPath(content string) string {
	unified := ""

	for _, l := range strings.Split(content, "\n") {
		f := strings.SplitN(l, ":", 3)
		if len(f) != 3 {
			continue
		}

		if f[0] == "0" && f[1] == "" {
			unified = f[2]
			continue
		}

		for _, c := range strings.Split(f[1], ",") {
			if c == "memory" {
				return f[2]
			}
		}
	}

	if unified != "" {
		return unified
	}

	return "unknown_pid"
}
