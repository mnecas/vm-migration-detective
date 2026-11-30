package inspection

import (
	"io"
	"os/exec"
	"strings"
	"sync"

	"github.com/kubev2v/vm-migration-detective/internal/cmdbuilder"
)

// nbdkitCaps mirrors the virt-v2v VDDK filter probes in input/input_vddk.ml.
type nbdkitCaps struct {
	retry        bool
	count        bool
	blocksize    bool
	cow          bool
	multiConn    bool
	cowBlockSize bool
}

var (
	nbdkitCapsOnce sync.Once
	nbdkitCapsVal  nbdkitCaps
)

func probeNBDKitCaps() nbdkitCaps {
	nbdkitCapsOnce.Do(func() {
		nbdkitCapsVal = nbdkitCaps{
			retry:     nbdkitHasFilter("retry"),
			count:     nbdkitHasFilter("count"),
			blocksize: nbdkitHasFilter("blocksize"),
			cow:       nbdkitHasFilter("cow"),
			multiConn: nbdkitHasFilter("multi-conn"),
		}
		if nbdkitCapsVal.cow {
			nbdkitCapsVal.cowBlockSize = nbdkitFilterHelpContains("cow", "cow-block-size")
		}
	})
	return nbdkitCapsVal
}

func nbdkitHasFilter(name string) bool {
	cmd := exec.Command("nbdkit", "null", "--filter="+name, "--version")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run() == nil
}

func nbdkitFilterHelpContains(filter, substr string) bool {
	cmd := exec.Command("nbdkit", "null", "--filter="+filter, "--help")
	out, err := cmd.CombinedOutput()
	return err == nil && strings.Contains(string(out), substr)
}

// appendNBDKitV2VFilters adds virt-v2v's filter stack (outermost first):
// multi-conn → cow → blocksize → count → retry (closest to plugin).
func appendNBDKitV2VFilters(b *cmdbuilder.CmdBuilder, caps nbdkitCaps) {
	if caps.cow && caps.multiConn {
		b.Flag("--filter", "multi-conn")
	}
	if caps.cow {
		b.Flag("--filter", "cow")
	}
	if caps.blocksize {
		b.Flag("--filter", "blocksize")
	}
	if caps.count {
		b.Flag("--filter", "count")
	}
	if caps.retry {
		b.Flag("--filter", "retry")
	}
}

// appendNBDKitV2VFilterArgs adds filter key=value args used by virt-v2v.
func appendNBDKitV2VFilterArgs(b *cmdbuilder.CmdBuilder, caps nbdkitCaps) {
	if caps.blocksize {
		b.Add("minblock=512", "maxdata=2M")
	}
	if caps.cow && caps.multiConn {
		b.Add("multi-conn-mode=disable")
	}
	if caps.cowBlockSize {
		b.Add("cow-block-size=4096")
	}
}
