package inspection

import (
	"testing"

	"github.com/kubev2v/vm-migration-detective/internal/cmdbuilder"
)

func TestAppendNBDKitV2VFilters_OrderMatchesVirtV2V(t *testing.T) {
	b := cmdbuilder.New()
	appendNBDKitV2VFilters(b, nbdkitCaps{
		retry:     true,
		count:     true,
		blocksize: true,
		cow:       true,
		multiConn: true,
	})
	appendNBDKitV2VFilterArgs(b, nbdkitCaps{
		retry:        true,
		count:        true,
		blocksize:    true,
		cow:          true,
		multiConn:    true,
		cowBlockSize: true,
	})

	got := b.Args()
	want := []string{
		"--filter", "multi-conn",
		"--filter", "cow",
		"--filter", "blocksize",
		"--filter", "count",
		"--filter", "retry",
		"minblock=512",
		"maxdata=2M",
		"multi-conn-mode=disable",
		"cow-block-size=4096",
	}
	if len(got) != len(want) {
		t.Fatalf("args len=%d want %d\ngot  %#v\nwant %#v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("args[%d]=%q want %q\ngot  %#v\nwant %#v", i, got[i], want[i], got, want)
		}
	}
}

func TestAppendNBDKitV2VFilters_SkipsUnavailable(t *testing.T) {
	b := cmdbuilder.New()
	appendNBDKitV2VFilters(b, nbdkitCaps{retry: true, blocksize: true})
	appendNBDKitV2VFilterArgs(b, nbdkitCaps{retry: true, blocksize: true})

	got := b.Args()
	want := []string{
		"--filter", "blocksize",
		"--filter", "retry",
		"minblock=512",
		"maxdata=2M",
	}
	if len(got) != len(want) {
		t.Fatalf("args len=%d want %d\ngot  %#v\nwant %#v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("args[%d]=%q want %q", i, got[i], want[i])
		}
	}
}
