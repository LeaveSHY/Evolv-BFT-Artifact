package reconfig

import (
	"errors"
	"testing"
)

func TestReconfigurationDirectorySyncPropagatesPlatformFailure(t *testing.T) {
	sentinel := errors.New("injected directory flush failure")
	tests := []struct {
		name string
		sync func(string, func(string) error) error
	}{
		{name: "cluster activation", sync: syncClusterActivationDirectoryWith},
		{name: "state snapshot", sync: syncStateSnapshotDirectoryWith},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.sync("unused", func(string) error { return sentinel })
			if !errors.Is(err, sentinel) {
				t.Fatalf("directory sync error was not propagated: %v", err)
			}
		})
	}
}
