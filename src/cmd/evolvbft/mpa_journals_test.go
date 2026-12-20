package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMPASafetyDirectorySelection(t *testing.T) {
	for _, tc := range []struct {
		name string
		dirs []string
		want string
	}{
		{"new node", nil, "mpa"},
		{"restart", []string{"mpa"}, "mpa"},
		{"existing journal", []string{"hotstuff"}, "hotstuff"},
		{"ambiguous history", []string{"mpa", "hotstuff"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range tc.dirs {
				path := filepath.Join(root, dir)
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "lane-0-safety.jsonl"), []byte(dir), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := defaultMPASafetyDir(root)
			if tc.want == "" {
				if err == nil || got != "" {
					t.Fatalf("selected a journal from ambiguous histories: %q, %v", got, err)
				}
				return
			}
			if err != nil || got != filepath.Join(root, tc.want) {
				t.Fatalf("selected %q, %v; want %q", got, err, tc.want)
			}
			if len(tc.dirs) > 0 {
				data, err := os.ReadFile(filepath.Join(got, "lane-0-safety.jsonl"))
				if err != nil || string(data) != tc.want {
					t.Fatalf("unexpected signing history: %q, %v", data, err)
				}
			}
		})
	}
}

func TestMPASafetyDirectoryRejectsInvalidPath(t *testing.T) {
	for _, name := range []string{"mpa", "hotstuff"} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if dir, err := defaultMPASafetyDir(root); err == nil || dir != "" {
			t.Fatalf("accepted a file as a safety journal directory: %q, %v", dir, err)
		}
	}
}
