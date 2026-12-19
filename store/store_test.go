package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

func TestFileStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "file")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	want := &State{Session: &proton.Session{UID: "u", AccessToken: "a", RefreshToken: "r"}, Keys: map[string]*Key{"probe": {Seed: []byte{1, 2, 3}}}}
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, %v", fi.Mode(), err)
	}
	got, err := s.Load()
	if err != nil || got.Session.RefreshToken != "r" || len(got.Keys["probe"].Seed) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatal("state not deleted")
	}
}
