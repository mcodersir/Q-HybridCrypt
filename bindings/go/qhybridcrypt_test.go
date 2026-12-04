package qhybridcrypt

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestInterop(t *testing.T) {
	root := os.Getenv("QHC_TEST_DIR")
	if root == "" {
		t.Skip("run make test-bindings for the cross-language fixture")
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	aad, msg := read("aad"), read("msg")
	plain, err := Open(read("python.xsk"), read("python.box"), aad)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Fatalf("opening Python envelope: %v", err)
	}
	private, public, err := Keygen()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := Seal(public, msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(private, envelope, nil); err == nil {
		t.Fatal("missing AAD accepted")
	}
	write("go.xsk", private)
	write("go.box", envelope)
}
