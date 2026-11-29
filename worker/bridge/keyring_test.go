package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/byteness/keyring"
)

func TestFileBackendEncryptsAndRequiresSeparateKey(t *testing.T) {
	directory := t.TempDir()
	secret := []byte(`{"password":"SYNTHETIC-SECRET-NEVER-PLAINTEXT","email":"synthetic@example.test"}`)
	open := func(passphrase string) keyring.Keyring {
		ring, err := keyring.Open(keyring.Config{
			AllowedBackends: []keyring.BackendType{keyring.FileBackend},
			ServiceName:     "ownapps-test", FileDir: directory,
			FilePasswordFunc: keyring.FixedStringPrompt(passphrase),
		})
		if err != nil {
			t.Fatal(err)
		}
		return ring
	}
	ring := open("synthetic-file-secret-separate-from-data")
	if err := ring.Set(keyring.Item{Key: "account", Data: secret}); err != nil {
		t.Fatal(err)
	}
	err := filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte("SYNTHETIC-SECRET")) || bytes.Contains(data, []byte("synthetic@example.test")) {
			t.Fatal("plaintext account in file backend")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open("wrong-synthetic-secret").Get("account"); err == nil {
		t.Fatal("wrong key unlocked state")
	}
	item, err := open("synthetic-file-secret-separate-from-data").Get("account")
	if err != nil || !bytes.Equal(item.Data, secret) {
		t.Fatal("correct key did not restore account")
	}
}
