package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gmlog "github.com/onuryurdupak/gomod/v2/log"
)

func TestMain(m *testing.M) {
	gmlog.SetFileSystemWrite(false) // Log to stdout only; there is no log directory in tests.
	os.Exit(m.Run())
}

type fakeContextManager struct{}

func (fakeContextManager) ExtractSessionID(context.Context) string { return "test" }

func newCollector() *collector { return NewCertificateCollector(fakeContextManager{}) }

func selfSignedPEM(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAppendCertsFromDirRecursive(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.crt"), selfSignedPEM(t, "A"))
	writeFile(t, filepath.Join(dir, "2026_clientB", "b.pem"), selfSignedPEM(t, "B"))
	writeFile(t, filepath.Join(dir, "2026_clientC", "deep", "c.crt"), selfSignedPEM(t, "C"))
	if err := os.MkdirAll(filepath.Join(dir, "empty"), 0755); err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	loaded, err := newCollector().AppendCertsFromDir(context.Background(), pool, dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != 3 {
		t.Errorf("loaded = %d, want 3", loaded)
	}
	if !pool.Equal(poolOf(t, dir, "a.crt", "2026_clientB/b.pem", "2026_clientC/deep/c.crt")) {
		t.Error("pool does not hold exactly the three certificates")
	}
}

func poolOf(t *testing.T, dir string, files ...string) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, f := range files {
		content, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		pool.AppendCertsFromPEM(content)
	}
	return pool
}

func TestAppendCertsFromDirEmpty(t *testing.T) {
	loaded, err := newCollector().AppendCertsFromDir(context.Background(), x509.NewCertPool(), t.TempDir())
	if err != nil || loaded != 0 {
		t.Errorf("got (%d, %v), want (0, nil)", loaded, err)
	}
}

func TestAppendCertsFromDirErrors(t *testing.T) {
	t.Run("missing directory", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		_, err := newCollector().AppendCertsFromDir(context.Background(), x509.NewCertPool(), missing)
		if err == nil || !strings.Contains(err.Error(), "failed reading directory "+missing) {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("file without a certificate in a subdirectory", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a.crt"), selfSignedPEM(t, "A"))
		bad := filepath.Join(dir, "sub", "notes.txt")
		writeFile(t, bad, []byte("not a certificate"))
		_, err := newCollector().AppendCertsFromDir(context.Background(), x509.NewCertPool(), dir)
		if err == nil || !strings.Contains(err.Error(), "failed to parse client ca cert from file: "+bad) {
			t.Errorf("err = %v", err)
		}
	})
}
