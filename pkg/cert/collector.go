package cert

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"

	gmlog "github.com/onuryurdupak/gomod/v2/log"
)

type certificateContextManager interface {
	ExtractSessionID(ctx context.Context) string
}

type collector struct {
	certificateContextManager certificateContextManager
}

func NewCertificateCollector(certificateContextManager certificateContextManager) *collector {
	return &collector{
		certificateContextManager: certificateContextManager,
	}
}

// AppendCertsFromDir adds the PEM certificates of every file under dir, recursively, to certPool.
// It returns the number of files loaded. Any file that holds no PEM certificate is an error.
func (c *collector) AppendCertsFromDir(ctx context.Context, certPool *x509.CertPool, dir string) (int, error) {
	loaded := 0
	err := c.appendCertsFromDirRecursive(ctx, certPool, dir, &loaded)
	return loaded, err
}

func (c *collector) appendCertsFromDirRecursive(ctx context.Context, certPool *x509.CertPool, dir string, loaded *int) error {
	sessionID := c.certificateContextManager.ExtractSessionID(ctx)
	logger := gmlog.NewLogger("appendCertsFromDirRecursive", sessionID)

	files, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("failed reading directory %s: %w", dir, err)
	}

	for _, file := range files {
		filePath := filepath.Join(dir, file.Name())

		if file.IsDir() {
			if err := c.appendCertsFromDirRecursive(ctx, certPool, filePath, loaded); err != nil {
				return err
			}
		} else {
			content, err := os.ReadFile(filePath)
			if err != nil {
				return fmt.Errorf("failed reading file %s: %w", filePath, err)
			}

			if ok := certPool.AppendCertsFromPEM(content); !ok {
				return fmt.Errorf("failed to parse client ca cert from file: %s", filePath)
			}
			*loaded++
			logger.Infof("Successfully loaded certificate: %s", filePath)
		}
	}
	return nil
}
