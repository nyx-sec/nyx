// Negative twin of archive_zip_entry_name.go: the joined path is checked to
// stay under `dst` before the entry is created, as in the ollama fix.
package archive

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func extract(src, dst string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		name := f.Name
		n := filepath.Join(dst, name)
		if !strings.HasPrefix(n, dst) {
			continue
		}
		out, err := os.Create(n)
		if err != nil {
			return err
		}
		rc, _ := f.Open()
		io.Copy(out, rc)
		rc.Close()
		out.Close()
	}
	return nil
}
