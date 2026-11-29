// Zip slip: each entry's name is chosen by whoever built the archive, so an
// entry named `../../etc/cron.d/x` is created outside `dst`.
package archive

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func extract(src, dst string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		out, err := os.Create(filepath.Join(dst, f.Name))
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
