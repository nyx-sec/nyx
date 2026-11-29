// Negative twin of archive_tar_header_name.go: `filepath.Base` drops every
// directory segment of the header name, so the target stays in `dst`.
package archive

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
)

func untar(in io.Reader, dst string) error {
	tr := tar.NewReader(in)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		target := filepath.Join(dst, filepath.Base(hdr.Name))
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		io.Copy(out, tr)
		out.Close()
	}
}
