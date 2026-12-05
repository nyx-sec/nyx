// Tar slip: the header name of each entry comes from the archive, so the
// joined target can climb out of `dst`.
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
		target := filepath.Join(dst, hdr.Name)
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		io.Copy(out, tr)
		out.Close()
	}
}
