package artifacts

import "crypto/md5"

// MD5 of an artifact name only drops duplicate names from a batch.
func countUnique(names []string) int {
	seen := map[[16]byte]bool{}
	n := 0
	for _, name := range names {
		k := md5.Sum([]byte(name))
		if seen[k] {
			continue
		}
		seen[k] = true
		n++
	}
	return n
}
