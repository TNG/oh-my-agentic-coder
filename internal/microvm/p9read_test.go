package microvm

import "github.com/hugelgupf/p9/p9"

// ReadFileForTest lets the external integration test use read.
var ReadFileForTest = read

func read(root p9.File, names ...string) (string, error) {
	_, f, err := root.Walk(names)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, _, err := f.Open(p9.ReadOnly); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := f.ReadAt(buf, 0)
	return string(buf[:n]), err
}
