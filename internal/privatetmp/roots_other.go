//go:build !darwin

package privatetmp

import "os"

func create() (Dirs, error) {
	dir, err := os.MkdirTemp("", NamePrefix)
	if err != nil {
		return Dirs{}, err
	}
	return Dirs{Temp: dir}, nil
}
