//go:build !darwin

package privatetmp

func create() (Dirs, error) { return CreateSingle() }
