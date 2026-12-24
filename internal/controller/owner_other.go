//go:build !unix

package controller

func sameOwner(path, ref string) error { return nil }
