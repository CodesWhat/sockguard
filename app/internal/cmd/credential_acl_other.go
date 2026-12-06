//go:build !darwin

package cmd

import "os"

func checkCredentialDirectoryACL(string) error { return nil }

func checkCredentialACL(*os.File) error { return nil }
