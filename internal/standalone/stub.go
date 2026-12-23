//go:build !standalone

package standalone

import (
	"context"
	"errors"
)

func Tool(string) (string, error)                 { return "", nil }
func Rules() (string, error)                      { return "", nil }
func EnsureModel(string, string) (string, error)  { return "", nil }
func EnsureGrypeDB(context.Context, string) error { return nil }
func GrypeEnv() []string                          { return nil }
func Available() bool                             { return false }
func DatabaseBuilt() string                       { return "" }
func PoutineConfig() (string, error)              { return "", nil }
func UpdateGrypeDB(context.Context) error         { return errors.New("standalone build required") }
