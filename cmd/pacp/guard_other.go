//go:build !linux

package main

// pacp guard, on every system except Linux.

import (
	"context"
	"fmt"
)

// runGuard only says that it needs Linux.
func runGuard(context.Context, []string) error { return fmt.Errorf("guard: %w", errLinuxOnly) }
