//go:build !linux

package main

import (
	"context"
	"fmt"
)

func runGuard(context.Context, []string) error { return fmt.Errorf("guard: %w", errLinuxOnly) }
