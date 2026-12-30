// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !linux || !cgo

package bridge

// Never substitute an in-process delay for a kernel-enforced cutoff.
func armTrialProcessTimer(int64) bool { return false }
