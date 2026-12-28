// SPDX-License-Identifier: GPL-3.0-or-later
//go:build unix

package netbird

import (
	"os"
	"syscall"
)

const registrationFileSupported = true

func identityFileOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && stat.Nlink == 1 && uint64(stat.Uid) == uint64(os.Geteuid())
}
