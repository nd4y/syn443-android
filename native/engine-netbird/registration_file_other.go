// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !unix

package netbird

import "os"

// Keep legacy reads compatible, but never authorize a setup dispatch on a
// platform without the owner and hard-link checks used by Android and Linux.
const registrationFileSupported = false

func identityFileOwned(os.FileInfo) bool { return false }
