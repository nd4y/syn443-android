// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"fmt"

	netbird "io.syn443/engine-netbird"
)

const (
	engineAPI        = 3
	orchestratorABI  = 1
	proxyAdapterABI  = 1
	engineLockSHA256 = "d7bd31834f5cdf16b51eebf01ff6e27ad418d68ece458aea6c535c54b47eea0d"
)

// EngineCompatibility identifies the build's compatibility row for the host.
// Artifact integrity and the linked modules are verified separately.
func EngineCompatibility() string {
	return fmt.Sprintf("syn443/%d/%d/%d/%d/%s", engineAPI, orchestratorABI, proxyAdapterABI, netbird.AdapterABI, engineLockSHA256)
}
