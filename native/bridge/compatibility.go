// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"fmt"

	netbird "io.syn443/engine-netbird"
)

const (
	engineAPI        = 10
	orchestratorABI  = 1
	proxyAdapterABI  = 1
	engineLockSHA256 = "99bee0c8453936e13a8fe5e5a5908218ecb188840c2738c3113d0e943619e411"
)

// EngineCompatibility identifies the build's compatibility row for the host.
// Artifact integrity and the linked modules are verified separately.
func EngineCompatibility() string {
	return fmt.Sprintf("syn443/%d/%d/%d/%d/%s", engineAPI, orchestratorABI, proxyAdapterABI, netbird.AdapterABI, engineLockSHA256)
}
