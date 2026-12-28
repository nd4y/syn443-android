// SPDX-License-Identifier: GPL-3.0-or-later
package bridge

import (
	"fmt"

	netbird "io.syn443/engine-netbird"
)

const (
	engineAPI        = 7
	orchestratorABI  = 1
	proxyAdapterABI  = 1
	engineLockSHA256 = "786dd2e35d4c8e14c4fa3557011dd86a34c93dfc3382fccbbea046891ec47746"
)

// EngineCompatibility identifies the build's compatibility row for the host.
// Artifact integrity and the linked modules are verified separately.
func EngineCompatibility() string {
	return fmt.Sprintf("syn443/%d/%d/%d/%d/%s", engineAPI, orchestratorABI, proxyAdapterABI, netbird.AdapterABI, engineLockSHA256)
}
