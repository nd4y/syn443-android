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
	engineLockSHA256 = "92cd5fd6ef0936c371a520f4514b57acca705cbf4ccf6cdc9331375b95ba9438"
)

// EngineCompatibility identifies the build's compatibility row for the host.
// Artifact integrity and the linked modules are verified separately.
func EngineCompatibility() string {
	return fmt.Sprintf("syn443/%d/%d/%d/%d/%s", engineAPI, orchestratorABI, proxyAdapterABI, netbird.AdapterABI, engineLockSHA256)
}
