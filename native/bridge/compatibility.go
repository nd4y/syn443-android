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
	engineLockSHA256 = "1295490895e46003a500c8b96ec6836ea970046d051a7545f75ee60fcf1a75a3"
)

// EngineCompatibility identifies the build's compatibility row for the host.
// Artifact integrity and the linked modules are verified separately.
func EngineCompatibility() string {
	return fmt.Sprintf("syn443/%d/%d/%d/%d/%s", engineAPI, orchestratorABI, proxyAdapterABI, netbird.AdapterABI, engineLockSHA256)
}
