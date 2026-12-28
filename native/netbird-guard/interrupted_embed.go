// SPDX-License-Identifier: GPL-3.0-or-later
// This source is only present in the scratch test image.
package embed

func (c *Client) HostedNoSetupMaterial() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.setupKey == "" && c.beforeSetupRequest == nil && c.jwtToken == ""
}
