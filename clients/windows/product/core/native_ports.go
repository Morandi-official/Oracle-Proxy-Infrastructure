// SPDX-License-Identifier: GPL-3.0-or-later
package main

func validNativePorts(ports []uint16) bool {
	if len(ports) == 1 {
		return ports[0] != 0 // CI may use one ephemeral loopback endpoint.
	}
	if len(ports) < 2 || len(ports) > 3 {
		return false
	}
	for i, port := range ports {
		if port != 443 && port != 8443 && port != 51820 {
			return false
		}
		for _, prior := range ports[:i] {
			if prior == port {
				return false
			}
		}
	}
	return true
}
