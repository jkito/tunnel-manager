// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// ufw delegates every plan/rule operation to the iptables driver.
package drivers

type ufwDriver struct {
	Driver
}

func newUFW(r Runner) Driver {
	// UFW cannot express DNAT or MASQUERADE, so the VPN policy uses iptables directly.
	return &ufwDriver{Driver: newIPTables(r)}
}

func (d *ufwDriver) Name() string { return "ufw" }

func (d *ufwDriver) IsAvailable() bool {
	return hasBinary("ufw") && d.Driver.IsAvailable()
}
