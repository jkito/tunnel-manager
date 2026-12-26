// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
package drivers

import (
	"fmt"
	"runtime"
)

func All(r Runner) []Driver {
	if r == nil {
		r = ExecRunner{}
	}

	var list []Driver
	switch runtime.GOOS {
	case "linux":
		list = append(list, newIPTables(r), newNFTables(r), newFirewalld(r), newUFW(r))
	case "darwin":
		list = append(list, newPF(r))
	case "windows":
		list = append(list, newWindows(r))
	}
	return list
}

func Available(r Runner) []Driver {
	var available []Driver
	for _, driver := range All(r) {
		if driver.IsAvailable() {
			available = append(available, driver)
		}
	}
	return available
}

func Detect(r Runner) (Driver, error) {
	return selectDriver(Available(r))
}

func DetectOrder(r Runner, preference ...string) (Driver, error) {
	return selectDriver(Available(r), preference...)
}

func DriverByName(r Runner, name string) (Driver, error) {
	for _, driver := range All(r) {
		if driver.Name() == name {
			if !driver.IsAvailable() {
				return nil, fmt.Errorf("firewall driver %q is not available", name)
			}
			return driver, nil
		}
	}
	return nil, fmt.Errorf("unknown firewall driver %q", name)
}

func selectDriver(list []Driver, preference ...string) (Driver, error) {
	for _, name := range preference {
		for _, driver := range list {
			if driver.Name() == name {
				return driver, nil
			}
		}
	}
	if len(list) > 0 {
		return list[0], nil
	}
	return nil, ErrNoDriver
}

func NewIPTables(r Runner) Driver  { return newIPTables(r) }
func NewNFTables(r Runner) Driver  { return newNFTables(r) }
func NewPF(r Runner) Driver        { return newPF(r) }
func NewFirewalld(r Runner) Driver { return newFirewalld(r) }
func NewUFW(r Runner) Driver       { return newUFW(r) }
func NewWindows(r Runner) Driver   { return newWindows(r) }
