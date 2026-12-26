// Adapted from github.com/glayben/go-firewall (MIT); see ../drivers/LICENSE.
//
// Package rules defines the firewall rule model and the execution plan that
// drivers apply. A Plan is an execution plan, not a declarative firewall spec.
package rules

// Direction selects the builtin chain for iptables/nftables/firewalld/UFW and
// the netsh direction for Windows; pf ignores it because its rules are fixed.
type Direction int

const (
	Inbound Direction = iota
	Outbound
	Forward
)

// Family selects IPv4 or IPv6 for iptables, nftables, firewalld and UFW.
// pf is IPv4-only and Windows has no family field.
type Family int

const (
	IPv4 Family = iota
	IPv6
	FamilyAny
)

// Table selects filter/NAT tables for iptables, nftables, firewalld and UFW.
// pf and Windows ignore it.
type Table int

const (
	Filter Table = iota
	NAT
	NATPostrouting
)

// Action is used by every rule-emitting driver; pf uses fixed anchor rules.
type Action int

const (
	Allow Action = iota
	Deny
	Reject
	Return
	DNAT
	Masquerade
	Log
)

// Protocol is used by iptables, nftables, firewalld, UFW and Windows.
// pf encodes protocols in its fixed rules.
type Protocol string

const (
	ProtocolTCP  Protocol = "tcp"
	ProtocolUDP  Protocol = "udp"
	ProtocolICMP Protocol = "icmp"
	ProtocolAny  Protocol = ""
)

type Rule struct {
	ID           string    // retained from go-firewall; not used by current drivers
	Comment      string    // iptables/nftables/firewalld: LOG prefix; windows helpers: description
	Direction    Direction // iptables/nftables/firewalld/ufw/windows: builtin chain; pf ignores
	Action       Action    // all rule-emitting drivers; pf uses fixed anchor rules
	Protocol     Protocol  // iptables/nftables/firewalld/ufw/windows; pf fixed rules ignore
	Port         int       // iptables/nftables/firewalld/ufw/windows; DestPort wins when set
	SourceIP     string    // iptables/nftables/firewalld/ufw/windows; pf ignores
	DestIP       string    // iptables/nftables/firewalld/ufw/windows; pf ignores
	Interface    string    // inbound: iptables/nftables/firewalld/ufw; windows/pf ignore
	Enabled      bool      // iptables/nftables/firewalld skip disabled rules; pf/windows ignore
	Family       Family    // iptables/nftables/firewalld/ufw; pf is IPv4-only; windows ignores
	Table        Table     // iptables/nftables/firewalld/ufw; pf/windows ignore
	Chain        string    // iptables/nftables/firewalld/ufw target chain; pf/windows ignore
	OutInterface string    // iptables/nftables/firewalld/ufw; pf uses Plan.DefaultDevice; windows ignores
	DestSet      string    // iptables/firewalld expand; nftables @set; pf uses Set; windows ignores
	DestPort     int       // iptables/nftables/firewalld/ufw/windows; pf ignores
	ToAddress    string    // iptables/nftables/firewalld/ufw DNAT target; pf/windows ignore
}

type Chain struct {
	Family   Family // iptables/firewalld/ufw; nftables merges by Table+Name; pf/windows ignore
	Table    Table  // iptables/nftables/firewalld/ufw; pf/windows ignore
	Name     string // regular chain: iptables/nftables/firewalld/ufw; base chain: nftables; pf/windows ignore
	Hook     string // nftables base chain; iptables/firewalld mark builtin and skip creation
	Type     string // nftables base chain type; other drivers ignore
	Priority int    // nftables base chain priority; other drivers ignore
}

type Jump struct {
	Family Family // iptables/firewalld/ufw; nftables uses Table; pf/windows ignore
	Table  Table  // iptables/nftables/firewalld/ufw; pf/windows ignore
	From   string // iptables/firewalld normalized to builtin; nftables source chain; pf/windows ignore
	To     string // iptables/firewalld -j target; nftables jump target; pf/windows ignore
}

type Set struct {
	Family   Family   // nftables set type; iptables/firewalld expand; pf/windows ignore
	Name     string   // iptables/firewalld lookup; nftables set name; pf table name
	Elements []string // iptables/firewalld expand; nftables/pf elements; windows ignores
}

type Plan struct {
	DefaultDevice string  // pf only; Linux drivers use Rule.OutInterface; windows ignores
	Chains        []Chain // iptables/nftables/firewalld/ufw; pf/windows ignore
	Jumps         []Jump  // iptables/nftables/firewalld/ufw; pf/windows ignore
	Sets          []Set   // iptables/firewalld expand; nftables named sets; pf tables; windows ignores
	Rules         []Rule  // iptables/nftables/firewalld/ufw; pf fixed rules; windows unsupported
}
