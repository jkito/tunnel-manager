// Adapted from github.com/glayben/go-firewall (MIT); see LICENSE.
//
// nftables uses Rule, Chain (including Hook/Type/Priority), Jump and Set;
// it ignores Chain.Family (chains merge by Table+Name) and Plan.DefaultDevice.
package drivers

import (
	"context"
	"fmt"
	"strings"

	"0xacab.org/leap/tunnel-manager/pkg/firewall/rules"
)

type nftablesDriver struct {
	baseDriver
	runner Runner
}

func newNFTables(r Runner) Driver {
	if r == nil {
		r = ExecRunner{}
	}
	return &nftablesDriver{runner: r}
}

func (d *nftablesDriver) Name() string { return "nftables" }

func (d *nftablesDriver) IsAvailable() bool { return hasBinary("nft") }

func (d *nftablesDriver) Apply(ctx context.Context, plan rules.Plan) error {
	script, err := renderNFT(plan)
	if err != nil {
		return err
	}
	if err := d.Stop(ctx); err != nil {
		return err
	}
	return d.runner.Run(ctx, Command{Name: "nft", Args: []string{"-f", "-"}, Stdin: []byte(script)})
}

func (d *nftablesDriver) Stop(ctx context.Context) error {
	for _, args := range [][]string{
		{"delete", "table", "inet", "bitmask"},
		{"delete", "table", "ip", "bitmask_nat"},
	} {
		err := d.runner.Run(ctx, Command{Name: "nft", Args: args})
		if err != nil && ExitCode(err) != 1 {
			return err
		}
	}
	return nil
}

func (d *nftablesDriver) Status(ctx context.Context) (bool, error) {
	_, err := d.runner.Output(ctx, Command{Name: "nft", Args: []string{"list", "table", "inet", "bitmask"}})
	if err == nil {
		return true, nil
	}
	if ExitCode(err) == 1 {
		return false, nil
	}
	return false, err
}

func (d *nftablesDriver) Enable() error  { return nil }
func (d *nftablesDriver) Disable() error { return d.Stop(context.Background()) }

func (d *nftablesDriver) AllowPort(port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Allow, Protocol: protocol, Port: port, Comment: comment, Family: rules.IPv4})
}

func (d *nftablesDriver) DenyPort(port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Deny, Protocol: protocol, Port: port, Comment: comment, Family: rules.IPv4})
}

func (d *nftablesDriver) AllowSource(ip string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Allow, SourceIP: ip, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *nftablesDriver) DenySource(ip string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Inbound, Action: rules.Deny, SourceIP: ip, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *nftablesDriver) AllowForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Forward, Action: rules.Allow, SourceIP: source, DestIP: dest, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *nftablesDriver) DenyForward(source, dest string, port int, protocol rules.Protocol, comment string) error {
	return applyRule(d, rules.Rule{Direction: rules.Forward, Action: rules.Deny, SourceIP: source, DestIP: dest, Port: port, Protocol: protocol, Comment: comment, Family: rules.IPv4})
}

func (d *nftablesDriver) AddRule(rule rules.Rule) error { return applyRule(d, rule) }

func (d *nftablesDriver) Reset() error { return d.Stop(context.Background()) }

type nftChain struct {
	name     string
	hook     string
	typ      string
	priority int
	rules    []string
	jumps    []string
}

type nftTable struct {
	family     string
	name       string
	chains     map[string]*nftChain
	order      []string
	sets       []rules.Set
	setSeen    map[string]bool
	referenced map[string]bool
}

func (t *nftTable) chain(name string) *nftChain {
	if chain, ok := t.chains[name]; ok {
		return chain
	}
	chain := &nftChain{name: name}
	t.chains[name] = chain
	t.order = append(t.order, name)
	return chain
}

func renderNFT(plan rules.Plan) (string, error) {
	tables := map[string]*nftTable{}
	var tableOrder []*nftTable

	getTable := func(family, name string) *nftTable {
		key := family + " " + name
		if table, ok := tables[key]; ok {
			return table
		}
		table := &nftTable{
			family:     family,
			name:       name,
			chains:     map[string]*nftChain{},
			setSeen:    map[string]bool{},
			referenced: map[string]bool{},
		}
		tables[key] = table
		tableOrder = append(tableOrder, table)
		return table
	}

	for _, chain := range plan.Chains {
		family, tableName := nftTableFor(chain.Table)
		table := getTable(family, tableName)
		c := table.chain(chain.Name)
		if chain.Hook != "" {
			c.hook = chain.Hook
			c.typ = chain.Type
			c.priority = chain.Priority
		}
	}

	for _, jump := range plan.Jumps {
		family, tableName := nftTableFor(jump.Table)
		table := getTable(family, tableName)
		table.chain(jump.From).jumps = append(table.chain(jump.From).jumps, "jump "+jump.To)
		table.chain(jump.To)
	}

	for _, rule := range plan.Rules {
		if !rule.Enabled {
			continue
		}
		family, tableName := nftTableFor(rule.Table)
		table := getTable(family, tableName)
		chain := rule.Chain
		if chain == "" {
			chain = builtinChain(rule.Direction)
		}
		expr, err := nftRuleExpr(rule, table.family)
		if err != nil {
			return "", err
		}
		table.chain(chain).rules = append(table.chain(chain).rules, expr)
		if rule.DestSet != "" {
			table.referenced[rule.DestSet] = true
		}
	}

	for _, set := range plan.Sets {
		rendered := false
		for _, table := range tableOrder {
			if table.referenced[set.Name] && !table.setSeen[set.Name] {
				table.sets = append(table.sets, set)
				table.setSeen[set.Name] = true
				rendered = true
			}
		}
		if !rendered {
			table := getTable("inet", "bitmask")
			if !table.setSeen[set.Name] {
				table.sets = append(table.sets, set)
				table.setSeen[set.Name] = true
			}
		}
	}

	var b strings.Builder
	for _, table := range tableOrder {
		fmt.Fprintf(&b, "table %s %s {\n", table.family, table.name)
		for _, set := range table.sets {
			renderNFTSet(&b, set)
		}
		for _, name := range table.order {
			renderNFTChain(&b, table.chains[name])
		}
		b.WriteString("}\n")
	}
	return b.String(), nil
}

func nftTableFor(table rules.Table) (family, name string) {
	if table == rules.NAT || table == rules.NATPostrouting {
		return "ip", "bitmask_nat"
	}
	return "inet", "bitmask"
}

func renderNFTSet(b *strings.Builder, set rules.Set) {
	fmt.Fprintf(b, "    set %s {\n", set.Name)
	fmt.Fprintf(b, "        type %s\n", nftSetType(set.Family))
	if len(set.Elements) > 0 {
		fmt.Fprintf(b, "        elements = { %s }\n", strings.Join(set.Elements, ", "))
	}
	b.WriteString("    }\n")
}

func nftSetType(family rules.Family) string {
	if family == rules.IPv6 {
		return "ipv6_addr"
	}
	return "ipv4_addr"
}

func renderNFTChain(b *strings.Builder, chain *nftChain) {
	fmt.Fprintf(b, "    chain %s {\n", chain.name)
	if chain.hook != "" {
		fmt.Fprintf(b, "        type %s hook %s priority %d; policy accept;\n", chain.typ, chain.hook, chain.priority)
	}
	for _, rule := range chain.rules {
		fmt.Fprintf(b, "        %s\n", rule)
	}
	for _, jump := range chain.jumps {
		fmt.Fprintf(b, "        %s\n", jump)
	}
	b.WriteString("    }\n")
}

func nftRuleExpr(rule rules.Rule, tableFamily string) (string, error) {
	var parts []string
	if tableFamily == "inet" {
		// The inet table holds both families, so unqualified rules would match both.
		switch rule.Family {
		case rules.IPv4:
			parts = append(parts, "meta nfproto ipv4")
		case rules.IPv6:
			parts = append(parts, "meta nfproto ipv6")
		}
	}
	if rule.OutInterface != "" {
		parts = append(parts, fmt.Sprintf("oifname %q", rule.OutInterface))
	}
	if rule.Interface != "" {
		parts = append(parts, fmt.Sprintf("iifname %q", rule.Interface))
	}
	if rule.SourceIP != "" {
		parts = append(parts, nftAddress("saddr", rule.Family, rule.SourceIP))
	}
	if rule.DestSet != "" {
		parts = append(parts, nftAddressSet("daddr", rule.Family, rule.DestSet))
	}
	if rule.DestIP != "" {
		parts = append(parts, nftAddress("daddr", rule.Family, rule.DestIP))
	}

	port := rule.DestPort
	if port == 0 {
		port = rule.Port
	}

	protocol := nftProtocol(rule.Protocol, rule.Family, port)
	if protocol != "" {
		parts = append(parts, protocol)
	}

	if port > 0 && (rule.Protocol == rules.ProtocolTCP || rule.Protocol == rules.ProtocolUDP) {
		parts = append(parts, fmt.Sprintf("dport %d", port))
	}

	action, err := nftAction(rule)
	if err != nil {
		return "", err
	}
	parts = append(parts, action)
	return strings.Join(parts, " "), nil
}

func nftAddress(kind string, family rules.Family, value string) string {
	if family == rules.IPv6 {
		return "ip6 " + kind + " " + value
	}
	return "ip " + kind + " " + value
}

func nftAddressSet(kind string, family rules.Family, name string) string {
	if family == rules.IPv6 {
		return "ip6 " + kind + " @" + name
	}
	return "ip " + kind + " @" + name
}

func nftProtocol(protocol rules.Protocol, family rules.Family, port int) string {
	switch protocol {
	case rules.ProtocolTCP:
		if port > 0 {
			return "tcp"
		}
		return "meta l4proto tcp"
	case rules.ProtocolUDP:
		if port > 0 {
			return "udp"
		}
		return "meta l4proto udp"
	case rules.ProtocolICMP:
		if family == rules.IPv6 {
			return "meta l4proto ipv6-icmp"
		}
		return "meta l4proto icmp"
	default:
		return ""
	}
}

func nftAction(rule rules.Rule) (string, error) {
	switch rule.Action {
	case rules.Allow:
		return "accept", nil
	case rules.Deny:
		return "drop", nil
	case rules.Reject:
		return "reject", nil
	case rules.Return:
		return "return", nil
	case rules.DNAT:
		if rule.ToAddress == "" {
			return "", fmt.Errorf("firewall: DNAT rule without target")
		}
		return "dnat to " + rule.ToAddress, nil
	case rules.Masquerade:
		return "masquerade", nil
	case rules.Log:
		prefix := rule.Comment
		if prefix == "" {
			prefix = "bitmask denied: "
		}
		return fmt.Sprintf("log prefix %q", prefix), nil
	default:
		return "", fmt.Errorf("firewall: unknown action %d", rule.Action)
	}
}
