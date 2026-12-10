// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/obrdx/OProto/pkg/oproto"
)

// RouteAction defines how the local proxy handles a target destination.
type RouteAction uint8

const (
	// RouteProxy forwards traffic through the OProto tunnel (default).
	RouteProxy RouteAction = iota
	// RouteDirect dials the destination directly from the local host.
	RouteDirect
	// RouteBlock rejects traffic to the destination.
	RouteBlock
)

func (a RouteAction) String() string {
	switch a {
	case RouteDirect:
		return "direct"
	case RouteBlock:
		return "block"
	default:
		return "proxy"
	}
}

// RoutingConfig configures basic client-side destination routing.
type RoutingConfig struct {
	BypassPrivate bool     `json:"bypass_private,omitempty"`
	Direct        []string `json:"direct,omitempty"`
	Block         []string `json:"block,omitempty"`
}

// Router evaluates client-side block, direct, and private-bypass rules.
type Router struct {
	bypassPrivate bool
	blockPolicy   *oproto.TargetPolicy
	directPolicy  *oproto.TargetPolicy
}

// NewRouter compiles a client-side RoutingConfig using OProto's TargetRule parser.
// Both explicit host:port rules (e.g. "*.cn:*", "example.org:443") and portless
// shorthands (e.g. "*.cn", "192.168.0.0/16", "example.org") are accepted.
func NewRouter(cfg *RoutingConfig) (*Router, error) {
	if cfg == nil {
		return nil, nil
	}
	if !cfg.BypassPrivate && len(cfg.Direct) == 0 && len(cfg.Block) == 0 {
		return nil, nil
	}
	r := &Router{bypassPrivate: cfg.BypassPrivate}
	if len(cfg.Block) > 0 {
		rules, err := parseRoutingRules(cfg.Block)
		if err != nil {
			return nil, fmt.Errorf("invalid routing.block: %w", err)
		}
		r.blockPolicy = &oproto.TargetPolicy{
			Allow:        rules,
			AllowPrivate: true,
			AllowTCP:     true,
			AllowUDP:     true,
		}
	}
	if len(cfg.Direct) > 0 {
		rules, err := parseRoutingRules(cfg.Direct)
		if err != nil {
			return nil, fmt.Errorf("invalid routing.direct: %w", err)
		}
		r.directPolicy = &oproto.TargetPolicy{
			Allow:        rules,
			AllowPrivate: true,
			AllowTCP:     true,
			AllowUDP:     true,
		}
	}
	return r, nil
}

func parseRoutingRules(rawList []string) ([]oproto.TargetRule, error) {
	rules := make([]oproto.TargetRule, 0, len(rawList))
	for _, raw := range rawList {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		rule, err := oproto.ParseTargetRule(normalizeRuleWithDefaultPort(s))
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", raw, err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func normalizeRuleWithDefaultPort(s string) string {
	if s == "*" || strings.HasPrefix(s, "[") {
		return s
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		// CIDR: if there is no colon after the slash, append ":*".
		if strings.IndexByte(s[slash+1:], ':') < 0 {
			return s + ":*"
		}
		return s
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Is6() {
			return "[" + ip.String() + "]:*"
		}
		return ip.String() + ":*"
	}
	if !strings.Contains(s, ":") {
		return s + ":*"
	}
	return s
}

// Match decides whether target ("host:port") should be blocked, dialed directly,
// or tunneled via OProto. Priority: block > direct > bypass_private > proxy.
func (r *Router) Match(target string) RouteAction {
	if r == nil {
		return RouteProxy
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || portText == "" {
		return RouteProxy
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	canonical := net.JoinHostPort(host, portText)

	if r.blockPolicy != nil && r.blockPolicy.AllowRequest(canonical, false) {
		return RouteBlock
	}
	if r.directPolicy != nil && r.directPolicy.AllowRequest(canonical, false) {
		return RouteDirect
	}
	if r.bypassPrivate {
		ip, isIP := parseRouterIP(host)
		if isLocalOrPrivateHost(host, ip, isIP) {
			return RouteDirect
		}
	}
	return RouteProxy
}

func parseRouterIP(host string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix    = netip.MustParsePrefix("198.18.0.0/15")
	testNet1Prefix = netip.MustParsePrefix("192.0.2.0/24")
)

func isLocalOrPrivateHost(host string, ip netip.Addr, isIP bool) bool {
	if !isIP {
		return host == "localhost" ||
			strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".local") ||
			strings.HasSuffix(host, ".lan") ||
			strings.HasSuffix(host, ".internal")
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip) ||
		benchPrefix.Contains(ip) ||
		testNet1Prefix.Contains(ip)
}
