/*
 * Teleport
 * Copyright (C) 2026  Gravitational, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package common

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"

	"github.com/gravitational/trace"

	"github.com/gravitational/teleport"
	apidefaults "github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	apievents "github.com/gravitational/teleport/api/types/events"
	"github.com/gravitational/teleport/lib/events"
	"github.com/gravitational/teleport/lib/tlsca"
)

const (
	targetHostPolicyAllow = "allowed_hosts"
	targetHostPolicyDeny  = "denied_hosts"
)

// TargetHostResolver resolves hostnames to IP addresses.
type TargetHostResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// TargetHostPolicy restricts application target dials to allowed or denied IP
// prefixes.
type TargetHostPolicy struct {
	AllowedPrefixes []netip.Prefix
	DeniedPrefixes  []netip.Prefix

	// Resolver is optional and exists for tests.
	Resolver TargetHostResolver
}

// Enabled returns true when the policy has any restrictions.
func (p TargetHostPolicy) Enabled() bool {
	return len(p.AllowedPrefixes) != 0 || len(p.DeniedPrefixes) != 0
}

// Check validates the target host policy.
func (p TargetHostPolicy) Check() error {
	if len(p.AllowedPrefixes) != 0 && len(p.DeniedPrefixes) != 0 {
		return trace.BadParameter("allowed target host prefixes and denied target host prefixes are mutually exclusive")
	}
	return nil
}

func (p TargetHostPolicy) resolver() TargetHostResolver {
	if p.Resolver != nil {
		return p.Resolver
	}
	return net.DefaultResolver
}

// TargetHostAuditContext contains audit metadata for denied target dials.
type TargetHostAuditContext struct {
	Emitter  apievents.Emitter
	Logger   *slog.Logger
	ServerID string
	Identity *tlsca.Identity
	App      types.Application
}

type targetHostDenial struct {
	Host          string
	Port          string
	ResolvedIPs   []netip.Addr
	Policy        string
	BlockedIP     netip.Addr
	BlockedPrefix netip.Prefix
}

// DialContext dials an application target after applying the target host
// policy to the concrete destination IP.
func (p TargetHostPolicy) DialContext(ctx context.Context, network, address string, audit TargetHostAuditContext) (net.Conn, error) {
	if err := p.Check(); err != nil {
		return nil, trace.Wrap(err)
	}

	dialer := net.Dialer{Timeout: apidefaults.DefaultIOTimeout}
	if !p.Enabled() {
		return dialer.DialContext(ctx, network, address)
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	addrs, err := p.resolve(ctx, network, host)
	if err != nil {
		return nil, trace.Wrap(err)
	}

	var allowed []netip.Addr
	var denials []targetHostDenial
	for _, addr := range addrs {
		allowedAddr, denial := p.evaluate(host, port, addrs, addr)
		if denial != nil {
			denials = append(denials, *denial)
			continue
		}
		if allowedAddr {
			allowed = append(allowed, addr)
		}
	}
	if len(allowed) == 0 {
		switch {
		case len(denials) != 0:
			p.emitDenied(ctx, audit, denials[0])
		case len(p.AllowedPrefixes) != 0:
			denial := targetHostDenial{
				Host:        host,
				Port:        port,
				ResolvedIPs: addrs,
				Policy:      targetHostPolicyAllow,
			}
			if len(addrs) != 0 {
				denial.BlockedIP = addrs[0]
			}
			p.emitDenied(ctx, audit, denial)
		}
		return nil, deniedTargetHostError(host)
	}

	var errs []error
	for _, addr := range allowed {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, trace.NewAggregate(errs...)
}

func (p TargetHostPolicy) resolve(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}

	lookupNetwork := "ip"
	switch network {
	case "tcp4", "udp4", "ip4":
		lookupNetwork = "ip4"
	case "tcp6", "udp6", "ip6":
		lookupNetwork = "ip6"
	}
	addrs, err := p.resolver().LookupNetIP(ctx, lookupNetwork, host)
	if err != nil {
		return nil, trace.Wrap(err)
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, nil
}

func (p TargetHostPolicy) evaluate(host, port string, resolvedIPs []netip.Addr, addr netip.Addr) (bool, *targetHostDenial) {
	if prefix, ok := prefixContaining(p.DeniedPrefixes, addr); ok {
		return false, &targetHostDenial{
			Host:          host,
			Port:          port,
			ResolvedIPs:   resolvedIPs,
			Policy:        targetHostPolicyDeny,
			BlockedIP:     addr,
			BlockedPrefix: prefix,
		}
	}

	if len(p.AllowedPrefixes) == 0 {
		return true, nil
	}
	if _, ok := prefixContaining(p.AllowedPrefixes, addr); ok {
		return true, nil
	}
	return false, nil
}

func prefixContaining(prefixes []netip.Prefix, addr netip.Addr) (netip.Prefix, bool) {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

func deniedTargetHostError(host string) error {
	return trace.AccessDenied("application target host %q is not permitted by app_service target host policy", host)
}

func (p TargetHostPolicy) emitDenied(ctx context.Context, audit TargetHostAuditContext, denial targetHostDenial) {
	if audit.Emitter == nil || audit.App == nil || audit.Identity == nil {
		return
	}

	event := &apievents.AppSessionTargetDialDenied{
		Metadata: apievents.Metadata{
			Type:        events.AppSessionTargetDialDeniedEvent,
			Code:        events.AppSessionTargetDialDeniedCode,
			ClusterName: audit.Identity.RouteToApp.ClusterName,
		},
		UserMetadata:    audit.Identity.GetUserMetadata(),
		SessionMetadata: targetHostSessionMetadata(audit.Identity),
		ServerMetadata: apievents.ServerMetadata{
			ServerVersion:   teleport.Version,
			ServerID:        audit.ServerID,
			ServerNamespace: apidefaults.Namespace,
		},
		AppMetadata:   *MakeAppMetadata(audit.App),
		TargetHost:    denial.Host,
		TargetPort:    denial.Port,
		Policy:        denial.Policy,
		ResolvedIPs:   stringifyAddrs(denial.ResolvedIPs),
		BlockedIP:     stringifyAddr(denial.BlockedIP),
		BlockedPrefix: stringifyPrefix(denial.BlockedPrefix),
	}
	if targetPort, err := strconv.ParseUint(denial.Port, 10, 32); err == nil {
		event.AppTargetPort = uint32(targetPort)
	}

	if err := audit.Emitter.EmitAuditEvent(ctx, event); err != nil && audit.Logger != nil {
		audit.Logger.WarnContext(ctx, "Failed to emit app target dial denied audit event.", "error", err)
	}
}

func targetHostSessionMetadata(identity *tlsca.Identity) apievents.SessionMetadata {
	return apievents.SessionMetadata{
		SessionID:        identity.RouteToApp.SessionID,
		WithMFA:          identity.MFAVerified,
		PrivateKeyPolicy: string(identity.PrivateKeyPolicy),
	}
}

func stringifyAddrs(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, stringifyAddr(addr))
	}
	return out
}

func stringifyAddr(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func stringifyPrefix(prefix netip.Prefix) string {
	if !prefix.IsValid() {
		return ""
	}
	return prefix.String()
}
