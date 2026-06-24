// Teleport
// Copyright (C) 2026 Gravitational, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package discovery

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	discoveryconfigv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/discoveryconfig/v1"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/api/types/discoveryconfig"
)

// summaryResultKind classifies what the "Result:" line of a summary block
// reports. It is derived once, during finalization, from the config status and
// the resource-level counts, so rendering is a simple switch.
type summaryResultKind int

const (
	// resultNotReporting means no Discovery Service has reported status yet.
	resultNotReporting summaryResultKind = iota
	// resultCounts means resource discovery counts are available.
	resultCounts
	// resultError means the discovery config reported an error.
	resultError
	// resultUnsupported means this resource type does not report detailed counts.
	resultUnsupported
	// resultNoResourceStatus means status was reported, but not for this resource.
	resultNoResourceStatus
)

// summaryResult is the resolved "Result:" line for a summary block.
type summaryResult struct {
	Kind     summaryResultKind
	Found    uint64
	Enrolled uint64
	Failed   uint64
	Message  string
}

// configStatusSummary is the user-facing interpretation of a discovery config's
// raw status. It keeps status-state decisions separate from resource-count
// decisions.
type configStatusSummary struct {
	reported     bool
	label        string
	lastRun      *time.Time
	errorMessage string
	isError      bool
}

// summaryBlock is a single rendered block of the text summary output: one
// cloud/resource-type/integration grouping for a discovery config.
type summaryBlock struct {
	Name           string
	DiscoveryGroup string
	Cloud          string
	ResourceType   string
	Integration    string
	Regions        []string
	Subscriptions  []string
	ResourceGroups []string
	MatchTags      []string
	Status         string
	LastRun        *time.Time
	Result         summaryResult
}

// summaryBlockBuilder carries the build-only state needed to turn matcher
// scopes and discovery status into a render-ready summaryBlock.
type summaryBlockBuilder struct {
	block          summaryBlock
	configStatus   configStatusSummary
	supportsCounts bool
	counts         *discoveryconfigv1.ResourcesDiscoveredSummary
}

type summaryBlockKey struct {
	name         string
	cloud        string
	resourceType string
	integration  string
}

type summaryMatcherScope struct {
	integration    string
	resourceTypes  []string
	regions        []string
	subscriptions  []string
	resourceGroups []string
	tags           types.Labels
}

func buildSummaryBlocks(configs []*discoveryconfig.DiscoveryConfig, cloudProviders cloudProviderConfig, integrationFilter string) []summaryBlock {
	rows := make(map[summaryBlockKey]*summaryBlockBuilder)
	for _, dc := range configs {
		if cloudProviders.aws {
			addAWSBlocks(rows, dc, integrationFilter)
		}
		if cloudProviders.azure {
			addAzureBlocks(rows, dc, integrationFilter)
		}
	}

	out := make([]summaryBlock, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.build())
	}

	slices.SortFunc(out, func(a, b summaryBlock) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Cloud, b.Cloud); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ResourceType, b.ResourceType); c != 0 {
			return c
		}
		return cmp.Compare(a.Integration, b.Integration)
	})
	return out
}

func addAWSBlocks(rows map[summaryBlockKey]*summaryBlockBuilder, dc *discoveryconfig.DiscoveryConfig, integrationFilter string) {
	addCloudBlocks(rows, dc, dc.Spec.AWS, cloudAWS, integrationFilter, describeAWSResource,
		func(matcher types.AWSMatcher) summaryMatcherScope {
			return summaryMatcherScope{
				integration:   matcher.Integration,
				resourceTypes: matcher.Types,
				regions:       matcher.Regions,
				tags:          matcher.Tags,
			}
		})
}

func addAzureBlocks(rows map[summaryBlockKey]*summaryBlockBuilder, dc *discoveryconfig.DiscoveryConfig, integrationFilter string) {
	addCloudBlocks(rows, dc, dc.Spec.Azure, cloudAzure, integrationFilter, describeAzureResource,
		func(matcher types.AzureMatcher) summaryMatcherScope {
			return summaryMatcherScope{
				integration:    matcher.Integration,
				resourceTypes:  matcher.Types,
				regions:        matcher.Regions,
				subscriptions:  matcher.Subscriptions,
				resourceGroups: matcher.ResourceGroups,
				tags:           matcher.ResourceTags,
			}
		})
}

func addCloudBlocks[M any](
	rows map[summaryBlockKey]*summaryBlockBuilder,
	dc *discoveryconfig.DiscoveryConfig,
	matchers []M,
	cloud string,
	integrationFilter string,
	describe func(string) resourceDescriptor,
	scope func(M) summaryMatcherScope,
) {
	for _, matcher := range matchers {
		matcherScope := scope(matcher)
		if !matchesIntegration(matcherScope.integration, integrationFilter) {
			continue
		}

		for _, matcherType := range matcherScope.resourceTypes {
			desc := describe(matcherType)
			counts := desc.lookupCounts(dc.Status.IntegrationDiscoveredResources[matcherScope.integration])
			row := ensureBlock(rows, dc, cloud, desc.displayName, matcherScope.integration, desc.supportsCounts, counts)
			addBlockScope(&row.block, matcherScope.regions, matcherScope.subscriptions, matcherScope.resourceGroups, matcherScope.tags)
		}
	}
}

// ensureBlock returns the block for the given grouping, creating it on first
// sight. Status and resource counts are resolved once, at creation, and are
// identical for every matcher that maps to the same block; later matchers only
// contribute scope (regions, tags, etc.) via addBlockScope.
func ensureBlock(rows map[summaryBlockKey]*summaryBlockBuilder, dc *discoveryconfig.DiscoveryConfig, cloud, resourceType, integration string, supportsCounts bool, counts *discoveryconfigv1.ResourcesDiscoveredSummary) *summaryBlockBuilder {
	key := summaryBlockKey{
		name:         dc.GetName(),
		cloud:        cloud,
		resourceType: resourceType,
		integration:  integration,
	}
	if row := rows[key]; row != nil {
		return row
	}

	configStatus := summarizeConfigStatus(dc.Status)
	row := &summaryBlockBuilder{
		block: summaryBlock{
			Name:           dc.GetName(),
			DiscoveryGroup: dc.Spec.DiscoveryGroup,
			Cloud:          cloud,
			ResourceType:   resourceType,
			Integration:    integration,
			Status:         configStatus.label,
			LastRun:        configStatus.lastRun,
		},
		configStatus:   configStatus,
		supportsCounts: supportsCounts,
		counts:         counts,
	}
	rows[key] = row
	return row
}

func summarizeConfigStatus(status discoveryconfig.Status) configStatusSummary {
	out := configStatusSummary{
		reported: hasConfigStatus(status),
		label:    "not reporting yet",
	}
	if !status.LastSyncTime.IsZero() {
		out.lastRun = new(status.LastSyncTime)
	}
	if status.ErrorMessage != nil {
		out.errorMessage = *status.ErrorMessage
		out.isError = true
	}

	if !out.reported {
		return out
	}
	if out.isError {
		out.label = "error"
		return out
	}

	switch status.State {
	case discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_ERROR.String():
		out.label = "error"
		out.isError = true
	case discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_SYNCING.String():
		out.label = "syncing"
	case discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_RUNNING.String():
		out.label = "healthy"
	default:
		out.label = "reported"
	}
	return out
}

func hasConfigStatus(status discoveryconfig.Status) bool {
	return (status.State != "" &&
		status.State != discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_UNSPECIFIED.String()) ||
		status.ErrorMessage != nil ||
		!status.LastSyncTime.IsZero() ||
		len(status.IntegrationDiscoveredResources) > 0 ||
		len(status.ServerStatus) > 0
}

func addBlockScope(row *summaryBlock, regions, subscriptions, resourceGroups []string, tags types.Labels) {
	row.Regions = appendUnique(row.Regions, regions...)
	row.Subscriptions = appendUnique(row.Subscriptions, subscriptions...)
	row.ResourceGroups = appendUnique(row.ResourceGroups, resourceGroups...)
	row.MatchTags = appendUnique(row.MatchTags, formatMatchTags(tags))
}

func (b *summaryBlockBuilder) build() summaryBlock {
	block := b.block
	slices.Sort(block.Regions)
	slices.Sort(block.Subscriptions)
	slices.Sort(block.ResourceGroups)
	slices.Sort(block.MatchTags)

	result, lastRun := resolveSummaryResult(b.configStatus, b.supportsCounts, b.counts)
	block.Result = result
	if lastRun != nil {
		block.LastRun = lastRun
	}
	return block
}

func resolveSummaryResult(configStatus configStatusSummary, supportsCounts bool, counts *discoveryconfigv1.ResourcesDiscoveredSummary) (summaryResult, *time.Time) {
	switch {
	case configStatus.isError:
		return summaryResult{Kind: resultError, Message: configStatus.errorMessage}, nil
	case !configStatus.reported && counts == nil:
		return summaryResult{Kind: resultNotReporting}, nil
	case !supportsCounts:
		return summaryResult{Kind: resultUnsupported}, nil
	case counts == nil:
		return summaryResult{Kind: resultNoResourceStatus}, nil
	default:
		return summaryResult{
			Kind:     resultCounts,
			Found:    counts.GetFound(),
			Enrolled: counts.GetEnrolled(),
			Failed:   counts.GetFailed(),
		}, resourceSummarySyncTime(counts)
	}
}

func resourceSummarySyncTime(counts *discoveryconfigv1.ResourcesDiscoveredSummary) *time.Time {
	switch {
	case counts.GetSyncEnd() != nil:
		return new(counts.GetSyncEnd().AsTime())
	case counts.GetSyncStart() != nil:
		return new(counts.GetSyncStart().AsTime())
	default:
		return nil
	}
}

func formatMatchTags(labels types.Labels) string {
	if matchAllLabels(labels) {
		return "all"
	}

	parts := make([]string, 0, len(labels))
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		parts = append(parts, formatMatchTag(key, labels[key]))
	}
	return strings.Join(parts, ", ")
}

func matchAllLabels(labels types.Labels) bool {
	if len(labels) == 0 {
		return true
	}
	values, ok := labels[types.Wildcard]
	return ok && len(labels) == 1 && slices.Equal([]string(values), []string{types.Wildcard})
}

func formatMatchTag(key string, values []string) string {
	values = slices.Clone(values)
	slices.Sort(values)

	switch len(values) {
	case 0:
		return key
	case 1:
		return key + "=" + values[0]
	default:
		return key + " in (" + strings.Join(values, ", ") + ")"
	}
}
