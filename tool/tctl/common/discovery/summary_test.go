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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	discoveryconfigv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/discoveryconfig/v1"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/api/types/discoveryconfig"
	"github.com/gravitational/teleport/api/types/header"
)

func TestBuildDiscoveryTextSummariesFromConfigs(t *testing.T) {
	t.Parallel()

	lastRun := time.Date(2026, 1, 15, 11, 58, 0, 0, time.UTC)
	awsConfig, err := discoveryconfig.NewDiscoveryConfig(
		header.Metadata{Name: "aws-config"},
		discoveryconfig.Spec{
			DiscoveryGroup: "prod",
			AWS: []types.AWSMatcher{
				{
					Types:       []string{types.AWSMatcherEC2},
					Regions:     []string{"eu-west-1"},
					Integration: "aws-prod",
					Tags:        types.Labels{"env": {"prod"}},
					Params: &types.InstallerParams{
						EnrollMode: types.InstallParamEnrollMode_INSTALL_PARAM_ENROLL_MODE_SCRIPT,
					},
				},
				{
					Types:       []string{types.AWSMatcherEC2},
					Regions:     []string{"eu-west-2"},
					Integration: "aws-prod",
					Tags:        types.Labels{"env": {"staging"}},
					Params: &types.InstallerParams{
						EnrollMode: types.InstallParamEnrollMode_INSTALL_PARAM_ENROLL_MODE_SCRIPT,
					},
				},
			},
		},
	)
	require.NoError(t, err)
	awsConfig.Status = discoveryconfig.Status{
		State:        discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_RUNNING.String(),
		LastSyncTime: lastRun,
		IntegrationDiscoveredResources: map[string]*discoveryconfig.IntegrationDiscoveredSummary{
			"aws-prod": {
				IntegrationDiscoveredSummary: discoveryconfigv1.IntegrationDiscoveredSummary_builder{
					AwsEc2: discoveryResourcesSummary(10, 8, 2, lastRun),
				}.Build(),
			},
		},
	}

	azureConfig, err := discoveryconfig.NewDiscoveryConfig(
		header.Metadata{Name: "azure-config"},
		discoveryconfig.Spec{
			DiscoveryGroup: "prod",
			Azure: []types.AzureMatcher{
				{
					Types:          []string{types.AzureMatcherVM},
					Regions:        []string{"eastus"},
					Subscriptions:  []string{"sub-1"},
					ResourceGroups: []string{"rg-1"},
					ResourceTags:   types.Labels{types.Wildcard: {types.Wildcard}},
				},
			},
		},
	)
	require.NoError(t, err)

	blocks := buildSummaryBlocks(
		[]*discoveryconfig.DiscoveryConfig{awsConfig, azureConfig},
		cloudProviderConfig{aws: true, azure: true},
		"",
	)
	require.Len(t, blocks, 2)

	awsSummary := requireTextSummary(t, blocks, cloudAWS, "EC2", "aws-prod")
	require.Equal(t, "healthy", awsSummary.Status)
	require.Equal(t, resultCounts, awsSummary.Result.Kind)
	require.Equal(t, uint64(10), awsSummary.Result.Found)
	require.Equal(t, uint64(8), awsSummary.Result.Enrolled)
	require.Equal(t, uint64(2), awsSummary.Result.Failed)
	require.ElementsMatch(t, []string{"eu-west-1", "eu-west-2"}, awsSummary.Regions)
	require.ElementsMatch(t, []string{"env=prod", "env=staging"}, awsSummary.MatchTags)
	require.NotNil(t, awsSummary.LastRun)
	require.Equal(t, lastRun, *awsSummary.LastRun)

	azureSummary := requireTextSummary(t, blocks, cloudAzure, "VM", "")
	require.Equal(t, "not reporting yet", azureSummary.Status)
	require.Equal(t, resultNotReporting, azureSummary.Result.Kind)
	require.ElementsMatch(t, []string{"eastus"}, azureSummary.Regions)
	require.ElementsMatch(t, []string{"sub-1"}, azureSummary.Subscriptions)
	require.ElementsMatch(t, []string{"rg-1"}, azureSummary.ResourceGroups)
	require.ElementsMatch(t, []string{"all"}, azureSummary.MatchTags)
	require.Nil(t, azureSummary.LastRun)
}

func TestSummarizeConfigStatus(t *testing.T) {
	t.Parallel()

	lastRun := time.Date(2026, 1, 15, 11, 58, 0, 0, time.UTC)
	errorMessage := "AccessDenied: missing ec2:DescribeInstances permission"

	tests := []struct {
		name   string
		status discoveryconfig.Status
		want   configStatusSummary
	}{
		{
			name:   "empty status is not reporting",
			status: discoveryconfig.Status{},
			want: configStatusSummary{
				label: "not reporting yet",
			},
		},
		{
			name: "unspecified state is not reporting",
			status: discoveryconfig.Status{
				State: discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_UNSPECIFIED.String(),
			},
			want: configStatusSummary{
				label: "not reporting yet",
			},
		},
		{
			name: "last sync time reports status",
			status: discoveryconfig.Status{
				LastSyncTime: lastRun,
			},
			want: configStatusSummary{
				reported: true,
				label:    "reported",
				lastRun:  &lastRun,
			},
		},
		{
			name: "integration resources report status",
			status: discoveryconfig.Status{
				IntegrationDiscoveredResources: map[string]*discoveryconfig.IntegrationDiscoveredSummary{
					"aws-prod": nil,
				},
			},
			want: configStatusSummary{
				reported: true,
				label:    "reported",
			},
		},
		{
			name: "running state is healthy",
			status: discoveryconfig.Status{
				State: discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_RUNNING.String(),
			},
			want: configStatusSummary{
				reported: true,
				label:    "healthy",
			},
		},
		{
			name: "syncing state is syncing",
			status: discoveryconfig.Status{
				State: discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_SYNCING.String(),
			},
			want: configStatusSummary{
				reported: true,
				label:    "syncing",
			},
		},
		{
			name: "error state is error",
			status: discoveryconfig.Status{
				State: discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_ERROR.String(),
			},
			want: configStatusSummary{
				reported: true,
				label:    "error",
				isError:  true,
			},
		},
		{
			name: "error message is error",
			status: discoveryconfig.Status{
				State:        discoveryconfigv1.DiscoveryConfigState_DISCOVERY_CONFIG_STATE_RUNNING.String(),
				ErrorMessage: &errorMessage,
			},
			want: configStatusSummary{
				reported:     true,
				label:        "error",
				errorMessage: errorMessage,
				isError:      true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := summarizeConfigStatus(tt.status)
			require.Equal(t, tt.want.reported, got.reported)
			require.Equal(t, tt.want.label, got.label)
			require.Equal(t, tt.want.errorMessage, got.errorMessage)
			require.Equal(t, tt.want.isError, got.isError)
			if tt.want.lastRun == nil {
				require.Nil(t, got.lastRun)
				return
			}
			require.NotNil(t, got.lastRun)
			require.Equal(t, *tt.want.lastRun, *got.lastRun)
		})
	}
}

func TestResolveSummaryResult(t *testing.T) {
	t.Parallel()

	lastRun := time.Date(2026, 1, 15, 11, 58, 0, 0, time.UTC)
	errorMessage := "AccessDenied: missing ec2:DescribeInstances permission"

	tests := []struct {
		name        string
		status      configStatusSummary
		supports    bool
		counts      *discoveryconfigv1.ResourcesDiscoveredSummary
		want        summaryResult
		wantLastRun *time.Time
	}{
		{
			name: "error status wins",
			status: configStatusSummary{
				reported:     true,
				errorMessage: errorMessage,
				isError:      true,
			},
			supports: true,
			counts:   discoveryResourcesSummary(10, 8, 2, lastRun),
			want: summaryResult{
				Kind:    resultError,
				Message: errorMessage,
			},
		},
		{
			name:     "no reported status",
			supports: true,
			want: summaryResult{
				Kind: resultNotReporting,
			},
		},
		{
			name: "reported unsupported resource",
			status: configStatusSummary{
				reported: true,
			},
			want: summaryResult{
				Kind: resultUnsupported,
			},
		},
		{
			name: "reported supported resource without resource status",
			status: configStatusSummary{
				reported: true,
			},
			supports: true,
			want: summaryResult{
				Kind: resultNoResourceStatus,
			},
		},
		{
			name: "reported counts",
			status: configStatusSummary{
				reported: true,
			},
			supports: true,
			counts:   discoveryResourcesSummary(10, 8, 2, lastRun),
			want: summaryResult{
				Kind:     resultCounts,
				Found:    10,
				Enrolled: 8,
				Failed:   2,
			},
			wantLastRun: &lastRun,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, lastRun := resolveSummaryResult(tt.status, tt.supports, tt.counts)
			require.Equal(t, tt.want, got)
			if tt.wantLastRun == nil {
				require.Nil(t, lastRun)
				return
			}
			require.NotNil(t, lastRun)
			require.Equal(t, *tt.wantLastRun, *lastRun)
		})
	}
}

func TestFormatMatchTags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		labels types.Labels
		want   string
	}{
		{
			name: "empty labels match all",
			want: "all",
		},
		{
			name: "wildcard labels match all",
			labels: types.Labels{
				types.Wildcard: {types.Wildcard},
			},
			want: "all",
		},
		{
			name: "single value",
			labels: types.Labels{
				"env": {"prod"},
			},
			want: "env=prod",
		},
		{
			name: "multiple values are sorted",
			labels: types.Labels{
				"env": {"staging", "prod"},
			},
			want: "env in (prod, staging)",
		},
		{
			name: "keys are sorted",
			labels: types.Labels{
				"team": {"platform"},
				"env":  {"prod"},
			},
			want: "env=prod, team=platform",
		},
		{
			name: "key with no values",
			labels: types.Labels{
				"env": nil,
			},
			want: "env",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, formatMatchTags(tt.labels))
		})
	}
}

func discoveryResourcesSummary(found, enrolled, failed uint64, syncEnd time.Time) *discoveryconfigv1.ResourcesDiscoveredSummary {
	return discoveryconfigv1.ResourcesDiscoveredSummary_builder{
		Found:    found,
		Enrolled: enrolled,
		Failed:   failed,
		SyncEnd:  timestamppb.New(syncEnd),
	}.Build()
}

func requireTextSummary(t *testing.T, blocks []summaryBlock, cloud, resourceType, integration string) summaryBlock {
	t.Helper()
	for _, block := range blocks {
		if block.Cloud == cloud && block.ResourceType == resourceType && block.Integration == integration {
			return block
		}
	}
	require.FailNowf(t, "summary not found", "cloud=%q resource_type=%q integration=%q", cloud, resourceType, integration)
	return summaryBlock{}
}
