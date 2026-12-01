package custody

import (
	"encoding/json"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testQueue = "arn:aws:sqs:eu-example-1:444455556666:alerts"

func byKeyArgs() Args {
	args := strictArgs()
	args.AlertQueueARN = testQueue
	return args
}

// With a queue, each region gains a by-key rule on its own key, targeting
// that region's topic, and the topic is subscribed to the queue; the Sign
// rule and the e-mail subscriptions stay as they are.
func TestDeployWithAnAlertQueueAddsTheByKeyRuleInBothRegions(t *testing.T) {
	resources := deploy(t, byKeyArgs())

	topicARNs := map[string]bool{}
	for _, topic := range resources["aws:sns/topic:Topic"] {
		topicARNs[topic.Inputs["arn"].StringValue()] = true
	}
	require.Len(t, topicARNs, 2)

	var byKey, sign int
	watched := map[string]bool{}
	for _, rule := range resources["aws:cloudwatch/eventRule:EventRule"] {
		var pattern signPattern
		require.NoError(t, json.Unmarshal([]byte(rule.Inputs["eventPattern"].StringValue()), &pattern))
		switch rule.Inputs["name"].StringValue() {
		case testAlertName:
			sign++
		case testAlertName + byKeyRuleSuffix:
			byKey++
			assert.Empty(t, pattern.Detail.EventName, "the by-key rule matches every operation")
			assert.Equal(t, []string{"kms.amazonaws.com"}, pattern.Detail.EventSource)
			require.Len(t, pattern.Detail.Or, 2)
			for _, arn := range pattern.Detail.Or[0].Resources.ARN {
				watched[arn] = true
			}
		case DefaultSignAlertPrefix + accessDeniedRuleName:
			// TestDeployWithAnAlertQueueAddsTheAccessDeniedRulePerRegion
		default:
			t.Fatalf("unexpected rule %s", rule.Inputs["name"].StringValue())
		}
	}
	assert.Equal(t, 2, sign)
	assert.Equal(t, 2, byKey)
	assert.Equal(t, map[string]bool{primaryKeyARN: true, primaryAliasARN: true, replicaKeyARN: true, replicaAliasARN: true}, watched)

	targets := resources["aws:cloudwatch/eventTarget:EventTarget"]
	require.Len(t, targets, 6)
	for _, target := range targets {
		assert.True(t, topicARNs[target.Inputs["arn"].StringValue()])
	}

	queued := 0
	for _, subscription := range resources["aws:sns/topicSubscription:TopicSubscription"] {
		if subscription.Inputs["protocol"].StringValue() == alertQueueProtocol {
			queued++
			assert.Equal(t, testQueue, subscription.Inputs["endpoint"].StringValue())
			assert.False(t, subscription.Inputs["rawMessageDelivery"].BoolValue())
			assert.True(t, topicARNs[subscription.Inputs["topic"].StringValue()])
		}
	}
	assert.Equal(t, 2, queued)
	require.Len(t, resources["aws:sns/topicSubscription:TopicSubscription"], 2*len(testNotify)+2)
	require.Len(t, resources["aws:cloudwatch/metricAlarm:MetricAlarm"], 2)
}

// The topics a receiver must allow are exactly the topics Deploy makes.
func TestAlertTopicARNsAreTheDeployedTopics(t *testing.T) {
	args := byKeyArgs()
	resources := deploy(t, args)

	var deployed []string
	for _, topic := range resources["aws:sns/topic:Topic"] {
		deployed = append(deployed, topic.Inputs["arn"].StringValue())
	}
	assert.ElementsMatch(t, deployed, args.AlertTopicARNs())
	assert.Equal(t, []string{
		"arn:aws:sns:" + testPrimary + ":" + testAccount + ":" + testAlertName,
		"arn:aws:sns:" + testReplica + ":" + testAccount + ":" + testAlertName,
	}, args.AlertTopicARNs())

	single := args
	single.Generations = []Generation{{ID: testGeneration, Region: testPrimary}}
	assert.Equal(t, []string{"arn:aws:sns:" + testPrimary + ":" + testAccount + ":" + testAlertName}, single.AlertTopicARNs())
}

func TestByKeyEventPatternMatchesEveryNameOfTheKey(t *testing.T) {
	raw, err := byKeyEventPattern(primaryKeyARN, "mrk-primary", "alias/x", primaryAliasARN)
	require.NoError(t, err)
	var pattern signPattern
	require.NoError(t, json.Unmarshal([]byte(raw), &pattern))
	assert.Empty(t, pattern.Detail.EventName)
	assert.Equal(t, []string{"aws.kms"}, pattern.Source)
	require.Len(t, pattern.Detail.Or, 2)
	assert.Equal(t, []string{primaryKeyARN, primaryAliasARN}, pattern.Detail.Or[0].Resources.ARN)
	assert.Equal(t, []string{primaryKeyARN, primaryAliasARN, "mrk-primary", "alias/x"}, pattern.Detail.Or[1].RequestParameters.KeyID)
}

func TestAlertQueueRefusals(t *testing.T) {
	for name, endpoint := range map[string]string{
		"an https endpoint":    "https://alerts.example.test/",
		"another partition":    "arn:aws-cn:sqs:eu-example-1:444455556666:alerts",
		"a topic, not a queue": "arn:aws:sns:eu-example-1:444455556666:alerts",
	} {
		t.Run(name, func(t *testing.T) {
			args := byKeyArgs()
			args.AlertQueueARN = endpoint
			mocks := &custodyMocks{}
			err := pulumi.RunErr(func(ctx *pulumi.Context) error {
				_, err := Deploy(ctx, args)
				return err
			}, pulumi.WithMocks("example", "private-pki-root", mocks))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "AlertQueueARN")
			assert.Empty(t, mocks.resourcesByType())
		})
	}
}

// A call refused by the caller's own IAM policy names no key in CloudTrail, so
// one account-level rule per custody region matches every refused KMS call
// and targets that region's (already subscribed) alert topic.
func TestDeployWithAnAlertQueueAddsTheAccessDeniedRulePerRegion(t *testing.T) {
	resources := deploy(t, byKeyArgs())

	regions := map[string]bool{}
	for _, rule := range resources["aws:cloudwatch/eventRule:EventRule"] {
		if rule.Inputs["name"].StringValue() != DefaultSignAlertPrefix+accessDeniedRuleName {
			continue
		}
		var pattern struct {
			Source []string `json:"source"`
			Detail struct {
				EventSource []string            `json:"eventSource"`
				ErrorCode   []map[string]string `json:"errorCode"`
				Resources   any                 `json:"resources"`
			} `json:"detail"`
		}
		require.NoError(t, json.Unmarshal([]byte(rule.Inputs["eventPattern"].StringValue()), &pattern))
		assert.Equal(t, []string{"aws.kms"}, pattern.Source)
		assert.Equal(t, []map[string]string{{"prefix": "AccessDenied"}}, pattern.Detail.ErrorCode)
		assert.Nil(t, pattern.Detail.Resources)
		regions[rule.Inputs["description"].StringValue()] = true
	}
	assert.Len(t, regions, 2, "one access-denied rule per custody region")

	topics := map[string]bool{}
	for _, a := range byKeyArgs().AlertTopicARNs() {
		topics[a] = true
	}
	n := 0
	for _, target := range resources["aws:cloudwatch/eventTarget:EventTarget"] {
		if target.Inputs["targetId"].StringValue() == DefaultSignAlertPrefix+accessDeniedRuleName {
			n++
			assert.True(t, topics[target.Inputs["arn"].StringValue()], "targets a declared alert topic")
		}
	}
	assert.Equal(t, 2, n)
}

func TestNoAccessDeniedRuleWithoutAnAlertQueue(t *testing.T) {
	for _, rule := range deploy(t, strictArgs())["aws:cloudwatch/eventRule:EventRule"] {
		assert.NotEqual(t, DefaultSignAlertPrefix+accessDeniedRuleName, rule.Inputs["name"].StringValue())
	}
}

// The by-key and access-denied rules see read-only management events; the Sign
// rule keeps the default state: Sign and the strict-root calls are not
// Describe/Get/List calls, which are the only ones plain ENABLED drops (the
// 2026-11-29 root signings did trigger it).
func TestByKeyAndAccessDeniedRulesSeeReadOnlyEvents(t *testing.T) {
	for _, rule := range deploy(t, byKeyArgs())["aws:cloudwatch/eventRule:EventRule"] {
		name := rule.Inputs["name"].StringValue()
		if name == testAlertName {
			state := rule.Inputs["state"]
			assert.False(t, state.HasValue() && state.StringValue() != "",
				"the Sign rule keeps the default state: Sign reaches plain ENABLED rules")
			continue
		}
		assert.Equal(t, readOnlyRuleState, rule.Inputs["state"].StringValue(), name)
	}
}
