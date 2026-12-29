package custody

import (
	"encoding/json"
	"slices"
	"strings"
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
			assert.Len(t, pattern.Detail.EventName, 1, "every operation but the metadata reads")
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
	assert.Equal(t, []any{map[string]any{"anything-but": map[string]any{"prefix": []any{"Describe", "Get", "List", syncEventName}}}}, pattern.Detail.EventName)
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

// AWS documents that read-only management events, Sign and Decrypt among them,
// are matched only by rules in this state, so every rule states it.
func TestAlertRulesReceiveReadOnlyManagementEvents(t *testing.T) {
	rules := deploy(t, byKeyArgs())["aws:cloudwatch/eventRule:EventRule"]
	require.Len(t, rules, 6)
	for _, rule := range rules {
		assert.Equal(t, "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS", rule.Inputs["state"].StringValue(), rule.Inputs["name"].StringValue())
	}
}

// Such a rule also receives the metadata reads scanners make all day, so the
// patterns that watch every operation must exclude them themselves.
func TestByKeyAndAccessDeniedPatternsSkipMetadataReads(t *testing.T) {
	byKey, err := byKeyEventPattern(primaryKeyARN, "mrk-primary", "alias/x", primaryAliasARN)
	require.NoError(t, err)
	denied, err := accessDeniedEventPattern()
	require.NoError(t, err)

	// event is a CloudTrail record naming the key in resources or, without
	// them, only in requestParameters.
	event := func(name, errorCode string, inResources bool) map[string]any {
		detail := map[string]any{"eventSource": "kms.amazonaws.com", "eventName": name}
		if inResources {
			detail["resources"] = []any{map[string]any{"ARN": primaryKeyARN}}
		} else {
			detail["requestParameters"] = map[string]any{"keyId": "alias/x"}
		}
		if errorCode != "" {
			detail["errorCode"] = errorCode
		}
		return map[string]any{"source": "aws.kms", "detail-type": "AWS API Call via CloudTrail", "detail": detail}
	}

	for _, inResources := range []bool{true, false} {
		for _, name := range []string{"Sign", "Decrypt"} {
			assert.True(t, patternMatches(t, byKey, event(name, "", inResources)), name)
			assert.False(t, patternMatches(t, denied, event(name, "", inResources)), name)
		}
		assert.True(t, patternMatches(t, byKey, event("Sign", "AccessDenied", inResources)))
		assert.True(t, patternMatches(t, denied, event("Sign", "AccessDenied", inResources)))
		for _, name := range []string{"DescribeKey", "GetKeyPolicy", "ListAliases"} {
			assert.False(t, patternMatches(t, byKey, event(name, "", inResources)), name)
			assert.False(t, patternMatches(t, byKey, event(name, "AccessDenied", inResources)), name)
			assert.False(t, patternMatches(t, denied, event(name, "AccessDenied", inResources)), name)
		}
	}

	// The eventName matcher and the "$or" are both required.
	other := event("Sign", "", true)
	other["detail"].(map[string]any)["resources"] = []any{map[string]any{"ARN": replicaKeyARN}}
	assert.False(t, patternMatches(t, byKey, other), "Sign on another key")
}

// AWS synchronises a multi-Region key about daily: that must not read as a
// use of the root, while everything a caller does with it still does.
func TestByKeyPatternSkipsTheMultiRegionKeySync(t *testing.T) {
	byKey, err := byKeyEventPattern(primaryKeyARN, "mrk-primary", "alias/x", primaryAliasARN)
	require.NoError(t, err)
	denied, err := accessDeniedEventPattern()
	require.NoError(t, err)

	event := func(name, errorCode string, identity map[string]any) map[string]any {
		detail := map[string]any{
			"eventSource":  "kms.amazonaws.com",
			"eventName":    name,
			"userIdentity": identity,
			"resources":    []any{map[string]any{"ARN": primaryKeyARN}},
		}
		if errorCode != "" {
			detail["errorCode"] = errorCode
		}
		return map[string]any{"source": "aws.kms", "detail-type": "AWS API Call via CloudTrail", "detail": detail}
	}
	// Neither has a sessionContext.sessionIssuer.
	root := map[string]any{"type": "Root"}
	user := map[string]any{"type": "IAMUser", "userName": "someone"}

	sync := event(syncEventName, "", map[string]any{"type": "AssumedRole", "invokedBy": "kms.amazonaws.com"})
	assert.False(t, patternMatches(t, byKey, sync), "successful synchronisation")
	assert.False(t, patternMatches(t, denied, sync), "successful synchronisation")

	refused := event(syncEventName, "AccessDenied", nil)
	assert.True(t, patternMatches(t, denied, refused), "refused synchronisation")

	for _, identity := range []map[string]any{root, user} {
		for _, name := range []string{
			"Sign", "Decrypt", "CreateGrant", "ScheduleKeyDeletion", "TagResource", "ReplicateKey", "UpdatePrimaryRegion",
		} {
			assert.True(t, patternMatches(t, byKey, event(name, "", identity)), name)
		}
		assert.True(t, patternMatches(t, byKey, event("Decrypt", "AccessDenied", identity)))
		for _, name := range []string{"DescribeKey", "GetKeyPolicy", "ListGrants"} {
			assert.False(t, patternMatches(t, byKey, event(name, "", identity)), name)
		}
	}
}

// patternMatches evaluates the subset of the EventBridge pattern language these
// rules use: exact values, prefix, anything-but with a list of prefixes, and
// "$or". Any other operator fails the test.
func patternMatches(t *testing.T, pattern string, event map[string]any) bool {
	t.Helper()
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(pattern), &parsed))
	return fieldsMatch(t, parsed, event)
}

func fieldsMatch(t *testing.T, pattern map[string]any, event any) bool {
	t.Helper()
	// An array in an event matches if any of its elements does.
	if elements, ok := event.([]any); ok {
		return slices.ContainsFunc(elements, func(element any) bool { return fieldsMatch(t, pattern, element) })
	}
	object, _ := event.(map[string]any)
	for field, want := range pattern {
		switch want := want.(type) {
		case []any:
			if field == "$or" {
				if !slices.ContainsFunc(want, func(branch any) bool { return fieldsMatch(t, branch.(map[string]any), object) }) {
					return false
				}
				continue
			}
			value, ok := object[field].(string)
			if !ok || !slices.ContainsFunc(want, func(matcher any) bool { return valueMatches(t, matcher, value) }) {
				return false
			}
		case map[string]any:
			if !fieldsMatch(t, want, object[field]) {
				return false
			}
		default:
			t.Fatalf("unsupported pattern at %q: %v", field, want)
		}
	}
	return true
}

func valueMatches(t *testing.T, matcher any, value string) bool {
	t.Helper()
	if literal, ok := matcher.(string); ok {
		return value == literal
	}
	operator, _ := matcher.(map[string]any)
	if prefix, ok := operator["prefix"].(string); ok && len(operator) == 1 {
		return strings.HasPrefix(value, prefix)
	}
	but, _ := operator["anything-but"].(map[string]any)
	if prefixes, ok := but["prefix"].([]any); ok && len(operator) == 1 && len(but) == 1 {
		return !slices.ContainsFunc(prefixes, func(prefix any) bool { return strings.HasPrefix(value, prefix.(string)) })
	}
	t.Fatalf("unsupported matcher %v", matcher)
	return false
}
