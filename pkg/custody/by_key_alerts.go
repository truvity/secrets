package custody

import (
	"fmt"
	"strings"

	awspulumi "github.com/pulumi/pulumi-aws/sdk/v7/go/aws"

	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/cloudwatch"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/sns"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

// By-key alerting (Args.AlertQueueARN), per generation and per custody region.
//
// The Sign rule matches the calls that sign, destroy or re-home a root. A
// root key has no routine use at all, so any other use or change of it (a
// refused Decrypt, a grant, a new tag or alias) is also something a human
// should see: the by-key rule matches every KMS call that names the key,
// whatever the operation and whether it succeeded, except the plain metadata
// reads (Describe, Get, List), which scanners make all day, and
// SynchronizeMultiRegionKey, which AWS itself calls about daily on every
// multi-Region key. A refused one still reaches the access-denied rule.
//
// Every rule is ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS: AWS documents
// that read-only management events, which include Sign and Decrypt, are
// matched only by rules in that state. Such a rule also receives the metadata
// reads, so the by-key and access-denied patterns exclude them by eventName.
//
// It publishes to the same per-region topic as the Sign rule, and that topic
// is subscribed to the alert receiver's SQS queue, so the alert reaches the
// on-call and not only the e-mail addresses. The queue's policy must admit the
// topic, and the receiver verifies the SNS envelope, so delivery is not raw. A receiver that keeps an allow
// list of topics must list every topic first, or it never confirms the
// subscription: AlertTopicARNs returns them, from the same declaration.
const (
	// byKeyRuleSuffix names the by-key rule: <sign alert name>-by-key.
	byKeyRuleSuffix = "-by-key"
	// accessDeniedRuleName names the account-level rule:
	// <SignAlertPrefix>access-denied, one per custody region.
	accessDeniedRuleName = "access-denied"

	alertQueueProtocol = "sqs"

	// syncEventName is AWS's own periodic copy of a multi-Region key's
	// shared properties to its replicas.
	syncEventName = "SynchronizeMultiRegionKey"
)

// AlertTopicARNs are the ARNs of every alert topic Deploy makes for args: one
// per generation and custody region, in the order of Args.Generations,
// primary first. A receiver's allow list is derived from them.
func (a Args) AlertTopicARNs() []string {
	a = a.withDefaults()

	var out []string
	for _, generation := range a.Generations {
		for _, region := range []string{generation.Region, generation.ReplicaRegion} {
			if region == "" {
				continue
			}
			out = append(out, arn(a.Partition, "sns", region, a.AccountID, a.SignAlertPrefix+generation.ID))
		}
	}

	return out
}

// validateAlertQueue refuses a queue that is not an SQS queue ARN of the
// partition.
func (a Args) validateAlertQueue() error {
	if a.AlertQueueARN != "" && !strings.HasPrefix(a.AlertQueueARN, "arn:"+a.Partition+":sqs:") {
		return fmt.Errorf("AlertQueueARN %q must be an SQS queue ARN in partition %s", a.AlertQueueARN, a.Partition)
	}

	return nil
}

// deployByKeyAlerts makes the by-key rule of one key in one region, its
// target (the region's alert topic) and the topic's queue subscription.
func deployByKeyAlerts(
	ctx *pulumi.Context, args Args, scope signAlertScope,
	topicARN pulumi.StringOutput, tags pulumi.StringMapInput, opts []pulumi.ResourceOption,
) error {
	prefix := scope.generation + "-by-key-alert-" + scope.region
	name := args.SignAlertPrefix + scope.generation + byKeyRuleSuffix

	pattern := pulumi.All(scope.keyARN, scope.keyID).ApplyT(func(values []any) (string, error) {
		return byKeyEventPattern(values[0].(string), values[1].(string), scope.alias, arn(args.Partition, "kms", scope.region, args.AccountID, scope.alias))
	}).(pulumi.StringOutput)

	rule, err := cloudwatch.NewEventRule(ctx, prefix+"-rule", &cloudwatch.EventRuleArgs{
		Name:         pulumi.String(name),
		Description:  pulumi.String("KMS calls on private PKI root " + scope.generation + " in " + scope.region + ", metadata reads and key synchronisation apart"),
		EventPattern: pattern,
		State:        pulumi.String(ruleStateAllManagementEvents),
		Tags:         tags,
	}, opts...)
	if err != nil {
		return fmt.Errorf("create by-key alert rule %s/%s: %w", scope.generation, scope.region, err)
	}

	if _, err := cloudwatch.NewEventTarget(ctx, prefix+"-target", &cloudwatch.EventTargetArgs{
		Rule:     rule.Name,
		Arn:      topicARN,
		TargetId: pulumi.String(name),
	}, opts...); err != nil {
		return fmt.Errorf("create by-key alert target %s/%s: %w", scope.generation, scope.region, err)
	}

	if _, err := sns.NewTopicSubscription(ctx, prefix+"-subscription", &sns.TopicSubscriptionArgs{
		Topic:    topicARN,
		Protocol: pulumi.String(alertQueueProtocol),
		Endpoint: pulumi.String(args.AlertQueueARN),
		// The receiver verifies the SNS signature of the envelope.
		RawMessageDelivery: pulumi.Bool(false),
	}, opts...); err != nil {
		return fmt.Errorf("subscribe the alert queue %s/%s: %w", scope.generation, scope.region, err)
	}

	return nil
}

// exceptMetadataReads is the eventName matcher of the rules that watch every
// operation: any name that does not start with Describe, Get or List, or with
// one of the further prefixes a rule leaves out.
func exceptMetadataReads(further ...string) []map[string]any {
	prefixes := append([]string{"Describe", "Get", "List"}, further...)

	return []map[string]any{{"anything-but": map[string]any{"prefix": prefixes}}}
}

// byKeyEventPattern matches every KMS call on one key, by every name a caller
// can use to reach it (see signEventPattern), whatever the operation, the
// metadata reads and SynchronizeMultiRegionKey apart.
func byKeyEventPattern(keyARN, keyID, alias, aliasARN string) (string, error) {
	return marshalPolicy(map[string]any{
		"source":      []string{"aws.kms"},
		"detail-type": []string{"AWS API Call via CloudTrail"},
		"detail": map[string]any{
			"eventSource": []string{"kms.amazonaws.com"},
			"eventName":   exceptMetadataReads(syncEventName),
			"$or": []map[string]any{
				{"resources": map[string]any{"ARN": []string{keyARN, aliasARN}}},
				{"requestParameters": map[string]any{"keyId": []string{keyARN, aliasARN, keyID, alias}}},
			},
		},
	})
}

// accessDeniedScope is one custody region of the account: the provider and
// the generation whose alert topic the account-level rule targets.
type accessDeniedScope struct {
	generation string
	region     string
	provider   *awspulumi.Provider
}

// deployAccessDeniedAlert makes the account-level rule of one custody region:
// every KMS call refused with an AccessDenied error code, whichever key.
//
// A call the caller's own IAM policy or boundary refuses is recorded before
// KMS resolves the key: its CloudTrail record has no resources and no
// requestParameters.keyId, so no by-key rule can see it. The rule targets the
// region's alert topic of the first generation, which is already subscribed
// to the alert queue.
func deployAccessDeniedAlert(ctx *pulumi.Context, args Args, scope accessDeniedScope, extra []pulumi.ResourceOption) error {
	prefix := "access-denied-alert-" + scope.region
	name := args.SignAlertPrefix + accessDeniedRuleName
	topicARN := arn(args.Partition, "sns", scope.region, args.AccountID, args.SignAlertPrefix+scope.generation)
	tags := args.tags(TagScope{Kind: TagSignAlert, Generation: scope.generation})
	opts := append([]pulumi.ResourceOption{pulumi.Provider(scope.provider)}, extra...)

	pattern, err := accessDeniedEventPattern()
	if err != nil {
		return err
	}

	rule, err := cloudwatch.NewEventRule(ctx, prefix+"-rule", &cloudwatch.EventRuleArgs{
		Name:         pulumi.String(name),
		Description:  pulumi.String("KMS calls refused with AccessDenied in the custody account, in " + scope.region),
		EventPattern: pulumi.String(pattern),
		State:        pulumi.String(ruleStateAllManagementEvents),
		Tags:         tags,
	}, opts...)
	if err != nil {
		return fmt.Errorf("create access-denied rule %s: %w", scope.region, err)
	}

	if _, err := cloudwatch.NewEventTarget(ctx, prefix+"-target", &cloudwatch.EventTargetArgs{
		Rule:     rule.Name,
		Arn:      pulumi.String(topicARN),
		TargetId: pulumi.String(name),
	}, opts...); err != nil {
		return fmt.Errorf("create access-denied target %s: %w", scope.region, err)
	}

	return nil
}

// accessDeniedEventPattern matches every KMS call refused with an AccessDenied
// error code (AccessDenied, AccessDeniedException), whichever key it named or
// failed to name, the metadata reads apart.
func accessDeniedEventPattern() (string, error) {
	return marshalPolicy(map[string]any{
		"source":      []string{"aws.kms"},
		"detail-type": []string{"AWS API Call via CloudTrail"},
		"detail": map[string]any{
			"eventSource": []string{"kms.amazonaws.com"},
			"eventName":   exceptMetadataReads(),
			"errorCode":   []map[string]string{{"prefix": "AccessDenied"}},
		},
	})
}
