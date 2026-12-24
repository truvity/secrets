// Package custody provisions the AWS custody of a KMS-rooted private PKI:
// per root generation, a multi-region ECC P-384 SIGN_VERIFY key and its
// replica, protected and retained; two IAM roles (one administers the key
// and can neither sign nor schedule its deletion, one reads and signs
// during a ceremony); and a Sign alarm in each custody region, because
// after the ceremony every signature by a root key is an incident.
//
// Certificate creation is deliberately not here. A root signature is an
// explicit operator ceremony (pkg/ceremony, `openbaoctl pki`) run after
// this has been deployed.
//
// Deploy registers its resources directly on the caller's Pulumi context,
// under whatever parent the caller passes, rather than inside a component
// resource of its own. A wrapper type would put itself into every child's
// URN, so adopting hand-written custody would replace protected, retained
// KMS keys; registering directly keeps the adoption preview empty.
package custody

import (
	"fmt"
	"slices"
	"strings"

	awspulumi "github.com/pulumi/pulumi-aws/sdk/v7/go/aws"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/iam"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/kms"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

const (
	// DefaultPartition is the AWS partition every ARN is composed in.
	DefaultPartition = "aws"
	// DefaultAliasPrefix names each generation's key alias:
	// <prefix><generation ID>, identical in both regions.
	DefaultAliasPrefix = "alias/private-pki/root/"
	// DefaultSignAlertPrefix names each generation's topic, rule and
	// alarm: <prefix><generation ID>.
	DefaultSignAlertPrefix = "private-pki-root-sign-"
	// DefaultDescriptionPrefix starts each key's description.
	DefaultDescriptionPrefix = "Private PKI root"
	// DefaultRolesProviderName is the Pulumi name of the provider the roles
	// are created with (as "provider/aws/<name>").
	DefaultRolesProviderName = "private-pki-root-primary"
	// DefaultDeletionWindowDays is the longest window KMS allows: a
	// scheduled deletion of a root key should be as recoverable as it gets.
	DefaultDeletionWindowDays = 30

	roleMaxSessionSeconds = 3600
	providerNamePrefix    = "provider/aws/"
)

type (
	// Args is the custody of every root generation in one AWS account.
	Args struct {
		// AccountID is the AWS account the keys and roles live in.
		AccountID string
		// Partition defaults to DefaultPartition.
		Partition string
		// Profile is the AWS shared-config profile each provider uses;
		// empty for the provider's default credential chain.
		Profile string
		// TrustedPrincipalARNPattern is an ArnLike pattern for the human
		// administrators (typically an SSO permission-set role) allowed to
		// assume both roles and to administer the keys directly.
		TrustedPrincipalARNPattern string
		// AdminRoleName and CeremonyRoleName name the two roles.
		AdminRoleName    string
		CeremonyRoleName string
		// PermissionsBoundaryPolicyName is a customer-managed policy in the
		// same account attached to both roles as their boundary; empty for
		// none.
		PermissionsBoundaryPolicyName string
		// Generations are the root generations, oldest first. Rotation is
		// additive: an old generation stays managed and protected through
		// its overlap and retirement.
		Generations []Generation
		// Notify are the e-mail addresses told of every Sign. Each
		// subscription is confirmed by hand once.
		Notify []string

		// AliasPrefix, SignAlertPrefix, DescriptionPrefix and
		// RolesProviderName default to the Default* constants.
		AliasPrefix       string
		SignAlertPrefix   string
		DescriptionPrefix string
		RolesProviderName string
		// DeletionWindowDays defaults to DefaultDeletionWindowDays.
		DeletionWindowDays int

		// BreakGlassPrincipalARNPattern is an ArnLike pattern for the
		// break-glass role of the custody account; empty for none. When set,
		// every key policy ends in an explicit Deny of BreakGlassOnlyActions
		// (deletion scheduling, disabling, policy writes, grants, key
		// material import) for every principal whose ARN does not match it:
		// the account root, the trusted administrators and both roles
		// included. The keys are then created with KMS's policy lockout
		// safety check bypassed, because the session that applies them is
		// itself refused PutKeyPolicy; a later change of a key policy is a
		// break-glass act, not an apply. It must be a role ARN pattern in
		// the custody account, other than TrustedPrincipalARNPattern.
		BreakGlassPrincipalARNPattern string
		// CeremonyTrustConditions are further conditions on the ceremony
		// role's trust policy, beside the trusted principal pattern: every
		// one must hold for the role to be assumed. Each needs a condition
		// operator, a key and at least one value; an operator and key pair
		// may appear once, and not as the module's own ArnLike on
		// aws:PrincipalArn. Pass only conditions the trusted sessions can
		// meet: an IAM Identity Center session, for one, carries no
		// aws:MultiFactorAuthPresent, so a Bool condition on it would lock
		// every ceremony out.
		CeremonyTrustConditions []TrustCondition
		// StrictRoot applies the strict root rules, for a root that a whole
		// PKI hangs from, on top of the break-glass Deny, which it requires:
		//
		//   - kms:UpdatePrimaryRegion, kms:RetireGrant and kms:RevokeGrant
		//     join the break-glass-only actions
		//     (StrictRootBreakGlassOnlyActions); kms:ReplicateKey is refused
		//     to all but break-glass except towards the generation's own
		//     replica region (break-glass only when it has none), so the
		//     apply makes the planned replica and no other;
		//   - kms:ScheduleKeyDeletion with a window under 30 days is denied
		//     to every principal, break-glass included;
		//   - the ceremony may sign a DIGEST only (kms:MessageType), beside
		//     ECDSA_SHA_384;
		//   - the alert rule of each region matches kms:ScheduleKeyDeletion
		//     and kms:DisableKey on the key as well as kms:Sign;
		//   - DeletionWindowDays must be 30, the longest KMS allows.
		//
		// The zero value renders every document as before it existed, so a
		// custody already deployed is not changed by this module's upgrade.
		StrictRoot bool
		// AlertQueueARN is the SQS queue of an alert receiver every alert
		// topic is subscribed to, beside the Notify addresses, and turns on
		// the by-key rule in each custody region: every KMS call on the key
		// but the metadata reads, not only Sign (by_key_alerts.go). Empty keeps the alerting as it
		// was. The queue policy and the receiver's allow list must name
		// AlertTopicARNs before the apply.
		AlertQueueARN string
		// Tags returns the tags for one group of resources; nil tags
		// nothing.
		Tags func(TagScope) map[string]string
	}

	// Generation is one root generation's key placement.
	Generation struct {
		// ID names the generation (and its key, alias and alarm).
		ID string
		// Region holds the multi-region primary; ReplicaRegion the
		// disaster-recovery replica. They must differ. An empty
		// ReplicaRegion creates the primary alone: no replica key, alias or
		// second-region sign alert.
		Region        string
		ReplicaRegion string
	}

	// TrustCondition is one condition of a role's trust policy:
	// {"<Operator>": {"<Key>": [<Values>...]}}. Any one value satisfies it.
	TrustCondition struct {
		// Operator is an IAM condition operator, such as StringEquals,
		// StringLike or ArnLike.
		Operator string
		// Key is the condition key, such as aws:userid or aws:SourceIdentity.
		Key string
		// Values are the accepted values.
		Values []string
	}

	// TagScope says which resources a Tags call is for.
	TagScope struct {
		Kind TagKind
		// Generation is empty for TagRoles.
		Generation string
	}

	// TagKind is a group of resources that share tags.
	TagKind string

	// Custody is what Deploy created, for the caller's exports.
	Custody struct {
		AdminRole    *iam.Role
		CeremonyRole *iam.Role
		// Generations are in the order of Args.Generations.
		Generations []GenerationKeys
	}

	// GenerationKeys is one generation's key pair.
	GenerationKeys struct {
		ID            string
		Alias         string
		Region        string
		ReplicaRegion string
		Key           *kms.Key
		Replica       *kms.ReplicaKey
	}
)

const (
	// TagRoles tags the two IAM roles.
	TagRoles TagKind = "roles"
	// TagKey tags one generation's primary and replica key.
	TagKey TagKind = "key"
	// TagSignAlert tags one generation's topics, rules and alarms.
	TagSignAlert TagKind = "sign-alert"
)

// Deploy creates the custody for every generation. opts are appended to
// every resource it registers (for example pulumi.Parent).
func Deploy(ctx *pulumi.Context, args Args, opts ...pulumi.ResourceOption) (*Custody, error) {
	args = args.withDefaults()
	if err := args.validate(); err != nil {
		return nil, err
	}

	rolesProvider, err := args.provider(ctx, args.RolesProviderName, args.Generations[0].Region, opts)
	if err != nil {
		return nil, err
	}

	adminRole, ceremonyRole, err := deployRoles(ctx, args, rolesProvider, opts)
	if err != nil {
		return nil, err
	}

	custody := &Custody{AdminRole: adminRole, CeremonyRole: ceremonyRole}
	// The first generation's provider and alert topic of each custody region
	// carry the account-level access-denied rule (by_key_alerts.go).
	var regional []accessDeniedScope
	seen := map[string]bool{}
	for _, generation := range args.Generations {
		provider, err := args.provider(ctx, generation.ID+"-primary", generation.Region, opts)
		if err != nil {
			return nil, err
		}
		var replicaProvider *awspulumi.Provider
		if generation.ReplicaRegion != "" {
			replicaProvider, err = args.provider(ctx, generation.ID+"-replica", generation.ReplicaRegion, opts)
			if err != nil {
				return nil, err
			}
		}
		for _, r := range []struct {
			region   string
			provider *awspulumi.Provider
		}{{generation.Region, provider}, {generation.ReplicaRegion, replicaProvider}} {
			if r.region != "" && !seen[r.region] {
				seen[r.region] = true
				regional = append(regional, accessDeniedScope{generation: generation.ID, region: r.region, provider: r.provider})
			}
		}

		keys, err := deployGeneration(ctx, args, generation, adminRole.Arn, ceremonyRole.Arn, provider, replicaProvider, opts)
		if err != nil {
			return nil, err
		}
		custody.Generations = append(custody.Generations, *keys)
	}
	if args.AlertQueueARN != "" {
		for _, scope := range regional {
			if err := deployAccessDeniedAlert(ctx, args, scope, opts); err != nil {
				return nil, err
			}
		}
	}
	return custody, nil
}

func (a Args) withDefaults() Args {
	if a.Partition == "" {
		a.Partition = DefaultPartition
	}
	if a.AliasPrefix == "" {
		a.AliasPrefix = DefaultAliasPrefix
	}
	if a.SignAlertPrefix == "" {
		a.SignAlertPrefix = DefaultSignAlertPrefix
	}
	if a.DescriptionPrefix == "" {
		a.DescriptionPrefix = DefaultDescriptionPrefix
	}
	if a.RolesProviderName == "" {
		a.RolesProviderName = DefaultRolesProviderName
	}
	if a.DeletionWindowDays == 0 {
		a.DeletionWindowDays = DefaultDeletionWindowDays
	}
	return a
}

func (a Args) validate() error {
	if a.AccountID == "" || a.TrustedPrincipalARNPattern == "" {
		return fmt.Errorf("custody requires an account ID and a trusted principal ARN pattern")
	}
	if a.AdminRoleName == "" || a.CeremonyRoleName == "" || a.AdminRoleName == a.CeremonyRoleName {
		return fmt.Errorf("custody requires two distinct role names")
	}
	if len(a.Generations) == 0 {
		return fmt.Errorf("custody requires at least one root generation")
	}
	if a.DeletionWindowDays < 7 || a.DeletionWindowDays > 30 {
		return fmt.Errorf("KMS deletion window must be 7 to 30 days, got %d", a.DeletionWindowDays)
	}
	seen := map[string]bool{}
	for _, generation := range a.Generations {
		if generation.ID == "" || seen[generation.ID] {
			return fmt.Errorf("root generation IDs must be present and unique, got %q", generation.ID)
		}
		seen[generation.ID] = true
		if generation.Region == "" {
			return fmt.Errorf("root generation %s needs a primary region", generation.ID)
		}
		if generation.ReplicaRegion != "" && generation.Region == generation.ReplicaRegion {
			return fmt.Errorf("root generation %s needs two different regions, got %q and %q",
				generation.ID, generation.Region, generation.ReplicaRegion)
		}
	}
	if slices.Contains(a.Notify, "") {
		return fmt.Errorf("an empty sign-alert address")
	}
	if err := a.validateBreakGlass(); err != nil {
		return err
	}
	if err := a.validateStrictRoot(); err != nil {
		return err
	}
	if err := a.validateAlertQueue(); err != nil {
		return err
	}
	return validateTrustConditions(a.CeremonyTrustConditions)
}

// validateBreakGlass refuses a break-glass pattern that could exempt more
// than one account's roles or that is the administrators' own: a Deny whose
// exemption is wrong cannot be repaired by anyone the Deny refuses.
func (a Args) validateBreakGlass() error {
	pattern := a.BreakGlassPrincipalARNPattern
	if pattern == "" {
		return nil
	}
	rolePrefix := arn(a.Partition, "iam", "", a.AccountID, "role/")
	if !strings.HasPrefix(pattern, rolePrefix) || len(pattern) == len(rolePrefix) {
		return fmt.Errorf("the break-glass principal pattern must be a role in the custody account (%s...), got %q", rolePrefix, pattern)
	}
	if pattern == a.TrustedPrincipalARNPattern {
		return fmt.Errorf("the break-glass principal pattern must differ from the trusted administrators' pattern")
	}
	return nil
}

// validateStrictRoot refuses the vendor-root rules without what they rest
// on: the break-glass Deny they extend, and the 30-day deletion window.
func (a Args) validateStrictRoot() error {
	if !a.StrictRoot {
		return nil
	}
	if a.BreakGlassPrincipalARNPattern == "" {
		return fmt.Errorf("StrictRoot requires a break-glass principal pattern")
	}
	if a.DeletionWindowDays != DefaultDeletionWindowDays {
		return fmt.Errorf("StrictRoot requires a %d-day deletion window, got %d", DefaultDeletionWindowDays, a.DeletionWindowDays)
	}
	return nil
}

func validateTrustConditions(conditions []TrustCondition) error {
	seen := map[[2]string]bool{{policyArnLikeKey, policyPrincipalARNKey}: true}
	for _, condition := range conditions {
		if condition.Operator == "" || condition.Key == "" || len(condition.Values) == 0 {
			return fmt.Errorf("a ceremony trust condition needs an operator, a key and a value, got %+v", condition)
		}
		if slices.Contains(condition.Values, "") {
			return fmt.Errorf("an empty value in the ceremony trust condition %s %s", condition.Operator, condition.Key)
		}
		pair := [2]string{condition.Operator, condition.Key}
		if seen[pair] {
			return fmt.Errorf("the ceremony trust condition %s %s is given twice or is the module's own", condition.Operator, condition.Key)
		}
		seen[pair] = true
	}
	return nil
}

func (a Args) provider(ctx *pulumi.Context, name, region string, opts []pulumi.ResourceOption) (*awspulumi.Provider, error) {
	providerArgs := &awspulumi.ProviderArgs{
		Region:            pulumi.String(region),
		AllowedAccountIds: pulumi.StringArray{pulumi.String(a.AccountID)},
	}
	if a.Profile != "" {
		providerArgs.Profile = pulumi.String(a.Profile)
	}
	provider, err := awspulumi.NewProvider(ctx, providerNamePrefix+name, providerArgs, opts...)
	if err != nil {
		return nil, fmt.Errorf("create AWS provider %s: %w", name, err)
	}
	return provider, nil
}

func (a Args) tags(scope TagScope) pulumi.StringMapInput {
	if a.Tags == nil {
		return nil
	}
	return pulumi.ToStringMap(a.Tags(scope))
}

func deployRoles(ctx *pulumi.Context, args Args, provider *awspulumi.Provider, extra []pulumi.ResourceOption) (*iam.Role, *iam.Role, error) {
	trust, err := roleTrustPolicy(args.Partition, args.AccountID, args.TrustedPrincipalARNPattern)
	if err != nil {
		return nil, nil, err
	}
	ceremonyTrust, err := roleTrustPolicy(args.Partition, args.AccountID, args.TrustedPrincipalARNPattern, args.CeremonyTrustConditions...)
	if err != nil {
		return nil, nil, err
	}
	var boundary pulumi.StringPtrInput
	if args.PermissionsBoundaryPolicyName != "" {
		boundary = pulumi.String(arn(args.Partition, "iam", "", args.AccountID, "policy/"+args.PermissionsBoundaryPolicyName))
	}
	tags := args.tags(TagScope{Kind: TagRoles})
	opts := append([]pulumi.ResourceOption{pulumi.Provider(provider), pulumi.Protect(true)}, extra...)

	admin, err := iam.NewRole(ctx, args.AdminRoleName, &iam.RoleArgs{
		Name:                pulumi.String(args.AdminRoleName),
		Description:         pulumi.String("Administer protected private PKI root KMS keys; cannot sign or schedule deletion"),
		AssumeRolePolicy:    pulumi.String(trust),
		PermissionsBoundary: boundary,
		MaxSessionDuration:  pulumi.Int(roleMaxSessionSeconds),
		Tags:                tags,
	}, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("create root admin role: %w", err)
	}

	ceremony, err := iam.NewRole(ctx, args.CeremonyRoleName, &iam.RoleArgs{
		Name:                pulumi.String(args.CeremonyRoleName),
		Description:         pulumi.String("Read and sign with private PKI root KMS keys during an explicit ceremony"),
		AssumeRolePolicy:    pulumi.String(ceremonyTrust),
		PermissionsBoundary: boundary,
		MaxSessionDuration:  pulumi.Int(roleMaxSessionSeconds),
		Tags:                tags,
	}, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("create root ceremony role: %w", err)
	}
	return admin, ceremony, nil
}

func deployGeneration(
	ctx *pulumi.Context,
	args Args,
	generation Generation,
	adminRoleARN, ceremonyRoleARN pulumi.StringOutput,
	provider, replicaProvider *awspulumi.Provider,
	extra []pulumi.ResourceOption,
) (*GenerationKeys, error) {
	options := args.policyOptions()
	options.replicaRegion = generation.ReplicaRegion
	policy := pulumi.All(adminRoleARN, ceremonyRoleARN).ApplyT(func(values []any) (string, error) {
		return keyPolicy(args.Partition, args.AccountID, args.TrustedPrincipalARNPattern, values[0].(string), values[1].(string), options)
	}).(pulumi.StringOutput)
	// KMS refuses a policy that would stop the caller from writing the next
	// one, unless told not to check. With the break-glass Deny that refusal
	// is the point: the applying session is not the break-glass one.
	var bypassLockoutCheck pulumi.BoolPtrInput
	if args.BreakGlassPrincipalARNPattern != "" {
		bypassLockoutCheck = pulumi.Bool(true)
	}
	tags := args.tags(TagScope{Kind: TagKey, Generation: generation.ID})
	with := func(base ...pulumi.ResourceOption) []pulumi.ResourceOption { return append(base, extra...) }

	key, err := kms.NewKey(ctx, generation.ID, &kms.KeyArgs{
		Description:           pulumi.String(args.DescriptionPrefix + " " + generation.ID + " (multi-region primary)"),
		CustomerMasterKeySpec: pulumi.String("ECC_NIST_P384"),
		KeyUsage:              pulumi.String("SIGN_VERIFY"),
		MultiRegion:           pulumi.Bool(true),
		DeletionWindowInDays:  pulumi.Int(args.DeletionWindowDays),
		Policy:                policy,
		Tags:                  tags,

		BypassPolicyLockoutSafetyCheck: bypassLockoutCheck,
	}, with(pulumi.Provider(provider), pulumi.Protect(true), pulumi.RetainOnDelete(true))...)
	if err != nil {
		return nil, fmt.Errorf("create root key %s: %w", generation.ID, err)
	}

	alias := args.AliasPrefix + generation.ID
	if _, err := kms.NewAlias(ctx, generation.ID+"-alias", &kms.AliasArgs{
		Name:        pulumi.String(alias),
		TargetKeyId: key.KeyId,
	}, with(pulumi.Provider(provider), pulumi.Protect(true))...); err != nil {
		return nil, fmt.Errorf("create root key alias %s: %w", generation.ID, err)
	}

	scopes := []signAlertScope{
		{generation: generation.ID, region: generation.Region, alias: alias, keyARN: key.Arn, keyID: key.KeyId, provider: provider},
	}

	var replica *kms.ReplicaKey

	if replicaProvider != nil {
		replica, err = kms.NewReplicaKey(ctx, generation.ID+"-replica", &kms.ReplicaKeyArgs{
			PrimaryKeyArn:        key.Arn,
			Description:          pulumi.String(args.DescriptionPrefix + " " + generation.ID + " (DR replica)"),
			DeletionWindowInDays: pulumi.Int(args.DeletionWindowDays),
			Policy:               policy,
			Tags:                 tags,

			BypassPolicyLockoutSafetyCheck: bypassLockoutCheck,
		}, with(pulumi.Provider(replicaProvider), pulumi.Protect(true), pulumi.RetainOnDelete(true))...)
		if err != nil {
			return nil, fmt.Errorf("create root replica %s: %w", generation.ID, err)
		}

		if _, err := kms.NewAlias(ctx, generation.ID+"-replica-alias", &kms.AliasArgs{
			Name:        pulumi.String(alias),
			TargetKeyId: replica.KeyId,
		}, with(pulumi.Provider(replicaProvider), pulumi.Protect(true))...); err != nil {
			return nil, fmt.Errorf("create root replica alias %s: %w", generation.ID, err)
		}

		scopes = append(scopes, signAlertScope{
			generation: generation.ID, region: generation.ReplicaRegion, alias: alias,
			keyARN: replica.Arn, keyID: replica.KeyId, provider: replicaProvider,
		})
	}

	// Every region, separately: the primary and the replica are one
	// multi-region key, and a Sign with either is the same incident, but
	// CloudTrail, EventBridge and CloudWatch are regional and an alarm in
	// one region sees nothing of the other.
	for _, scope := range scopes {
		if err := deploySignAlerts(ctx, args, scope, extra); err != nil {
			return nil, err
		}
	}

	return &GenerationKeys{
		ID:            generation.ID,
		Alias:         alias,
		Region:        generation.Region,
		ReplicaRegion: generation.ReplicaRegion,
		Key:           key,
		Replica:       replica,
	}, nil
}
