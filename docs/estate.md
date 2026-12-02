# The estate layer

[`pkg/builder`](builder.md) writes logins, policies, groups and SSH engines
from declarative contracts, and [`pkg/pki`](pki.md) derives the PKI from an
authored contract. `pkg/estate` is the layer above both, for the common
shape of one OpenBAO server that serves several Kubernetes clusters: it
decides **which inputs make which contract entry**, and writes the whole
desired state.

```
your facts ──binder──▶ estate.Inputs ──Build──▶ estate.Desired ──stack.Deploy──▶ pkg/apply, exports
(clusters, projects,    (this page)              │ (the review)
 writers, grants, PKI)                           ├── Model ──▶ model.Desired (what is applied)
                                                 └── LegacyResourceNames ──▶ apply.Options.Rename
```

A consuming repository keeps its facts and a binder that fills
`estate.Inputs`; nothing else. The derivation, its order, its refusals and
the names of everything it adopts are here.

Nothing here names an estate. Every mount, role, policy, subject, group,
lifetime and description is an input; the example estate in
[`pkg/estate/estate_test.go`](../pkg/estate/estate_test.go) uses made-up
names, and its goldens are
[`testdata/desired.yaml`](../pkg/estate/testdata/desired.yaml) (the view),
[`testdata/model.yaml`](../pkg/estate/testdata/model.yaml) (the model) and
[`testdata/renames.yaml`](../pkg/estate/testdata/renames.yaml) (the adopted
names).

## What one environment gets

Each `Cluster` is one namespace, named after the cluster:

| Input | Becomes |
|---|---|
| `Cluster.Issuer` | a JWT mount `<ClusterMountPrefix><cluster>` trusting the cluster's tokens |
| `Cluster.Stores` | one role per store kind on that mount, pinned to `Names.StoreSubject`, with a policy `<Stores.PolicyPrefix><kind>` reading the kind's whole KV prefix, or what `Stores.Access` narrows it to. A kind `Stores.HasLayout` does not know is refused |
| `Cluster.Runners` | one role per CI runner, carrying the CI SSH role's policy. Only a cluster with `Workers` has that role; runners elsewhere are refused |
| `Cluster.Workers` | the host-signing workers: an SSH host CA with their host role, the CI SSH role in place of the placeholder user role, and the workers' own login that signs on it |
| `Writers`, `Exporters`, `Service`, `CrossReads` | the management cluster's workloads in this namespace, on `Names.WriterMount` (declared only if someone logs in on it): writers push whole prefixes, exporters write data alone, the service keeps and exports its own root, and the store reads one key across |
| `HostFleets` | an AWS IAM auth mount (once per environment) with each fleet's login bound to its instance role, a host role allowing its one domain, and the policy joining them |
| `Projects`, `ProjectSecrets`, `ProjectViewers`, `ProjectCatalog` | grants for each project's deployer and approver groups (write) and viewer group (read), each admitted only if `Groups.Holds` says so; project namespaces where `ProjectNamespaces` names the environment |
| `CISecrets` | in the management namespace only: one read-only policy per path, refusing a path a writer, exporter, the service or the restore canary owns |

The environment's writer group reaches the environment's shared KV mount and
no project's own namespace (a project's namespace is reached by the project's
deployer, approver and viewer groups, and by the installation's operators); its database client group and every
project's DBA group sign on the private domain's `PKI.DBClientRole`.

The client role is optional. An empty `PKI.DBClientRole` says the estate has none (its
people hold per-project or per-customer database roles instead, see
`PKI.DBProjectRole` and `ProjectCatalog`): the private domain need not declare it, and
the estate grants no `{env}:db:client` group and no project DBA group a signing path, so
the DBA groups sign nothing, and `Desired.DBRoles()` lists no shared client role. The
level groups and everything else are unchanged. A name that is set must still be
declared on the private domain: a typo fails the build, it does not opt out.

A project's database level groups sign with `{PKI.DBProjectRole}-{project}-{level}` in
the namespace of whichever domain declares that role: the environment's own for a
domain in root, a party's `<vendor>/<env>` for a party's domain (ADR 0008's
2026-12-02 amendment). A party namespace with credential roles gets the roster's
people-and-jobs login (the roster's own mount and role, `jwt-roster` and `roster` by
default, which a credential role's `subjectMount` must name), and a group and policy
for each level group that signs there; a party namespace with none gets nothing of
it. `Desired.DBRoles()` lists each role with the namespace and mount it signs in and
the login namespace, mount and role its holder authenticates through
(`DBRole.SignPath()` is `<mount>/sign/<role>`); `IssuerView.Mount` and
`IssuerView.Namespace` give the same for a cluster issuer.

A project whose people scope is one catalog row (a vendor, a product and a
customer: one customer namespace's databases) says so in `ProjectCatalog`
(YAML `projectCatalog`), keyed by the project's name in `Projects`:

```yaml
projects:
  shop-generic: [alpha]
projectCatalog:
  shop-generic: {vendor: acme, product: shop, customer: generic}
```

Its level groups then sign with
`{PKI.DBProjectRole}-{vendor}-{product}-{customer}-{level}` (for example
`db-acme-shop-generic-admin`) in place of `{PKI.DBProjectRole}-{project}-{level}`.
The name is joined from the row's three parts; nothing is ever split, or
matched by prefix, suffix or substring, so a project whose product or
customer contains another's (`shop` and `shop-admin`, `a` and `a-b`) gets only
its own roles. The group is named as for any project, `Groups.Name(env,
project, level)` with the key of `Projects`, which is where an estate spells a
catalog row's own groups. The grant is the same everywhere a role is looked
for: in the environment's namespace (`groupGrants`), in a party's `<vendor>/<env>`
(`vendorRoster`), and in `Desired.DBRoles()`, and it is emitted only where a
domain of that namespace declares exactly that role name. A project with no
row keeps the old name, unchanged. `Build` refuses a row with an empty part or
one containing whitespace, `/` or `:`, a row for a project not in `Projects`,
and two projects that derive one role in an environment (parts joined with `-`
can be ambiguous: vendor `a-b` with product `c` and vendor `a` with product
`b-c`; a project with no row can also be named like another's derived name).

## Root

`Names.Jobs` are the root jobs on `Names.RootMount`: the snapshot, the
restore check (every canary and every trusted chain), the root-generation
watch and the plugin-catalog watch. The operators' door is the bootstrap's
and is never applied; the web UI's door and `Names.OperatorKV` are.

## The PKI

`PKI.Contract` is a `pkg/pki` contract; `PKI.Private`, `PKI.Origin` and
`PKI.Identity` name its trust domains. Each environment substitutes its
`PrivateZone` or `OriginZone` for `{zone}`, and the origin role signs
`Cluster.OriginNames`. Any further DNS trust domain takes its `{zone}` from
the cluster's `Zones`, keyed by the domain's name: a domain that reaches the
cluster without an entry is refused, and so is an entry that no further
domain reaching the cluster reads. `PKI.Private` and `PKI.Origin` are two
different domains, and the private one reaches every cluster; the origin
zone is needed only where the origin domain reaches. A DNS domain that lists
an environment the estate has no cluster or namespace for is refused; a URI
domain's list may name environments the estate does not build.

`PKI.PendingDomains` names further DNS domains whose intermediate the root
has not signed yet. Each one renders only `PrivatePKI.Pending`: nothing in
an environment, and no zone needed, though a `Cluster.Zones` entry is kept.
`pkg/estate/stack` bootstraps its root mount and its key's request beside
the apply, under the names the apply adopts once the domain is signed. It
exports the request under the domain's `DomainCSROutputs` entry. Drop the
domain from the list in the change that commits its artifact: a pending
domain whose artifact is committed is refused. Every issuing CA gets a cert-manager login named
after `PKI.ClusterIssuers[domain]`. An environment whose identity CA is not
`PKI.Signed` yet renders nothing of the identity domain.

### Several identity domains

`PKI.Identity` and `PKI.Signed` are the first identity domain; its `{zone}`
is the cluster's private zone. `PKI.Identities` adds further
workload-identity domains after it, each an `IdentityDomain` with its own
`Signed` map and a zone source: `private` (the cluster's `PrivateZone`) or
`zones` (the cluster's `Zones` entry under the domain's name, needed on every
cluster the domain lists, as a further DNS domain's is).
`PKI.IdentityDomains()` is the whole list in order. A second domain lets a
platform run a second identity CA in each environment -- under a newer root,
for the same SPIFFE trust domain or a new one -- trust both, and cut over
cluster by cluster ([ADR 0010](decisions/0010-successor-and-imported-intermediates.md)):

```go
in.PKI.Identities = []estate.IdentityDomain{{
    Name:   "identity-next",           // a URI trust domain of the contract
    Zone:   estate.ZoneSourceZones,    // or estate.ZoneSourcePrivate
    Signed: map[string]bool{"dev": true},
}}
in.PKI.ClusterIssuers["identity-next"] = "identity-next-ca"
cluster.Zones["identity-next"] = "dev.next.example.private"
```

Each domain issues beside the others, under its own issuer name and
cluster issuer, and one may be pending in an environment where another is
live. Build refuses a further domain that names no URI domain of the
contract or no valid zone source, a domain named twice, two identity
domains on one issuing mount (each environment CA is bootstrapped as a
mount of its own), an identity domain in a party's namespace, a missing
zone, and a `Zones` entry that neither a DNS domain nor a `zones`-sourced
identity domain reaching the cluster reads. Only the first domain keeps
the legacy names below (`IdentityBootstrapCSRName`, `LegacyRoleIssuers`,
`BootstrapSuffix`); a further domain's resources are named after its
issuers. `PKI.IdentityDomainSigned`, `IdentityDomainIssuer` and
`IdentityDomainEnvironmentCA` are the per-domain forms of the identity
views, and `Desired.IdentityZone(domain, environment)` is a domain's value
for `{zone}`.

Each trust domain's intermediate is a mount in root, and each environment's
issuing CAs are mounts in its namespace, all where the contract places them;
each mount's default issuer is the contract's.

## Adopting existing state

`Desired.LegacyResourceNames` maps the Pulumi name `pkg/apply` would give a
resource to the name state already holds: each identity CA's bootstrap
request (`IdentityBootstrapCSRName`), the identity roles of an environment
`PKI.LegacyRoleIssuers` names, and the restore role on the private domain's
issuing mounts (`<namespace>-<mount>-role-<role>`). Pass it to
`apply.RenameFrom`, and the first preview after adopting is empty.

## Store kinds

`StoreKinds(facts, rules)` says which store kinds a cluster runs: each
`StoreRule` whose conditions hold (a switch that is on, the management
cluster, a cluster list, one kind per tailnet, a client secret held on
another cluster), in the order of the rules. The rules are the estate's
data; the facts come from what the cluster runs.

## The stack

`stack.Deploy(ctx, &desired, opts)` (`pkg/estate/stack`) is the Pulumi program: it applies
`Desired.Model` through `pkg/apply` under `LegacyResourceNames`, and exports
what consumers read:

| Output | What |
|---|---|
| `namespaces` | the environment namespaces; its presence marks the configuration deployed |
| `sshUserCaPublicKeys`, `sshHostCaPublicKeys` | each environment's SSH user and host CA keys, by environment |
| `opts.DomainCSROutputs[domain]` | each trust domain's intermediate request, for the root ceremony |
| `opts.EnvironmentCSROutput` | every identity environment CA's request of the first identity domain, by environment, whichever phase it is in |
| `opts.EnvironmentCSROutputs[domain]` | the same, for each further identity domain (`PKI.Identities`); the first may be named here instead |

With `opts.Select` (`apply.Options.Select`, [ADR 0005](decisions/0005-one-model-several-stacks.md)) the stack applies part of the estate: the outputs of what it does not register are left out (a CA's request, an SSH CA's key), and an unsigned identity environment CA is bootstrapped only by the stack that selects its mount.

The stack exports no trust root: the self-signed chain that once had one
(`trustRootCaPem`) is gone (v0.44.0), and what a relying party trusts is the
contract's root and its committed chains. `ConfigOutputs.TrustRootCAPEM`
stays only so that committed outputs files still parse; the stack does not
write it.

An External issuer's chain is THE COMMITTED ARTIFACT, never a fresh
signature: `opts.Chains` loads it from where the ceremony committed it and
re-proves it against the contract before the server is touched
(`Desired.SignedChain` is the same lookup, for a caller applying a trimmed
model itself). An identity environment CA that is not `PKI.Signed` yet is
bootstrapped beside the apply: its mount and the request of the key the
server generates, under the name the apply adopts once it is signed. Each
identity domain is bootstrapped and exported apart; `Text.IdentityBootstrap`
may name the domain with `{domain}`. The stack refuses a further identity
domain with no request output, and two domains (identity or trust domains)
under one output. With more than one identity domain, `opts.Chains` must
also implement `estate.IdentityChains`
(`IdentityEnvironmentCA(trustDomain, environment, zone, generationID)`),
through which every identity environment CA is then loaded; a loader
without it still loads the first domain's.

`opts.BeforeApply` runs before the login on an apply only (a snapshot
belongs there, `apply.SnapshotJob`). `stack.OIDCClientSecret` reads the web
UI's client secret from the Secret the identity provider delivers, checking
the client id, before anything touches the server.
