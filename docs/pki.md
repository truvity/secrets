# The private-PKI contract

[ceremony.md](ceremony.md) is the mechanism: a KMS root, its intermediates,
the offline print-template/confirm-template ceremony, the `.attempt`
reservation. `pkg/pki` is the layer above it that a consuming estate would
otherwise have to write for itself: the AUTHORED POLICY -- how many root
generations exist and their custody, which trust domains sit below them,
which leaf roles each domain offers per environment, and the invariants
that keep the whole hierarchy self-consistent as it grows. `Load` and
`Validate` carry those invariants; `Contract`'s methods turn the policy
into the `ceremony.RootSpec` / `IntermediateSpec` / `EmergencyServerSpec`
values `pkg/ceremony` signs from.

`pkg/pki` is also the one place the contract becomes a
[`model.Desired`](model.md): `Contract.Derive` turns it, with the few facts a
contract cannot know, into every domain intermediate, issuing CA, leaf role
and credential role an estate serves -- with the mount, issuer and role
names a deployed estate is already registered under ([Deriving the desired
state](#deriving-the-desired-state)). An estate needs no PKI logic of its
own beside the contract file and the few facts it supplies (and, for an
estate that adopts existing state, the names that state holds).

Nothing in `pkg/pki` signs anything or holds a credential. A program that
already has its own contract shape can skip this package and build those
three spec types directly, exactly as `pkg/pki` itself does; this package
exists so most consuming estates do not have to.

## The contract file

```yaml
schemaVersion: 1

global:
  immutable: true
  keyAlgorithm: ECDSA
  keyCurve: P-384
  signatureAlgorithm: ECDSA_SHA_384
  minimumTlsVersion: TLS1.3
  # A leaf role's OWN key curve may differ from keyCurve -- every CA above
  # it still signs with keyCurve regardless -- only for a caller whose
  # client cannot be told to generate anything else. See "Two curves" below.
  additionalLeafKeyCurves: [P-256]

rootGenerations:
  - id: example-root-2026-01
    lifetime: 175200h # 20 years; never re-signed once created
    certificate:
      notBefore: "2026-01-01T00:00:00Z"
      subject: { commonName: Example Private Root 2026-01, organization: Example Org }
      maxPathLen: 3           # domain intermediate -> environment CA -> project CA -> leaf
    custody:
      provider: aws-kms
      accountId: "111122223333"
      profile: example-root@admin
      region: eu-central-1
      trustedPrincipalArnPattern: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_role-admin_*"
      disasterRecovery: { mode: multi-region-replica, region: eu-north-1 }
    state: active

trustDomains:
  dns:
    - name: private
      suffix: example.internal
      rootGeneration: example-root-2026-01
      domainIntermediate:
        name: example-private-2026-01
        subject: { commonName: example.internal Intermediate CA, organization: Example Org }
        keyCurve: P-384
        maxPathLen: 2           # the root's 3 less one: a domain intermediate spends exactly one level
        permittedDnsDomains: [example.internal, cluster.local]
      lifetimes: &standard { domainIntermediate: 87600h, clusterIntermediate: 26280h, leafDefault: 720h, leafMaximum: 2160h, renewBefore: 240h }
      roles:
        - name: server
          names: { source: environment-zone, patterns: ["{zone}"], bare: true, subdomains: true }
          usage: { server: true, client: true }
          keyCurve: P-384
          lifetimes: { default: 720h, maximum: 2160h, renewBefore: 240h }
    - name: origin
      suffix: example.com
      rootGeneration: example-root-2026-01
      requireTrusted: true      # this generation MUST be in migration.trustedGenerations
      domainIntermediate:
        name: example-origin-2026-01
        subject: { commonName: example.com Origin Intermediate CA, organization: Example Org }
        keyCurve: P-384
        maxPathLen: 2            # no permittedDnsDomains: unconstrained, limited by role policy alone
      lifetimes: *standard
      roles:
        - name: origin
          names: { source: catalog, bare: true, subdomains: false }
          usage: { server: true, client: false }
          keyCurve: P-384
          allowWildcardCertificates: true   # only legal with source: catalog
          lifetimes: { default: 720h, maximum: 2160h, renewBefore: 240h }
  uri:
    - name: identity
      rootGeneration: example-root-2026-01
      domainIntermediate:
        name: example-identity-2026-01
        subject: { commonName: Workload Identity Intermediate CA, organization: Example Org }
        keyCurve: P-384
        maxPathLen: 2           # the root's 3 less one, as for every domain intermediate
        permittedUriDomains: [.example.internal]   # every environment's SPIFFE trust domain is a subdomain of this
      lifetimes: { domainIntermediate: 87600h, clusterIntermediate: 26280h, leafDefault: 1h, leafMaximum: 24h, renewBefore: 10m }
      environments: [dev, prod]
      role:
        name: identity
        uriSanPattern: "spiffe://{zone}/*"
        usage: { server: true, client: true }
        keyCurve: P-256
        lifetimes: { default: 1h, maximum: 24h, renewBefore: 10m }
      environmentCA:
        keyCurve: P-384
        maxPathLen: 0           # root-signed, issues leaves only: strictly below the root's 3
        commonNameSuffix: Workload Identity CA
      rootSignedEnvironments: [dev]

alerts:
  enabled: false
  thresholds: { rootGeneration: 43800h, domainIntermediate: 17520h, clusterIntermediate: 4320h, leaf: 240h }

signAlerts:
  notify: [security@example.org]

migration:
  trustedGenerations: [example-root-2026-01]
```

A contract that declares no trust domain at all (just root custody) may
leave out `alerts`, `signAlerts.notify`, `migration.trustedGenerations` and
`disasterRecovery`: they serve trust domains. Whatever such a contract does
state is still checked, and with any trust domain they are all required as
above. `alerts.enabled` still may not be `true`.

The example omits the fields that place and name what the contract
declares -- they are all optional, and defaults exist -- and are described in
[Placement, names and credential roles](#placement-names-and-credential-roles)
below. [`pkg/pki/testdata/contract-estate.yaml`](../pkg/pki/testdata/contract-estate.yaml)
is a contract that spells every one of them, the shape of an estate that
adopted the package over a PKI that was already deployed.

`serialNamespace` (top level, optional, default `private-pki`, the same
default [ceremony.md](ceremony.md) and the
[reference](reference.md#hierarchy-file) name) prefixes the label every
deterministic serial is derived from. The example omits it because the
default is right for a new root; an estate whose root already exists must
set it to the prefix that root was created with, and never change it
afterwards ([adoption.md](adoption.md)).

`Load` reads it strictly (an unknown key is an error) and calls `Validate`,
which carries every invariant below. `ArtifactDir` (default `pki-roots`,
relative to the contract file's own directory) is where `pkg/ceremony`'s
artifacts and `.attempt` files live -- see [ceremony.md](ceremony.md) for
their shape; `pkg/pki` names them (`Contract.RootArtifactPath`,
`IntermediateArtifactName`) but never reads their bytes except through
`pkg/ceremony`'s own strict, offline verification.

## Two shapes of trust domain

**`trustDomains.dns`** is the ordinary shape: a suffix, an optional DNS
name constraint on the domain intermediate, and a list of leaf roles. A
role's `names.source` is one of:

- `environment-zone` -- patterns contain `{zone}`, substituted per
  environment by the caller (this contract never authors a zone, so it is
  never a second owner of one);
- `static` -- an authored, literal domain (or domain below it), the same
  for every environment;
- `catalog` -- the caller supplies the allowed names at render time (an
  external list this contract does not own). **Only a `catalog` role may
  set `allowWildcardCertificates: true`**: the caller's catalog IS the
  declared list, so nothing can ask for a wildcard the catalog does not
  already name, which an authored pattern can never guarantee.

A DNS domain reaches every environment unless it lists them in
`environments`. A contract may declare any number of DNS domains, each with
its own suffix, intermediate and mounts: a domain for one vendor's names,
say, that reaches only the environments that vendor runs in, its
intermediate constrained to its own suffix so its chain can sign nothing
under another's.

### A successor domain, for rotating an intermediate

A live DNS domain's intermediate is replaced by declaring a **successor**
beside it ([ADR 0010](decisions/0010-successor-and-imported-intermediates.md)),
never by re-pointing the live domain at a new root generation: re-pointed,
the domain is pending until its new artifact is committed, and a pending
domain derives nothing, so every environment it reaches would stop issuing
for the gap.

```yaml
trustDomains:
  dns:
    - name: vendor-a
      suffix: vendor-a.private
      rootGeneration: vendor-a-root-2026-01
      namespace: vendor-a
      domainIntermediate:
        name: vendor-a-intermediate-2026-01
        permittedDnsDomains: [vendor-a.private]
        # ...
    - name: vendor-a-2027
      successorOf: vendor-a
      suffix: vendor-a.private
      rootGeneration: vendor-a-root-2027-01
      namespace: vendor-a
      domainIntermediate:
        name: vendor-a-intermediate-2027-01   # the generation is in the name
        permittedDnsDomains: [vendor-a.private]
        # ...
```

`Validate` holds a successor to these rules:

- `successorOf` names another DNS domain of the same contract (not itself,
  not a URI domain), one that is not a successor itself and has no other
  successor: one rotation at a time per domain, and a successor has no
  successor until its own predecessor is removed.
- Its `suffix` equals the predecessor's, and its
  `domainIntermediate.permittedDnsDomains` holds the same entries (in any
  order): not nested, not wider, not narrower, not dropped. During the
  overlap the two chains sign exactly the names one could.
- Everything else is its own: its name, its intermediate's issuer name (and
  so `<issuer>-<environment>` for each issuing CA), and both mounts. The
  defaults (`pki-<name>`) already differ; an authored `domainMount` or
  `issuingMount` equal to the predecessor's is refused. It may sit in the
  predecessor's party namespace or another, and name the same or another
  root generation.
- The pair is the one overlap the separation rules admit: the two are not
  held apart from each other, a `static` role of either may sign the
  other's names, and so may a `catalog` name at derive time. Every third
  domain is kept apart from both, as before.

Each of the two derives on its own. The successor is pending
(`DeriveOptions.PendingDomains`) until its intermediate is signed, and then
derives in full beside the predecessor; the predecessor derives exactly what
it did before the successor was declared. A predecessor is never pending:
`DeriveWith` refuses it, and so does `pkg/estate`, which also refuses a
successor whose cluster issuer is its predecessor's. The environments take a
zone for the successor under its own name.

The rotation is four changes: add the successor, pending; commit its signed
intermediate (both issue in every environment they reach); switch
consumers to the successor's cluster issuer, environment by environment;
once the predecessor's last leaf has expired, remove the predecessor (a
reviewed delete) and drop `successorOf` in the same change. The successor
keeps its name.

A domain in a party namespace, the successor included, keeps that
namespace in `pkg/estate`'s view (`DomainAuthority.Namespace`). Its signed
intermediate is the apply's `External` issuer in `<namespace>`, and
`Desired.SignedChain` loads it as every domain intermediate is loaded:
`Chains.DomainIntermediate` under the domain's own root generation, never
as an environment's identity CA. The restore check, whose policy lives in
root, reads its certificate and issuer record by OpenBAO's namespaced path,
`<namespace>/<mount>/cert/ca` and `<namespace>/<mount>/issuer/<issuer>/json`,
as it reads the environments' issuing CAs, and nothing else of the party's
namespace.

**`trustDomains.uri`** is a workload-identity shape (a URI name constraint
instead of a DNS one): no DNS suffix, no per-role name patterns, one role
signing a URI SAN alone, and an **explicit per-environment allow-list**
(`environments`) rather than "every environment automatically" -- adding a
name to that list is the entire change needed to reach another
environment; nothing else in a consumer's desired-state code should
special-case which environment it is building for.

## Placement, names and credential roles

A trust domain's authorities live in mounts, and what the mounts are called
is deployed state: a mount that changes path is a new mount and the old one
is deleted with its CAs. So the paths are authored once, in the contract,
and every consumer reads them from there. All are optional.

| Field (DNS and URI domains) | Meaning | Default |
|---|---|---|
| `domainMount` | the root-namespace mount that holds the domain intermediate; two domains may name one mount, which is then created once and holds each intermediate as a further issuer | `pki-<domain name>` |
| `issuingMount` | the mount, inside every environment's namespace, that holds that environment's issuing CA and roles | `pki-<domain name>` |
| `domainMountDescription`, `issuingMountDescription` | what `sys/mounts` shows; templates over `{commonName}`, `{domain}` and, for the issuing mount only, `{environment}` | a generic sentence |
| `issuingCA.commonNameSuffix` | an issuing CA's subject is the environment's `{zone}` value and this | `Issuing CA` |

The issuer under a domain intermediate is named
`<domainIntermediate.name>-<environment>`; its path length is one less than
the intermediate's, its lifetime is `lifetimes.clusterIntermediate`, and its
name constraint is the environment's zone plus whatever the intermediate
permits beside the domain's suffix (a domain whose intermediate is
unconstrained gives an unconstrained issuing CA). A role's `allowedDomains`
are its `names` resolved for the environment.

**`credentialRoles`** (a DNS domain) are roles on each environment's issuing
CA that sign a caller's own CSR -- a person's database client certificate,
never a workload's: `name`, `subjectMount` (the auth mount in the same
namespace whose alias name the common name must equal), `cnValidations`
(`email` or `hostname`), `environments` (optional: the environments that get the role; left
out, every environment the domain reaches does, as before the key existed;
stated, it names at least one, each once and each one the domain reaches, and
the derivation refuses a name the estate does not have), `organizationalUnit` (optional: the subject OU the
role pins on every certificate, a lowercase identifier that may also contain `-`; a CSR cannot choose
or change it, so a relying party can read it as an attribute of the role),
`usage`, `keyCurve`, and `lifetimes` (`default` and
`maximum`; `renewBefore` is refused, a credential is minted for one use and
must sit inside the domain's own leaf lifetimes). Nothing here grants them:
which groups may sign with one is the consumer's policy. A domain in a party's
namespace may declare them too (ADR 0008, amended 2026-12-02): the issuing CA is
in `<vendor>/<env>`, and so is the roster login the role's `subjectMount` names.

## Per-environment identity CAs, and why

A URI trust domain's ordinary shape is one shared intermediate
(`domainIntermediate`) that signs one issuing CA per environment. `pkg/pki`
also supports a stronger shape: `environmentCA` + `rootSignedEnvironments`
lets any subset of `environments` have their OWN issuing CA signed
**directly by the root**, one level shorter than the shared intermediate,
with nothing of its own below it (`maxPathLen` strictly less than the
domain intermediate's).

The reason is a real OpenBAO limitation, not a preference: OpenBAO 2.6.2
drops `permitted_uri_domains` when IT signs a CA certificate
([openbao/openbao#4104](https://github.com/openbao/openbao/issues/4104)),
so an issuing CA the shared intermediate signs carries no URI constraint at
all -- every environment's issuing CA trusts every other environment's
SPIFFE IDs, and only the OpenBAO *role* (not the certificate) keeps an
environment to its own trust domain. Signing that CA directly with the KMS
root instead avoids the bug entirely: this package's own ceremony sets URI
constraints correctly, so an environment's root-signed CA carries an EXACT
constraint to that one environment's trust domain (no leading dot, unlike
the shared intermediate's subtree constraint), and cryptographically cannot
mint another environment's identities. `EnvironmentCA.CommonNameSuffix` is
authored once (e.g. `Workload Identity CA`); the subject and the one URI
constraint are derived per environment from the value the caller passes in
(`Contract.EnvironmentCASpec`), never authored per environment.

Migrating an environment from the shared intermediate to its own
root-signed CA is a two-phase ceremony, the same shape the domain
intermediate's own birth is (below): nothing downstream may treat the new
CA as live until its artifact is committed, and the OLD issuer keeps
signing, unconditionally, until every leaf it ever issued has expired.

**No shared intermediate at all.** A URI domain whose every environment has
its own root-signed CA has nothing to put a shared intermediate under, so
`domainIntermediate` (and `lifetimes.domainIntermediate`) may be left out
entirely -- a half-authored intermediate is refused. Every environment is
then root-signed: `rootSignedEnvironments` may be omitted (or must equal
`environments`), `environmentCA.maxPathLen` is checked against the root's own
path length instead of the intermediate's, and the lifetime ordering is
root > cluster intermediate > leaf. The domain declares no intermediate to
sign, so `URIIntermediateSpec` refuses it and only `EnvironmentCASpec`
applies.

`EnvironmentCA.IssuerNamePattern` names the OpenBAO issuer (and key) of each
environment's root-signed CA (it must contain `{environment}`; the default is
`<domain name>-<environment>`), for the same reason `ArtifactPattern` exists:
an estate that adopted deployed CAs keeps the names they carry, because the
apply's resources are named after the issuer. `{generation}` is substituted
too, with the domain's root generation, so two generations of an adopted CA
keep distinct, recognisable names (`example-identity-{generation}-{environment}`).

`EnvironmentCA.ArtifactPattern` names the per-environment CA's committed
artifact when the library default (`<generation>-intermediate-<domain
name>-<environment>.yaml`) is not what an estate's ceremony already used
before adopting this package: `{generation}` and `{environment}` are
substituted (the pattern must contain `{environment}`, or two
environments' CAs would collide onto the same file), so an existing,
already-signed artifact needs no rename to be read by `Contract` methods.

### Several identity domains per environment

URI trust domains may be several per environment, each under its own root
generation ([ADR 0010](decisions/0010-successor-and-imported-intermediates.md),
decision 3). That is how a workload-identity CA is replaced without an
outage: a second domain is added beside the live one (its own name, its own
`issuingMount`, an issuer name that carries its generation), its environment
CAs are signed under the new root, both are trusted, consumers cut over
cluster by cluster, and the old domain is removed in a reviewed change once
its last leaf has expired.

```yaml
trustDomains:
  uri:
    - name: identity
      rootGeneration: example-root-2026-01
      issuingMount: pki-identity
      environments: [dev, prod]
      environmentCA:
        issuerNamePattern: "example-identity-2026-01-{environment}"
        # ...
    - name: identity-next
      rootGeneration: example-root-2027-01
      issuingMount: pki-identity-next
      environments: [dev, prod]
      environmentCA:
        issuerNamePattern: "example-identity-{generation}-{environment}"
        # ...
```

Nothing keeps two URI domains' values apart: both may constrain one
environment's CA to the same SPIFFE trust domain (the same name under a new
root) or to different ones (a trust-domain move). Each still constrains its
own CA to exactly one value. What `Validate` does keep apart is what the
server and the artifact directory would mix up: every issuer name is
claimed once across the contract (a trust domain, a domain intermediate, an
environment CA), so two domains whose patterns give one name are refused,
and every ceremony artifact needs a file of its own -- a root, a domain
intermediate, each environment CA -- so two `artifactPattern`s that give
one file name (for example the same pattern without `{generation}`, or a
pattern under one root) are refused, naming both owners. An issuer name a
pattern makes with the domain's generation must still be a DNS-safe name.

`Derive` needs each domain's value in `Environment.Zones` under its own
name, and takes each domain's pending environments in
`Environment.PendingCAs`: one domain may be pending in an environment where
another is live. `pkg/estate` builds the list from `PKI.Identity` and
`PKI.Identities`, each with a zone source and its own signed state
([estate.md](estate.md#the-pki)).

## Two curves

Every CA in a hierarchy signs with `global.keyCurve` (P-384), without
exception, and each CA's key is generated at exactly that size. A LEAF
role is different: OpenBAO 2.6.2 treats a PKI role's `key_bits` as a
**minimum** for an EC role, not a target (a P-256 request against a role
holding 384 is refused outright, "role requires a minimum of a 384-bit
key", never downgraded), so `pkg/apply` writes a P-384 leaf role with
`key_bits` 256 (`apply.LeafKeyBits`): it signs a P-256 AND a P-384 leaf,
which is what a first certificate from a default cert-manager
`Certificate` (see `charts/openbao-consumers`, default P-384) or a
fixed-curve client such as a CSI driver both need. A role declared P-256
also carries 256, and a P-521 role keeps 521; the role never accepts an
RSA key. A credential role (`db-client` and its kind, a person's own
client certificate) is not a workload leaf and keeps its exact curve. `global.additionalLeafKeyCurves` still allow-lists a leaf role
whose declared curve is not `keyCurve`, and `Validate` refuses any leaf
curve that is neither `keyCurve` nor in that list.

## The two-phase ceremony

Every domain intermediate (and every environment's root-signed CA) is
signed exactly once, offline, from a CSR OpenBAO produces and a template
this package derives from the contract:

1. **Phase A -- additive only.** Before anything is signed, the mount and
   the unsigned key must already exist so OpenBAO can produce a CSR
   ([pkg/apply](../pkg/apply)'s desired state cannot declare an `External`
   issuer that has nothing to import yet -- `SignedChain` is called
   synchronously for every `External` issuer while the program builds its
   resources). A consumer therefore creates the mount and the CSR OUTSIDE
   the generic `apply.Deploy` path the first time, with
   `apply.BootstrapEnvironmentCA` (`MountExists: false` reaching a
   root-signed CA from a cold start, with no prior issuing CA at all;
   `true` for an environment moving from a shared domain intermediate's
   issuing CA to its own root-signed one, where the mount already
   exists), exports the CSR it returns as a Pulumi output, and stops
   there. It registers the mount and the request under the names
   `Deploy` will give them (`<namespace>-<mount>` and `<issuer>-csr`), so
   phase B adopts both with no create and no delete; pass the same
   `Options.Rename` to both. Given the provider `Deploy` returned
   (`Result.Provider`), both wait for the namespace they go into when
   that `Deploy` creates it, so one program can make a party's namespace
   and its pending domain's mount on the same fresh apply.
2. Someone runs `Contract.DNSIntermediateSpec` / `URIIntermediateSpec` /
   `EnvironmentCASpec` to build the `ceremony.IntermediateSpec`, then
   `ceremony.PrepareIntermediate` + `--print-template` to review the exact
   certificate and its hash, and once confirmed, `ceremony.SignIntermediate`
   with the KMS root, after the key, role, regions and generation have been
   cross-checked against the custody outputs ([the custody
   cross-check](#the-custody-cross-check)). The result is committed under
   `ArtifactDir`, next to its `.attempt` reservation.
3. **Phase B -- the artifact gates everything downstream.**
   `Contract.LoadSignedIntermediate` proves the committed artifact against
   the contract and the committed root, offline, and returns the chain
   `pkg/apply` imports through an `External` issuer's `SignedChain`
   callback. `IntermediateSigned(spec)` is the gate: nothing that depends
   on this intermediate (an environment issuing CA below it, a leaf role,
   a trust bundle entry) should render until it reports `true`.

```go
contract, err := pki.Load("private-pki.yaml")

// Phase B, once the CSR from phase A has been signed and committed:
spec, err := contract.DNSIntermediateSpec("private", "example-root-2026-01")
signed, err := contract.LoadSignedIntermediate(spec)
// signed.ChainPEM is what pkg/apply's Options.SignedChain returns for
// this issuer; signed.Proof is one line per property re-derived and
// checked, for an installer's log.
```

**Moving a role in place, not replacing it.** When an environment moves
from a shared intermediate's issuing CA to its own root-signed one, its
identity role still signs the same shape of leaf -- the SAME OpenBAO
object, `<mount>/roles/<role>` -- only under a different issuer.
`pkg/apply`'s own resource-naming scheme derives a role's Pulumi logical
name from the issuer it signs with
(`apply.PKIRoleResourceName(issuer, role)`), so pointing the role at the
new issuer, with nothing else, changes that name: Pulumi registers a NEW
logical resource for it and, seeing the OLD one no longer declared,
deletes it -- and the delete reaches the same OpenBAO path the create
just wrote, since the role's own name (as OpenBAO sees it, not the
Pulumi logical one) never changed. `apply.EnvironmentCARoleRename(oldIssuer,
newIssuer, roleNames...)` returns the `Options.Rename` entries that
prevent this -- merge them with `apply.ComposeRename` into whatever
Rename a caller already builds. Pass `oldIssuer = ""` for an environment
reaching its root-signed CA from a cold start: there is no prior role to
move, and `EnvironmentCARoleRename` returns nil.

The root itself is a one-time ceremony
(`Contract.RootSpec` + `ceremony.CreateRoot`), never repeated for an
existing generation: `CreateRoot` re-verifies an existing artifact instead
of signing again, so a rerun (a redeploy, a new team member's first apply)
is always safe.

### The custody cross-check

`openbaoctl pki sign-root`, `sign-intermediate` (which also signs an
environment's own CA, `--environment`/`--zone`) and `sign-emergency-server`
take the key, the role and the profile as flags, so a mistyped ARN, a
generation's neighbour or a key in the wrong region would otherwise reach
KMS. With `--contract` they therefore check the flags against the
**custody outputs** the custody side publishes -- a public YAML file
(`pki.LoadCustodyOutputs`; the shape `pkg/custody`'s Pulumi exports
naturally take) synced next to the contract:

```yaml
adminRoleArn: arn:aws:iam::111122223333:role/root-admin
ceremonyRoleArn: arn:aws:iam::111122223333:role/root-ceremony
generations:
  example-root-2026-01:
    alias: alias/private-pki/root/example-root-2026-01
    primaryKeyArn: arn:aws:kms:eu-central-1:111122223333:key/mrk-...
    primaryRegion: eu-central-1
    replicaKeyArn: arn:aws:kms:eu-north-1:111122223333:key/mrk-...
    replicaRegion: eu-north-1
    ceremonyRoleArn: arn:aws:iam::111122223333:role/root-ceremony
```

```sh
openbaoctl pki sign-intermediate --contract private-pki.yaml --generation example-root-2026-01 \
  --trust-domain private --csr private.csr --custody-outputs custody-outputs.yaml \
  --print-template
```

`--custody-outputs FILE` verifies, offline and before anything is reserved
or signed (`Contract.VerifyCustody`), and refuses with both sides named on
the first disagreement:

- the outputs are consistent with themselves: two different IAM roles (admin
  and ceremony) in one account; per generation an alias ending in the
  generation ID, two different regions, a multi-region key in each that is
  the same key, in the roles' account, with the stack's ceremony role;
- the generation being signed under has its custody in the outputs' account
  (a file speaks for ONE account: with one root per party, each party's root
  in its own account, pass the file of the account the generation is in;
  `Contract.GenerationsInAccount` lists them);
- every generation the contract authors in that account is published, and
  no other one is;
- for every authored generation: the key's account is the authored
  `custody.accountId`, the primary region is `custody.region`, and the
  replica region is `custody.disasterRecovery.region` (when the contract
  states one);
- the key about to sign -- `--key-arn`, or the committed root artifact's --
  is exactly the published primary key of `--generation`, and so is the
  root artifact's `keyArn`;
- `--role-arn`, when given, is the published ceremony role, and
  `--aws-profile`, when given, is the contract's `custody.profile`. Neither
  needs to be given: the published role and the authored profile are used
  when it is not, so the command cannot sign with a role or profile of its
  own choosing.

What was verified is printed with the template review (`--print-template`
needs no credential, and neither does this check) and again with the signing
result, and the rerun line `--print-template` prints repeats the flag. The
template hash flow is unchanged: the hash is over the certificate, not over
this check.

The check is **required** with `--contract`, because a contract always
declares custody. `--skip-custody-check "<reason>"` signs without it (a
drill on a scratch account, custody outputs not synced yet); the reason must
not be blank, is printed with the review as `custody check: SKIPPED`,
repeated in the rerun line, and logged as a warning when signing. It is
recorded in the terminal and the log of the ceremony, not in the artifact
(an artifact has no room for it, and its content is what the hash covers),
so name the reason in the commit that adds the artifact. The two flags
exclude each other. `--hierarchy` declares no custody, so both flags are
refused there rather than ignored.

## Break-glass

`Contract.EmergencyServerSpec(generationID, dnsName, notBefore)` derives
the break-glass declaration for the one moment OpenBAO cannot issue its own
serving certificate: the generation must be `active` AND already in
`migration.trustedGenerations` (a leaf of a root nobody trusts restores
nothing), and `dnsName` must sit under a `dns` trust domain that
`requireTrusted`. Nothing is ever committed to the artifact directory for
this leaf -- see [ceremony.md](ceremony.md#break-glass) for the signing
steps.

## Deriving the desired state

```go
contract, err := pki.LoadFS(cfg.Content, "private-pki.yaml", "cfg")

derivation, err := contract.Derive([]pki.Environment{{
    Name:  "dev",
    Zones: map[string]string{"private": "dev.example.internal", "origin": "dev.example.com", "identity": "dev.example.internal"},
    Catalog: map[string][]string{pki.CatalogKey("origin", "origin"): originHosts},
    PendingCAs: nil,
}})

err = derivation.Apply(desired) // a *model.Desired
```

`Derive` needs what a contract does not author: per environment, the value
each trust domain substitutes for `{zone}` (`Environment.Zones`, keyed by
trust domain), the allowed names of every `catalog` role
(`Environment.Catalog`, keyed by `pki.CatalogKey(domain, role)`; an empty
answer is refused -- a role that could sign nothing), and the URI domains
whose root-signed CA for that environment is not committed yet
(`Environment.PendingCAs`; nothing is derived for one, and its mount and
key come from `apply.BootstrapEnvironmentCA` until the artifact exists).
A trust domain reaches the environments it lists: a URI domain lists them
always, a DNS domain optionally (`environments`), and a DNS domain that lists
none reaches every environment, as every DNS domain did before the list
existed. An environment needs a zone only for the domains that reach it, and
one a domain does not reach gets no issuing CA, roles or mount of it; the
domain intermediate is one either way, in the root namespace. Each domain
derives under the root generation it names (`rootGeneration`), which must be
active; several generations may be active at once, one root per party, and an
empty `rootGeneration` means the one active generation (it is required when
several are). It refuses a domain declared below a generation that is not
active, and a zone
that is not a lower-case DNS name, is not its domain's suffix or under it,
or falls outside the intermediate's name constraint. In a name-constrained
domain it also refuses a zone equal to the whole suffix, two environments
with one zone, and one zone under another's: their issuing CAs would
overlap, and a zone that nests with a constraint entry beside the suffix.
`Validate` requires each suffix to be a lower-case DNS name and each
constraint entry beside it to lie outside it. It refuses two DNS domains
whose suffixes or constraint entries are equal or nested, and a `static`
pattern that is equal to, under or above another DNS domain's suffix or
entry; the derivation refuses a `catalog` name the same way, with a leading
`*.` dropped. A declared predecessor and successor are the one exception:
their names are equal by rule, and each is not "another" domain to the
other (see "A successor domain, for rotating an intermediate"). A role's names need not sit under its own suffix: an
unconstrained domain's roles are its only fence.

`DeriveWith` takes `DeriveOptions` as well. `PendingDomains` names the DNS
domains whose intermediate the root has not signed yet. Such a domain
derives no authority and nothing in any environment, so no environment needs
its zone. It derives a `PendingIntermediate` in `Derivation.Pending`: its
domain mount's path, description and lease, and its key's name and subject.
That is phase A of its ceremony, which `apply.BootstrapEnvironmentCA`
registers in root under the names `Deploy` later adopts. A pending domain
needs a domain mount of its own, and is never another domain's predecessor. `Derive` is `DeriveWith` with no options.

The result is a `Derivation`: `Domains` (the domain intermediates, `external`
issuers whose committed artifact is at `ArtifactPath`) and `Issuing` (each
environment's issuing CA with its leaf roles and credential roles), and the
model's mounts built from them --

- `RootMounts()`: one mount per `domainMount`, the first authority creating
  it and the rest joining it as further issuers; the intermediate's lease is
  its lifetime.
- `EnvironmentMounts(env)`: the environment's `issuingMount`s; a mount's
  lease bounds are the longest default and longest maximum any role on it
  declares.
- `Apply(desired)`: adds both to a `model.Desired`. A mount the desired
  state already holds -- the mount a retiring chain lives in, while both are
  trusted -- keeps its own description, lease bounds and default issuer and
  receives the derived issuers and roles after what it has.

Each derived issuer carries the name constraint its shape implies (DNS or
URI subtrees, and no IP address at all), `signedBy` its domain intermediate
or `external` when the root signs it, and every derived role names its
issuer. Because the names come only from the contract, a consumer that
applies the result is registered under the names its contract spells; the
example estate's derivation is
[`pkg/pki/testdata/derive-estate.yaml`](../pkg/pki/testdata/derive-estate.yaml).

### Reading a contract from a file system

`Load` reads from disk. `LoadFS(fsys, name, dir)` reads the contract from a
file system that is not the working directory -- an embedded configuration
tree -- where `dir` is that file system's root relative to the working
directory (`cfg` for a repository that keeps its configuration in `cfg/`).
`ArtifactPath` still names paths a command run from the repository root can
open (`cfg/pki-roots/...`), while `TrustAnchors`, `IntermediateSigned` and
`LoadSignedIntermediate` read the committed artifacts through `fsys`, so a
render and a ceremony agree on one fact from one file. `LoadSignedIntermediateAt`
proves the artifacts of a checkout on disk instead.

### Adopting a deployed estate: the schema stays at version 1

Everything above is additive: every field is optional, and a contract that
validated before validates and derives the same now. The schema version is
therefore unchanged. An estate that already has its own contract file maps
it by field, not by rewriting anything it has signed:

- one map of trust domains becomes the two lists (`trustDomains.dns[]` with
  a `name`, `trustDomains.uri[]`), and the per-domain fixed shape becomes
  what the domain declares;
- `permittedDNSDomains` is `permittedDnsDomains`, `minimumTLSVersion` is
  `minimumTlsVersion`; a root's `artifactPath` becomes the contract's
  `artifactDir` (its `<generation>.yaml` name is fixed);
- a name source `cluster-local` is `static` and `gateway-catalog` is
  `catalog`;
- an existing serial label is `serialNamespace`, existing artifact names are
  `environmentCA.artifactPattern`, and existing issuer names are
  `environmentCA.issuerNamePattern` and the domain intermediates' own
  `name`; existing mounts and their descriptions are `domainMount`,
  `issuingMount` and the description templates.

## Trust anchors and the distributed bundle

`Contract.TrustAnchors()` resolves `migration.trustedGenerations` to the
committed root certificate of each one, re-deriving and checking every
public property (self-signed, subject, fingerprint) rather than trusting
the file on the strength of its path. This is the one list a distributed
trust bundle (a `ConfigMap`, a `Secret`, a client's own trust store) should
be built from -- a generation named in the contract before its ceremony ran
is a promise nothing can keep, so `TrustAnchors` fails rather than
returning an incomplete bundle.

### Roots authored elsewhere: `migration.trustedExternal`

A party that holds its own root keeps its contract, key and ceremony in
its own repository ([ceremony.md](ceremony.md), `sign-root`). Verifiers
that live elsewhere still need that root in their bundle, so a contract
may trust it without authoring it:

```yaml
migration:
  trustedGenerations: [example-root-2026-01]
  trustedExternal:
    - name: vendor-b-private-root-2026-12   # how the anchor is filed
      certificate: external/vendor-b.pem    # under artifactDir
      sha256: 4F0C...                       # the certificate's SHA-256 (DER), hex
```

An external anchor signs nothing here, and nothing here is declared under
it unless a DNS trust domain names it in `externalRoot` ([below](#a-domain-under-an-external-root-imported-by-the-party);
ADR 0010 narrows ADR 0009 for those roots alone). Nothing about it is
re-derived from this contract, so `TrustAnchors`
holds the file to the shape every authored root has, and refuses it
unless it is:

- a regular file, committed in place: a symlink as the file, or as any
  directory on the way to it under the artifact directory, is refused;
- exactly one PEM certificate whose SHA-256 is the pinned one;
- not expired;
- an ECDSA P-384 key, signed with ECDSA SHA-384;
- a CA whose key usage is exactly certificate signing and CRL signing;
- its own issuer, compared as the encoded names, and verifying under its
  own key;
- a certificate not already trusted: one that is an authored root, or
  another external entry, is refused rather than distributed twice.

The external anchors follow the authored ones in the bundle, in the order
given. `Validate` checks the list whatever else the contract leaves out,
and refuses a name that is an authored generation, a duplicate name, one
digest under two names, a path outside the artifact directory, and a
digest that is not 64 hex digits.

### A domain under an external root, imported by the party

A DNS trust domain may be declared under a `migration.trustedExternal`
root instead of an authored generation
([ADR 0010](decisions/0010-successor-and-imported-intermediates.md),
decisions 2 and 4). The party that holds the root signs the domain's
intermediate in its own repository and imports it itself; nothing of it is
committed here.

```yaml
migration:
  trustedExternal:
    - name: vendor-b-root-2026-12
      certificate: external/vendor-b-root-2026-12.pem
      sha256: 4F0C...
trustDomains:
  dns:
    - name: vendor-b
      suffix: vendor-b.private
      externalRoot: vendor-b-root-2026-12   # instead of rootGeneration
      namespace: vendor-b                    # required with externalRoot
      domainIntermediate:
        name: vendor-b-intermediate-2026-12
        maxPathLen: 1                        # 1 or more: an issuing CA sits below
        permittedDnsDomains: [vendor-b.private]
        # ...
```

`Validate` refuses an `externalRoot` beside a `rootGeneration`, one that
names an authored generation (declare the domain under it with
`rootGeneration`) or no `trustedExternal` entry, one without a
`namespace`, and an intermediate `maxPathLen` below 1. The root's own
lifetime and path length are the certificate's, so they are checked when
the import is verified, not here.

The lifecycle:

1. **The server owner's run** makes the mount, the key (`internal`) and the
   request, as for any pending domain (phase A of
   [the two-phase ceremony](#the-two-phase-ceremony)), in the domain's
   namespace, and exports the request under the domain's request output
   (`stack.Options.DomainCSROutputs`).
2. **The party** signs that request with its own root in its own
   repository, where its own contract declares the same domain (same name,
   suffix and intermediate template) under its authored root generation:
   `openbaoctl pki sign-intermediate --contract`, committed there.
3. **The party imports** it into the domain's mount through its own login
   to its own namespace: `openbaoctl pki import-intermediate`
   ([ceremony.md](ceremony.md#import-intermediate-a-party-imports-its-own-intermediate)).
   With `PKI.VendorDoors`, that login is the namespace's door, and while the
   domain is pending its policy grants on the domain's mount exactly what
   the import does: `read` of `<mount>/key/<intermediate name>` (the key
   it pairs the certificate with before writing), `update` of
   `<mount>/intermediate/set-signed`, and `read` and `update` of
   `<mount>/issuer/+` (the issuers set-signed makes, the one it names,
   and the read-back). Nothing else of the mount, nothing of another
   mount or namespace, no issuing mount (none exists yet). Once the import
   verifies, the domain is a PKI mount of the namespace and the door's
   grant is every party door's.

   A party namespace whose domains are all pending under a root the
   server owner authors (none under an external root) gets no door at
   all: no `PKI.VendorDoors` mount, role or policy there. The server owner
   signs and imports those intermediates itself, so the party has nothing
   to do yet, and a door would grant nothing; since the doors are one
   setting for every party, such a policy would fail the model for every
   party's door. Once one of those domains is signed and live, its mount
   is the namespace's and the door appears, with every party door's grant,
   on the next run. A door that would grant nothing for any other reason
   is still refused.
4. **The server owner's next run reads it back before it builds the desired
   state** (`stack.ReadImports`, with its own login: `apply.LoginServer`)
   and verifies it (`Contract.VerifyImported`): it chains to the pinned
   root and to nothing else; the issuer's `key_id` is the mount's key of
   the intermediate's name, that key's subject key identifier is the
   certificate's public key's, and the certificate's public key is the
   request's -- the request this stack exported, as its own state holds it
   (the caller passes it in, from the stack's request output); and its
   profile is the declared one: a CA with the declared path length, key
   usage exactly certificate and CRL signing, the declared subject, critical
   name constraints equal to the declared ones with every IP range
   excluded, no alternative name, ECDSA P-384 with SHA-384, a validity
   inside the root's, no longer than `lifetimes.domainIntermediate`, and
   valid now. A domain that verifies is passed as
   `PKI.ImportedDomains` (`DeriveOptions.ImportedDomains`) and derives in
   full; any other stays pending and derives nothing.

Verified, the domain's intermediate is an **imported** issuer in the model
(`model.PKIIssuer.Imported`): the key and its request are registered as for
any intermediate, the certificate import (`set-signed`) is not -- the party
made it -- and everything after it is: the issuer's name and usage, the
mount's default issuer, URLs, CRL and tidy, and the issuing CAs it signs
inside OpenBAO in each `<namespace>/<env>`. Their organization is the
intermediate's own (the derivation does not read the external root's
certificate). The pending and the imported domain register the mount and the
request under the same names with the same inputs, so verifying it creates
and deletes nothing.

**A domain that verified once does not return to pending on its own.** If a
run finds its certificate missing or failing verification while any of its
issuing CAs exists in an environment it reaches, `ReadImports` fails the
run rather than build the domain as pending, which would delete them. Going
back to pending is a reviewed change to the inputs. A read that fails is an
error too, never a pending domain -- but a namespace or mount that does
not exist yet is no failure: the first run reads before its own apply
creates the party namespace and the mount, OpenBAO answers 404
(`namespace not found`, or no route for the mount; 2.6 and 2.7 alike), and
the domain is pending under the same guard. A domain under an external root is never
listed in `PKI.PendingDomains` / `DeriveOptions.PendingDomains`: whether it
is pending is read from the server.

The cost: the domain is live one run after the party's import, and a
preview of a contract with such a domain needs the server reachable.

## What this package deliberately does not do

- **No estate-specific glue.** Which environments exist, which AWS
  account's Pulumi stack output resolves to a generation's KMS key ARN, what
  zone an environment has and what names an external catalog supplies (the
  inputs of `Derive`) -- all of that is a consuming estate's own
  configuration, read by the program that calls this package. `pkg/pki` only carries the invariants that hold
  for ANY estate's private PKI.
- **No fixed role list.** A DNS trust domain may declare any set of roles;
  this package does not require an estate to offer exactly some fixed list
  in some fixed order. An estate that wants that as a POLICY (its own
  cross-validation, on top of `Validate`) is expected to enforce it in its
  own thin wrapper, the same way `Global.AdditionalLeafKeyCurves` lets a
  contract admit an exception without this package silently allowing every
  curve everywhere.
- **No OpenBAO login, no Pulumi resource, no policy.** `Derive` produces
  the PKI half of a desired state ([pkg/model](../pkg/model)); applying it
  ([pkg/apply](../pkg/apply)), the login cert-manager (or anything else)
  signs in with, and which groups may sign with which role are the calling
  program's. See [model.md](model.md) and [ceremony.md](ceremony.md).

See [adoption.md](adoption.md#adopting-an-existing-ceremony-and-custody)
for adopting a hierarchy that predates this package, and CHANGELOG.md for
what changed release to release.
