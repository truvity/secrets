# 0008 — A party's trust domains live in a namespace of its own

**Status:** Accepted
**Date:** 2026-11-26

## Context

ADR 0007 lets each party hang its chains from a root of its own. The
server still held every party's CAs in the same places: the domain
intermediates in root, each environment's issuing CAs in that
environment's namespace. A party's own stack could only apply them with a
token that reaches root and every environment, which is every other
party's CAs too.

The server's namespaces can make that boundary: a token scoped to one
namespace reaches that namespace and the ones below it, nothing beside or
above. OpenBAO has no Sentinel, so a policy cannot let a token create PKI
mounts without letting it create any mount: whoever applies a party's
namespaces must not need `sys/` at all.

## Decision

**Placement.** A trust domain (DNS or URI) may name a `namespace`. Empty
is the root namespace and the environment's own, as before. Named, the
domain's intermediate lives in `<namespace>` itself, and each environment
it reaches gets `<namespace>/<env>`, holding that environment's issuing
CA, its roles, the cluster's auth mount with cert-manager's login, and that
login's policy. A namespace is one lower-case label and may not be an
environment's name. The model holds these as `Desired.Vendors`: each party
namespace, then its children, a child after its parent.

**Two stacks per party namespace, one boundary.** The server owner's stack
makes everything a party's token may not: the namespaces, the empty PKI
mounts, the auth mounts with their roles, the policies and the groups
(`apply.SelectVendorMounts`). The party's own stack writes everything
inside those PKI mounts: the intermediate's key and request, the import,
the issuers, the configuration, the roles and each issuing CA's contents
(`apply.SelectVendor`). Together the two select every resource of the
party's namespaces exactly once, and the party's selection never selects a
resource in root or in another party's namespace. `apply.Resource` carries
the namespace a resource configures, so a selection can say so.

**A login below root.** `apply.Login.Namespace` logs the provider in, and
keeps it working, in one namespace: every namespace argument is then
relative to it, and nothing outside it is registered.

**The party's doors.** The server owner's stack declares one door per party
namespace (`estate.PKI.VendorDoors`), every name of it the estate's: in each
`<vendor>/<env>`, a jwt mount trusting the roster's issuer, with one role
bound to that environment's audience and, as a bound claim on the groups
claim, that environment's groups; its token carries one policy and no
default policy. That policy names the PKI mounts of its own namespace and
nothing else: no other environment, no parent, nothing of `sys/`; it is
for day-to-day work there (roles, configuration). The door in `<vendor>`
itself admits the production environment's groups (an input, intended to
be production for every party) and is the ONE door whose policy spans the
party's tree: the intermediate's mount and every `<vendor>/<env>` PKI mount.
It is for the run that (re)issues the party's issuing CAs in one apply:
the request in the child, the signature at the intermediate, the import
back in the child. Every door grants only what a party's stack does in a
PKI mount, each path exact or one `+` segment deep -- the internal key and
its request, the import, the issuer and key objects, the four
configurations the apply writes, and the roles -- never a leaf (`issue`,
`sign`, an issuer's own `issue`/`sign` paths: cert-manager has its own
login), never a key import (`config/ca`) or an exportable key, never
`sys/`; signing another CA (`root/sign-intermediate`) is on the
intermediate's mount alone. A glob such as `issuer/*` or `config/*` would
reach all of those, so none is used. A role's
bound claims and its no-default-policy are part of the model
(`model.Role.BoundClaims`, `NoDefaultPolicy`).

**Accepted:** production's people can reach the lower environments' CAs
through the intermediate's door, because production outranks them; an
environment's people reach only their own.

**Never deleted by a plan.** A party's namespaces are registered protected:
deleting a namespace takes everything in it, and is slow enough to stick.
Dropping one from the model is refused like dropping any protected
resource.

**The unit rules.** A PKI mount and its contents stay one unit everywhere
but in a party's namespace, where the contents are a unit of their own. The
same holds for a pending domain's phase A (ADR 0006): in root the mount and
its request are one unit, and in a party's namespace the server owner's
stack makes the mount and the party's own stack the key and its request.

**The issuer view.** `estate.IssuerView.Namespace` names the domain's party
namespace, and `ServerNamespace(env)` is what cert-manager's vault issuer
names as `namespace:`; its login role is on the cluster's mount there.

## Consequences

- With no domain naming a namespace, nothing changes: every derive, estate,
  apply and render golden is unchanged, and a selection that ignores
  `Resource.Namespace` selects what it did.
- A party's stack applies with a token that cannot reach root, an
  environment, or another party.
- The server owner's stack must be applied before the party's: the party's
  resources refer to the mounts by their declared paths.
- In `pkg/estate`, the estate's own private, origin and identity domains
  stay in root (the restore check, the identity CAs and the origin names
  rest on them there). Each party's own private, origin and identity
  chains are further domains in the party's namespace, declared beside the
  estate's, never the estate's moved. Moving a domain into a namespace is a
  new intermediate in it, not a move: this decision migrates nothing.
- A party's namespace signs no person's request: a domain in one may not
  declare credential roles, which read their subject from a people's
  mount a party's namespace does not hold. *(Amended 2026-12-02: see
  below.)*
- A party's issuing CA in `<vendor>/<env>` is signed by the intermediate in
  `<vendor>` within one apply: the intermediate's run, logged in at
  `<vendor>` through its door, selects the party's PKI contents
  (`apply.SelectVendor`) and names each child relative to the login.

## Alternatives considered

- **One provider per namespace in one stack.** It would still need a token
  for every namespace in one run, which is the boundary this decision
  exists to make.
- **Flat per-environment mounts in `<namespace>`** (`pki-<env>`) instead of
  child namespaces. Fewer namespaces, but every environment's login and
  policy would share one namespace, and today's mount names and per-
  environment policies would not carry over.
- **Letting the party make its own mounts.** Without Sentinel the policy
  that allows a PKI mount allows any mount, and an auth mount is a door.
- **A hand-off between an environment's run and the intermediate's run**
  (the request out of one stack, the certificate into the other), so no
  door would span the tree. Rejected for now: more machinery for little
  gain, since production's people already outrank the lower environments.

## Amendment (2026-12-02): a party's domain may declare credential roles

The consequence above, that a party's namespace signs no person's request,
is withdrawn. A domain in a party's namespace may declare credential roles
(the roster-authenticated roles that sign a person's own CSR, the common
name their email, the organizational unit pinned by the role).

**Why.** A person's credential for a database belongs to the party that
owns the database, not to the server owner. A party that runs a database
of its own, with a trust domain and an issuing CA of its own, was left to
have its people sign through the server owner's private domain: its people
would then hold certificates from a chain the party does not own, and the
server owner would carry a role per party database in its own namespace.
The reason the prohibition gave was that the roles read their subject from
a mount the party's namespace does not hold. That is true by default and
is repaired by giving it one, not by refusing the roles.

**What changes.** In `pkg/estate`:

- A party's per-environment namespace `<vendor>/<env>` whose issuing CAs
  declare credential roles gets the roster's people-and-jobs login in it:
  the roster's own mount and role (`jwt-roster` and `roster` by default),
  the same audience and claims as an environment's. The login is in the
  namespace that signs, because a credential role reads its subject from
  an auth mount of its own namespace; it is not in `<vendor>`, whose mounts
  are the intermediate's. A person logs in at `<vendor>/<env>` and signs
  there, which a login at a parent of the signing namespace would also
  allow; none is declared.
- A credential role's `subjectMount` must be that mount. Any other is
  refused by name: no such login exists in the party's namespace.
- A project's level groups (`{PKI.DBProjectRole}-{project}-{level}`) sign in
  the namespace of the domain that declares the role, not always the
  private domain's: a group and a policy on that one sign path, admitted
  through the roster's login alone, in each namespace that declares one.
  The shared client role (`PKI.DBClientRole`, optional: empty means the
  estate has none, and then the DBA groups have no signing grant) and the
  DBA groups stay with the private domain, which every estate declares; a role is the project's
  by its name, and the contract has no other notion of ownership.
  A project with a catalog row (`Inputs.ProjectCatalog`: vendor, product
  and customer) is the exception to "by its name": its role is
  `{PKI.DBProjectRole}-{vendor}-{product}-{customer}-{level}`, joined from
  the row's parts and never split, or matched by prefix or substring, so a
  project whose parts contain another's cannot take its grants; `Build`
  refuses two projects that derive one role. Without a row the name is the
  project's, as before (docs/estate.md).
- `Desired.DBRoles()` records each role's namespace, login namespace,
  mount and role, and `IssuerView` names its mount beside its namespace, so
  a consumer renders the sign path and the login.

**What stays.** The party's login still reaches its own namespace only. A
party's own stack and door still do nothing of the roster's login or the
people's groups: they are the server owner's half of the namespace, like
its cluster mount. A domain with no credential roles renders exactly what it
did, and so does an estate with no party domain. A domain that is pending
(unsigned, or under an external root and not yet imported) derives no
issuing CA, so no role of any kind and no login: its credential roles
appear with the domain, as its leaf roles do (ADR 0010).
