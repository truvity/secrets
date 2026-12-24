# 0010 — Successor intermediates, intermediates a party signs and imports, and several identity domains per environment

**Status:** Accepted
**Date:** 2026-12-01

Accepted 2026-12-01 by the owner, with three points confirmed: this record narrows ADR 0009 rather than superseding it; a successor may sit in its predecessor's party namespace (only the mounts must differ); and a run that cannot verify an already-imported intermediate fails rather than falling back to pending.

## Context

Three gaps in the PKI contract stop a chain from being replaced without an
issuance outage, and a party from hanging its own domain below its own root
without the server owner's repository carrying the party's artifacts.

**An intermediate cannot be rotated in place.** `TrustDomains.dnsApart`
(`pkg/pki/validate.go`) refuses two DNS trust domains whose suffixes or
name-constraint entries are equal or nested: that is ADR 0006's separation,
and it is right between parties. It also refuses the one legitimate overlap,
the successor of a live domain. The only path left is to re-point the live
domain at a new root generation. Its new artifact is not committed yet, so it
must be listed as pending, and a pending domain derives nothing in any
environment (`DeriveWith`, `pendingDomains`): its issuing CAs, roles and
cert-manager logins drop out of the desired state. Every issuer in every
environment the domain reaches stops signing until the new intermediate is
signed and imported. [trust/hierarchy.md](../trust/hierarchy.md) step 4 asks
for "a new domain intermediate under the new root" beside the old one; the
contract cannot express it.

**An intermediate under another party's root needs that party's artifact
here.** ADR 0009 lets a contract trust a root authored in another repository
(`migration.trustedExternal`, pinned by SHA-256), and says that root "signs
nothing here and nothing here is declared under it". A party that holds its
own root and wants its own domain on this server must therefore either be
the one that applies the domain (and so hold this repository's contract and
custody), or hand its signed intermediate to this repository, where
`apply.Deploy` imports every committed domain artifact through
`intermediate/set-signed`. Both make the server owner's repository part of
the party's ceremony.

**One workload-identity domain per environment.** The library validates any
number of URI trust domains, but everything around it assumes one:
`estate.PKI.Identity` names a single URI domain, its per-environment value is
the cluster's private zone (`pkiEnvironment`), `PKI.Signed` is keyed by
environment alone, `stack.Deploy` bootstraps that one domain's environment
CAs under one `EnvironmentCSROutput`, and `EnvironmentCA.IssuerNamePattern`
substitutes `{environment}` only, so two generations of an adopted CA cannot
both carry their legacy-style names. Consumers built on that shape refuse a
second URI domain. A trust-domain move (a new SPIFFE trust domain name, or
the same name under a new root) needs both CAs trusted at once and a cut
cluster by cluster.

The constraints that ruled answers out before they were compared:

- No step may leave an environment without a signing issuer for a domain it
  uses today.
- The server owner never holds a party's root key, and its repository never
  becomes the place a party's ceremony is recorded.
- A party's token stays inside its own namespace (ADR 0008).
- Nothing the server owner's run reads from outside its own state is trusted
  for what it says; it is trusted for what verifies.

## Decision

### 1. A successor domain for rotation

A DNS trust domain may declare itself the **successor** of one live DNS
domain with the same suffix:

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

- The successor is a domain like any other: its own name, its own domain
  mount and issuing mounts (the defaults, `pki-<name>`, already differ; an
  authored `domainMount` or `issuingMount` equal to the predecessor's is
  refused), its own issuer names (`domainIntermediate.name`, and therefore
  `<name>-<environment>` for each issuing CA), its own cluster issuer, and
  its own pending-then-signed lifecycle (ADR 0006). It may sit in the
  predecessor's party namespace or another one; it may name the same or
  another root generation.
- `dnsApart` and `rolesApart` admit exactly the declared pair: the
  successor's suffix and name-constraint entries must **equal** the
  predecessor's (not merely nest), and nothing else about separation
  changes. Every third domain is still kept apart from both, and the
  derivation's catalog check treats the pair as one domain.
- `successorOf` names a DNS domain of the same contract that is not itself a
  successor and has no other successor: one rotation at a time per domain.
  A domain named as a predecessor may not be listed as pending.
- The walk is four changes: add the successor (pending, phase A); commit or
  import its signed intermediate (it derives in full beside the
  predecessor, both issuing in every environment it reaches); switch
  consumers' issuers to the successor's cluster issuer, environment by
  environment; once the predecessor's last leaf has expired, remove the
  predecessor (a protected, reviewed delete, as
  [trust/hierarchy.md](../trust/hierarchy.md) "Retiring a CA safely" asks)
  and drop `successorOf` in the same change. The successor keeps its name.

### 2. An intermediate signed under an external root, imported by the party

A DNS trust domain of this contract may be declared under a
`migration.trustedExternal` root instead of an authored generation:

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
        permittedDnsDomains: [vendor-b.private]
        # ...
```

The work splits by who holds what:

1. **The server owner's run** makes the mount, the key (generated inside
   OpenBAO, `internal`) and the certificate request, exactly as a pending
   domain today (`PendingIntermediate`, `apply.BootstrapEnvironmentCA`), and
   exports the request under the domain's request output
   (`stack.Options.DomainCSROutputs`).
2. **The party** signs that request with its own root in its own
   repository: its own contract declares the same domain (same name,
   suffix, intermediate template) under its authored root generation, and
   `openbaoctl pki sign-intermediate --contract` reviews and signs it there,
   committing the artifact there.
3. **The party imports** the signed certificate into the domain's mount in
   its own party namespace, through its own login to that namespace (the
   door of ADR 0008, which already grants the import and the issuer
   objects), with `openbaoctl pki import-intermediate` (decision 4). Nothing
   of it is copied into this repository and the server owner takes no part.
4. **The server owner's next run reads** the certificate from the mount
   (the issuer named `domainIntermediate.name`) and derives the domain's
   issuing CAs only after verifying that:
   - it chains to the pinned external root (the certificate
     `TrustAnchors` already re-verifies by digest), and to nothing else;
   - its public key is the key OpenBAO generated for that mount: the
     issuer's `key_id` is the mount's key named `domainIntermediate.name`,
     and the certificate's SubjectPublicKeyInfo equals that of the request
     this run's own state holds for the key;
   - its profile matches the declared domain: CA with the declared path
     length, key usage exactly certificate and CRL signing, the declared
     subject, critical name constraints equal to the declared ones (and IP
     ranges excluded), ECDSA P-384 with SHA-384, a validity inside the
     root's and no longer than `lifetimes.domainIntermediate`, not expired.

   Until all three hold, the domain stays pending and derives nothing. The
   check runs before the desired state is built, so the derivation's shape
   (pending or signed) is fixed before anything is registered.

Once verified, the domain's issuer is an **imported** issuer in the model:
the key and request are registered as today, the certificate import is not
(the party made it), and everything after it is — the issuer's name and
usage, the mount's default issuer, URLs, CRL and tidy, and the issuing CAs
the intermediate signs inside OpenBAO in each `<namespace>/<env>`.

A domain that has verified once does not return to pending on its own: if a
later run finds the certificate missing or failing verification while the
domain's issuing CAs exist, the run fails rather than derive the domain as
pending, which would delete them. Going back to pending is a reviewed change
to the inputs, like any other removal.

ADR 0009's "nothing here is declared under it" holds for every external root
that no domain names in `externalRoot`; this record narrows it for the ones
that do.

### 3. Several workload-identity domains per environment

URI trust domains may be several per environment, each under its own root
generation, so a trust-domain move can overlap: both CAs trusted, then a
cluster-by-cluster cut, then the old one retired.

- **Zone source.** Each URI domain that `pkg/estate` builds names where its
  per-environment value (`{zone}`, the SPIFFE trust domain) comes from:
  `private` (the cluster's private zone, today's only behaviour) or `zones`
  (the cluster's `Zones`, keyed by the domain's name, as further DNS domains
  already are).
- **Names carry the generation.** `EnvironmentCA.IssuerNamePattern` accepts
  `{generation}` beside `{environment}`, as `ArtifactPattern` already does,
  so two generations of an adopted CA keep distinct, recognisable issuer and
  key names. The existing uniqueness of issuer names across the contract
  (`claimName`) keeps two domains from colliding.
- **Estate inputs.** `estate.PKI` takes a list of identity domains, each
  with its zone source and its own per-environment signed state; the
  existing `Identity` and `Signed` remain the first entry's spelling.
  `stack.Options` takes one environment-request output per identity domain.
- **No separation between URI domains.** Two URI domains may constrain one
  environment's CA to the same trust domain (a root rotation) or to
  different ones (a move). That is the point of the overlap; each still
  constrains its own CA to exactly one value.

### 4. `openbaoctl pki import-intermediate`

The party's import is one command, run from the party's repository with a
token from its own login to its own namespace:

```text
openbaoctl pki import-intermediate \
  --contract private-pki.yaml \
  --trust-domain vendor-b \
  --certificate <artifact or PEM> \
  [--address https://openbao.example.private] [--server-namespace vendor-b] \
  [--verify-only]
```

- It loads the party's own contract, finds the domain, and refuses a
  certificate that fails the same checks as decision 2 (chain to the
  contract's own root, profile of the declared domain), and a mount whose
  key named `domainIntermediate.name` does not hold the certificate's
  public key: it reads the key before it writes anything.
- It writes `<mount>/intermediate/set-signed` with the certificate and its
  root, names the imported issuer `domainIntermediate.name` with the usage
  every imported issuer has, and does nothing else: no default issuer, no
  configuration, no issuing CA. Run twice with the same certificate it
  changes nothing; with a different certificate under an existing issuer
  name it refuses.
- It prints the certificate's SHA-256 fingerprint, its SubjectPublicKeyInfo
  digest and the root's fingerprint, so the party and the server owner can
  compare them through a channel of their own. `--verify-only` prints the
  same and writes nothing.
- The token comes from the environment (the OpenBAO CLI's), never a flag;
  `--server-namespace` defaults to the domain's `namespace`, and a token
  whose namespace is root is refused.

The library holds it as `ceremony.PrepareImport` (the checks, offline) and a
small writer in `pkg/apply` or `cmd/openbaoctl` (the two API calls), so a
party that wraps the ceremony in its own command calls the same code.

## Consequences

**Migration.** A contract that uses neither `successorOf` nor `externalRoot`,
and an estate with one identity domain, derive byte for byte what they did:
the derive, estate and render goldens do not change. Each mechanism is
opt-in per domain.

**Verification and tests.**

- `pkg/pki`: validation fixtures for each refusal (a successor with a
  nested-but-unequal suffix, a successor of a successor, two successors, a
  successor sharing a mount, `externalRoot` without a namespace, naming an
  unknown or authored root, beside `rootGeneration`); derive goldens for a
  predecessor and successor both live, and for an external-root domain
  pending and verified.
- `pkg/ceremony`: the import checks against a stand-in root, one test per
  property (a certificate from another root, another key, a widened or
  missing name constraint, a longer path length, an over-long validity).
- `pkg/apply` and `pkg/estate/stack` under Pulumi's mocks: an imported
  issuer registers no `set-signed`; a verified domain that later fails
  verification fails the run instead of deleting its issuing CAs; two
  identity domains bootstrap and export apart.
- `conformance/` against a real `bao server -dev`, as `identity_test.go`
  already does for a ceremony-signed intermediate: generate the key in a
  namespaced mount, sign it with a stand-in root outside OpenBAO, import it
  through a token scoped to that namespace with the command's code, read it
  back the way the server owner's run does, and prove the pairing of issuer
  and key, then sign an issuing CA under it. The same test imports a
  certificate for another key and shows the command and the read-back both
  refuse it.

**docs/pki.md** gains `successorOf` (under "Two shapes of trust domain" and
the separation rules of "Deriving the desired state"), `externalRoot` and
the imported lifecycle (in "The two-phase ceremony" and beside
"Roots authored elsewhere", whose "nothing here is declared under it"
sentence is narrowed), `{generation}` in `IssuerNamePattern`, and several
URI domains per environment. [ceremony.md](../ceremony.md) gains
`import-intermediate`; [trust/hierarchy.md](../trust/hierarchy.md) step 4
names the successor domain as the way to do it.

**Security.**

- The party's login reaches its own namespace only (ADR 0008); the import
  grants nothing new to its door. The server owner's run reads the mount
  with its own login and needs nothing of the party's.
- The server owner never holds the party's root key or its custody, and
  never reads the party's repository or stack outputs.
- A forged or mistaken import fails verification: a certificate under
  another root, for another key, or wider than declared leaves the domain
  pending, and derives nothing. A swapped pinned root fails the render, as
  in ADR 0009.
- The pairing check is what makes "the key never left OpenBAO" hold for an
  intermediate this repository did not sign: an issuer whose `key_id` is
  not the mount's own generated key (none, or another) is refused.
- A successor widens nothing: its name constraint must equal the
  predecessor's, so during the overlap two chains can sign exactly the
  names one could.

**Costs.** Each successor is a second set of mounts, keys and cluster
issuers for the length of the overlap, and a further root signature.
An external-root domain is live one run after the party's import, not at
the party's import; the gap is the server owner's next apply. The server
owner's run gains a read of the server before it builds the desired state,
so a preview of such a domain needs the server reachable.

**What this does not cover.** A successor for a URI domain's shared
intermediate (decision 3 is the URI path), rotating the party's own root
(a new `trustedExternal` entry and a successor domain under it), and
retiring a predecessor automatically: removal stays a reviewed change.

## Alternatives considered

- **Re-point the live domain at the new root, with a gap.** The domain is
  pending until the new artifact exists and derives nothing meanwhile: every
  environment it reaches loses its issuing CAs and roles for the gap, an
  issuance outage by construction.
- **For the external root, the server owner's run reads the party's
  repository or contract, or a party stack's output, at apply time.**
  Couples two repositories at run time, makes the server owner's apply depend
  on another account's state being reachable and current, and gives the
  server owner read access it does not otherwise need.
- **The party hands the signed artifact to this repository by pull request,
  pinned by digest, and `apply.Deploy` imports it as today.** A manual
  hand-off on every rotation, the party's ceremony recorded in two
  repositories, and tests that must keep the two copies in step.
- **One URI domain, re-pointed for a trust-domain move.** The same outage as
  the first alternative, for every workload's identity at once.
