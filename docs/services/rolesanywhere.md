# IAM Roles Anywhere

**Protocol:** REST JSON
**Endpoint:** `http://localhost:4566/trustanchors` (SigV4 service `rolesanywhere`)

Floci emulates IAM Roles Anywhere: the control plane (trust anchors, profiles, certificate revocation
lists (CRLs), subjects, the notification settings of a trust anchor, and tags) and the credential
exchange, `CreateSession`, which a workload calls with its X.509 certificate through the
`aws_signing_helper` to obtain the temporary credentials of a role. Every resource is persisted and
isolated by account and region.

## Supported Actions

<!-- floci:actions:start -->
| Action | Description |
| --- | --- |
| `CreateTrustAnchor` | Creates a trust anchor from a PEM certificate bundle or a self-signed repository. |
| `ListTrustAnchors` | Lists trust anchors in creation order, with `pageSize` and `nextToken`. |
| `GetTrustAnchor` | Returns one trust anchor, named by its id, its ARN or its alias ARN. |
| `UpdateTrustAnchor` | Changes a trust anchor's name, source, CRL distribution point flag or alias. |
| `DeleteTrustAnchor` | Deletes a trust anchor and the CRLs imported against it, returning the anchor. |
| `EnableTrustAnchor` | Enables a trust anchor. |
| `DisableTrustAnchor` | Disables a trust anchor. |
| `PutNotificationSettings` | Replaces the notification settings of the same event and channel. |
| `ResetNotificationSettings` | Restores the default notification setting for each key named. |
| `CreateProfile` | Creates a profile with its roles, managed policies, session policy and duration. |
| `ListProfiles` | Lists profiles in creation order, with `pageSize` and `nextToken`. |
| `GetProfile` | Returns one profile, named by its id, its ARN or its alias ARN. |
| `UpdateProfile` | Changes the members of a profile the request names. |
| `DeleteProfile` | Deletes a profile, returning it. |
| `EnableProfile` | Enables a profile. |
| `DisableProfile` | Disables a profile. |
| `PutAttributeMapping` | Replaces the mapping rules of one certificate field. |
| `DeleteAttributeMapping` | Removes the named specifiers of a certificate field, or the whole field. |
| `ImportCrl` | Imports a DER or PEM CRL against a trust anchor. |
| `ListCrls` | Lists CRLs in creation order, with `pageSize` and `nextToken`. |
| `GetCrl` | Returns one CRL, named by its id, its ARN or its alias ARN. |
| `UpdateCrl` | Replaces a CRL's data, name or alias. |
| `DeleteCrl` | Deletes a CRL, returning it. |
| `EnableCrl` | Enables a CRL. |
| `DisableCrl` | Disables a CRL. |
| `ListSubjects` | Lists the subjects that have requested credentials. |
| `GetSubject` | Returns one subject with its credentials and instance properties. |
| `TagResource` | Adds or replaces tags on a trust anchor, a profile or a CRL. |
| `UntagResource` | Removes tags from a trust anchor, a profile or a CRL. |
| `ListTagsForResource` | Lists the tags of a trust anchor, a profile or a CRL. |
| `CreateSession` | Exchanges an X.509 certificate, signing the request, for a role's temporary credentials. |
<!-- floci:actions:end -->

## Behaviour

Resources are regional and named by a UUID. ARNs follow the AWS formats in the request's partition:
`arn:<partition>:rolesanywhere:<region>:<account>:trust-anchor/<uuid>`, `profile/<uuid>`, `crl/<uuid>`
and `subject/<uuid>`. Every `{trustAnchorId}`, `{profileId}` and `{crlId}` path label accepts the UUID,
the resource ARN or the alias ARN (`alias/trust-anchor/<aliasName>`, `alias/profile/<aliasName>`,
`alias/crl/<aliasName>`). An ARN of another account, region or partition names nothing here and is
answered with `ResourceNotFoundException`.

Requests are checked against the constraints of the AWS model (names, alias names, tag keys and
values, `durationSeconds` 900 to 43200, at most 250 `roleArns` and 50 `managedPolicyArns`, at most 50
notification settings with a `threshold` of 1 to 360, the `sourceType` and `certificateField` enums,
`x509CertificateData` up to 204800 characters, `crlData` up to 300000 bytes) and refused with a
`ValidationException` carrying the Smithy message the SDKs expect, every violation listed. A tag set
that would hold more than 200 tags is refused with `TooManyTagsException`. Errors are the REST JSON
shape Floci uses for every service, `{"__type": "<code>", "message": "..."}`.

Every timestamp is ISO 8601, to the second, as the model declares.

- **Trust anchors.** A `CERTIFICATE_BUNDLE` or `SELF_SIGNED_REPOSITORY` source must hold one or more PEM
  X.509 certificates; anything that does not parse is refused. `enabled` defaults to `true` and
  `crlDpRevocationEnabled` to `false`; both are stored and echoed. A new trust anchor carries the two
  default notification settings, `CA_CERTIFICATE_EXPIRY` and `END_ENTITY_CERTIFICATE_EXPIRY`, each
  enabled with a threshold of 45 days on channel `ALL` and configured by the service principal.
  `PutNotificationSettings` replaces the setting of the same event and channel and records the
  caller's account as `configuredBy`; `ResetNotificationSettings` restores the default. Deleting a
  trust anchor deletes the CRLs imported against it.
- **Profiles.** `durationSeconds` defaults to 3600, `enabled` to `true`, `requireInstanceProperties`
  and `acceptRoleSessionName` to `false`. `createdBy` is the ARN of the caller, the account's root ARN
  when the key belongs to no IAM user or role. `sessionPolicy` must be a JSON document.
  `tipConfiguration` is stored and echoed as given. A new profile starts with three attribute
  mappings: `x509Subject` and `x509Issuer` with the specifiers `CN`, `OU`, `O`, `C`, `ST` and `L`, and
  `x509SAN` with `Name/DNS` and `Name/URI`. That default list could not be checked against a live
  account; it is kept in one constant so a correction is a one-line change.
- **CRLs.** `crlData` is base64 in JSON, as the protocol carries a blob, and the content may be DER or
  PEM; data that does not parse as an X.509 CRL is refused. `trustAnchorArn` must name an existing
  trust anchor of the caller, by its ARN or its alias ARN (the model's pattern accepts both); the CRL
  records the anchor's resource ARN. `enabled` defaults to `true`.
- **Aliases.** An alias name is unique per resource type within an account and region; a clash is a
  `ValidationException`. An update that changes the alias records the one it replaced as
  `previousAliasName`, and an empty `aliasName` clears it.
- **Lists.** `pageSize` defaults to 50 and must be at least 1; `nextToken` is opaque and names the last
  item returned, so a page stays resumable when resources are added between requests.
- **Subjects** are written only by the credential exchange: each certificate subject DN that calls
  `CreateSession` is one subject in the trust anchor's account and region, and every call that reaches the
  certificate check adds a credential entry (serial number in decimal, issuer DN, PEM) and an
  instance-property entry (the request's `instanceProperties`), both `failed: true` when the call was
  refused. Each list keeps the latest 20 entries.
- **Tags** use the body shape of the model (`POST /TagResource`, `POST /UntagResource`,
  `GET /ListTagsForResource?resourceArn=`) with a list of `{key, value}` pairs. Trust anchors, profiles
  and CRLs are taggable; a subject is not. The tags are what an `aws:ResourceTag/<key>` condition reads
  under IAM enforcement.

## Vending credentials

`CreateSession` is `POST /sessions?profileArn=<arn>&roleArn=<arn>&trustAnchorArn=<arn>`, signed with the
workload certificate's private key rather than an access key. Point the official credential helper at
Floci:

```bash
aws_signing_helper credential-process \
  --certificate workload.pem \
  --private-key workload.key \
  --trust-anchor-arn "$anchor_arn" \
  --profile-arn "$profile_arn" \
  --role-arn arn:aws:iam::000000000000:role/workload \
  --endpoint http://localhost:4566
```

or wire it into a profile in `~/.aws/config` with `credential_process = aws_signing_helper
credential-process ...` and the same flags.

- **Signature.** The two algorithms the helper uses for RSA and EC keys are accepted:
  `AWS4-X509-RSA-SHA256` (PKCS#1 v1.5) and `AWS4-X509-ECDSA-SHA256` (an ASN.1 DER signature), each over
  the UTF-8 bytes of the SigV4 string to sign, hex encoded. The `Credential` names the certificate's
  serial number in decimal, `SignedHeaders` must include `host` and `x-amz-x509`, and `X-Amz-Date` must be
  within 15 minutes of Floci's clock. A header or certificate that cannot be read is a
  `ValidationException`; a signature that does not verify is an `AccessDeniedException`. The request is
  verified by Roles Anywhere itself, so it is never refused by `floci.auth.validate-signatures` or by IAM
  enforcement as an unknown access key.
- **Resolution.** The trust anchor and the profile are read by their ARNs (resource ARNs, not alias ARNs)
  in the account those ARNs name, in the region the request is signed for; both must belong to the same
  account. An unknown ARN is `ResourceNotFoundException`. A disabled trust anchor or profile, a `roleArn`
  the profile does not list, or a role IAM does not hold is `AccessDeniedException`.
- **Certificate validation.** For a `CERTIFICATE_BUNDLE` anchor, the certificate must chain to one of the
  bundle's certificates through the intermediates in `X-Amz-X509-Chain` (PKIX path validation), be within
  its validity period, not be a CA, and allow `digitalSignature` when it declares a key usage. Every
  enabled CRL imported against the anchor is checked for its serial number; disabling the CRL lifts the
  revocation. For a `SELF_SIGNED_REPOSITORY` anchor, the certificate must be byte for byte one of the
  anchor's certificates and within its validity period. Any failure is `AccessDeniedException`.
- **Session tags.** The profile's attribute mappings turn the certificate into session tags:
  `x509Subject/<RDN>` and `x509Issuer/<RDN>` for each mapped RDN (the first value of each), and
  `x509SAN/Name/DNS` and `x509SAN/Name/URI` for the first DNS and URI subject alternative names. A value
  longer than 256 characters is left out. The subject's common name is the session's `sourceIdentity`.
- **Trust policy.** The role's trust policy must allow the principal `rolesanywhere.amazonaws.com`
  `sts:AssumeRole` and `sts:TagSession`, and `sts:SetSourceIdentity` when the certificate has a common
  name. Its conditions see `aws:SourceArn` (the trust anchor's ARN), `aws:SourceAccount`, the role's own
  tags, and each session tag as `aws:PrincipalTag/<key>`, so
  `"StringEquals": {"aws:PrincipalTag/x509Subject/CN": "workload.example.com"}` pins a role to one
  certificate subject. The trust policy is evaluated whether or not IAM enforcement is on.
- **Session.** `durationSeconds` defaults to the profile's and must be from 900 to the profile's
  `durationSeconds`, and no longer than the role's `MaxSessionDuration`. The session name is the request's
  `roleSessionName` when the profile has `acceptRoleSessionName`, otherwise the certificate's serial number
  in decimal; it must satisfy STS's `RoleSessionName` rules. The session is minted as STS mints an
  `AssumeRole` session, in the role's account, with the profile's `sessionPolicy` as its inline session
  policy and the certificate's tags as its session tags, so `GetCallerIdentity` on the vended keys reports
  the assumed-role ARN and IAM enforcement holds them to the role's policies and the session policy.
  `packedPolicySize` is always 0.

IAM treats Roles Anywhere as any other service: `rolesanywhere` is in the vendored request-resource
table, so an action is checked against the trust anchor, profile, CRL or subject the call names rather
than against `*`, and a tag-conditioned policy reads the tags this service holds. A policy scoped to
a resource ARN matches whether the request names the resource by its UUID, its ARN or its alias ARN.

## Not emulated

- **ML-DSA.** The helper's `AWS4-X509-MLDSA` signing algorithm is refused with a `ValidationException`
  naming it; only RSA and EC certificates can call `CreateSession`.
- **Managed session policies.** A profile's `managedPolicyArns` are stored and echoed but not applied to the
  sessions it vends, as Floci applies no managed session policy to any session, an STS one included.
- **Instance properties.** `requireInstanceProperties` is stored and echoed but not enforced; the
  `instanceProperties` a request sends are recorded on its subject.
- **AWS Private CA.** Floci does not emulate AWS Private Certificate Authority, so an `AWS_ACM_PCA` trust
  anchor is refused with a `ValidationException` saying the `acmPcaArn` cannot be resolved, and no
  certificate issued by ACM PCA can be validated. Use a `CERTIFICATE_BUNDLE` source with the CA
  certificate instead.
- **Notifications.** Notification settings are stored and reported, but nothing is ever emitted to
  EventBridge, CloudWatch or the Health Dashboard.
- **CRL distribution points.** `crlDpRevocationEnabled` is stored and echoed; no distribution point is
  fetched. Only CRLs imported with `ImportCrl` revoke a certificate.
- **Unverified details.** The exact refusal messages, the default attribute mappings, whether a
  `durationSeconds` above the profile's is refused or shortened, and the session name and source identity
  rules come from the credential helper's source and the model rather than from a live account.

## CloudFormation

Three resource types are provisioned through this service, so what a stack creates is what the
Roles Anywhere API serves:

| Type | `Ref` | `Fn::GetAtt` |
|---|---|---|
| `AWS::RolesAnywhere::TrustAnchor` | `TrustAnchorId` | `TrustAnchorArn`, `TrustAnchorId` |
| `AWS::RolesAnywhere::Profile` | `ProfileId` | `ProfileArn`, `ProfileId` |
| `AWS::RolesAnywhere::CRL` | `CrlId` | `CrlId` |

The template's properties become the API's request members and go through the same operations, so
they are validated as the API validates them, and `Enabled` left out means the service default,
`true`. `CrlData` may be the CRL's PEM text or its base64 encoding (of DER or PEM). A profile's
`AttributeMappings` are put with `PutAttributeMapping` after the profile is created; fields the
template does not map keep their defaults.

An update changes each resource in place. Every mutable property is written, so one the template
drops is back at its default (`DurationSeconds` 3600, no managed policies, `CrlDpRevocationEnabled`
and `AcceptRoleSessionName` false), `Enabled` is flipped through the enable and disable operations,
and the tags are driven to the template's set. A notification setting the previous template declared
and this one does not is reset to its default, and an attribute mapping field it no longer maps is
removed. A `SessionPolicy` the template drops stays, as `UpdateProfile` cannot clear one. Changing a
profile's `RequireInstanceProperties`, which the registry marks create-only, replaces the profile, and
a CRL whose `TrustAnchorArn` changes is replaced too, as `UpdateCrl` cannot move a CRL to another
trust anchor. A failed stack update puts each resource back as it was. Deleting the stack deletes the
three; a CRL whose trust anchor was deleted first is already gone and counts as deleted.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `FLOCI_SERVICES_ROLESANYWHERE_ENABLED` | `true` | Enable or disable the service |

## Examples

```bash
export AWS_ENDPOINT_URL=http://localhost:4566

anchor_arn=$(aws rolesanywhere create-trust-anchor \
  --name corp-ca \
  --source "sourceType=CERTIFICATE_BUNDLE,sourceData={x509CertificateData=$(cat ca.pem)}" \
  --query trustAnchor.trustAnchorArn --output text)

aws rolesanywhere create-profile \
  --name workloads \
  --role-arns arn:aws:iam::000000000000:role/workload \
  --duration-seconds 3600

aws rolesanywhere import-crl \
  --name corp-crl \
  --trust-anchor-arn "$anchor_arn" \
  --crl-data fileb://crl.pem

aws rolesanywhere get-trust-anchor --trust-anchor-id "$anchor_arn"
aws rolesanywhere list-tags-for-resource --resource-arn "$anchor_arn"
```
