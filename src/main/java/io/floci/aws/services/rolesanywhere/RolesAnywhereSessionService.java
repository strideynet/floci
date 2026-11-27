package io.floci.aws.services.rolesanywhere;

import com.fasterxml.jackson.databind.JsonNode;
import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.core.common.SmithyValidationErrors;
import io.floci.aws.core.common.auth.X509SigV4Signature;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.iam.RoleSessionMinter;
import io.floci.aws.services.iam.RolesAnywhereTrustPolicyEvaluator;
import io.floci.aws.services.iam.model.IamRole;
import io.floci.aws.services.rolesanywhere.model.Profile;
import io.floci.aws.services.rolesanywhere.model.TrustAnchor;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * IAM Roles Anywhere's data plane: {@code CreateSession}, which exchanges an X.509 certificate for the temporary
 * credentials of a role.
 *
 * <p>The request carries no access key, so it names its account through its ARNs: the trust anchor and the profile
 * are read in the account their ARNs name, and the session is registered on the role in the role's account. In order,
 * the request's X.509 signature is verified, the trust anchor, the profile and the role are resolved and each must be
 * enabled and allowed, the certificate is validated against the anchor and its enabled CRLs, the certificate's
 * attributes become the session's tags through the profile's attribute mappings, the role's trust policy must allow
 * Roles Anywhere to assume it, tag it and, when the certificate has a common name, set it as the source identity, and
 * the session is minted through {@link RoleSessionMinter} with the profile's session policy. Every request that gets
 * as far as the certificate check is recorded on the certificate's subject, a refused one as failed.
 */
@ApplicationScoped
public class RolesAnywhereSessionService {

    private static final Logger LOG = Logger.getLogger(RolesAnywhereSessionService.class);
    private static final String SERVICE = "rolesanywhere";
    private static final Pattern UUID_PATTERN = Pattern.compile("[a-f0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}");
    static final int MIN_DURATION_SECONDS = 900;

    private final RolesAnywhereService rolesAnywhere;
    private final IamService iamService;
    private final RoleSessionMinter sessionMinter;
    private final RolesAnywhereTrustPolicyEvaluator trustPolicyEvaluator;
    private final RegionResolver regionResolver;
    private final Clock clock;

    @Inject
    public RolesAnywhereSessionService(RolesAnywhereService rolesAnywhere, IamService iamService,
                                       RoleSessionMinter sessionMinter,
                                       RolesAnywhereTrustPolicyEvaluator trustPolicyEvaluator,
                                       RegionResolver regionResolver) {
        this(rolesAnywhere, iamService, sessionMinter, trustPolicyEvaluator, regionResolver, Clock.systemUTC());
    }

    RolesAnywhereSessionService(RolesAnywhereService rolesAnywhere, IamService iamService,
                                RoleSessionMinter sessionMinter,
                                RolesAnywhereTrustPolicyEvaluator trustPolicyEvaluator,
                                RegionResolver regionResolver, Clock clock) {
        this.rolesAnywhere = rolesAnywhere;
        this.iamService = iamService;
        this.sessionMinter = sessionMinter;
        this.trustPolicyEvaluator = trustPolicyEvaluator;
        this.regionResolver = regionResolver;
        this.clock = clock;
    }

    /** A session {@code CreateSession} vended: its credentials, its source identity (or null) and its subject. */
    public record Session(RoleSessionMinter.MintedSession credentials, String sourceIdentity, String subjectArn) {
    }

    /** What the body of a {@code CreateSession} request asks for; every member is optional. */
    private record SessionRequest(Integer durationSeconds, Map<String, String> instanceProperties,
                                  String roleSessionName) {
    }

    /**
     * Serves {@code CreateSession}: {@code request} is the signed HTTP request, the three ARNs are its query
     * parameters and {@code body} its JSON body.
     */
    public Session createSession(X509SigV4Signature.SignedRequest request, String profileArn, String roleArn,
                                 String trustAnchorArn, JsonNode body) {
        Instant now = clock.instant();
        X509SigV4Signature.Verified verified;
        try {
            verified = X509SigV4Signature.verify(request, SERVICE, now);
        } catch (X509SigV4Signature.RejectedException e) {
            LOG.debugv("Refusing CreateSession: {0}", e.getMessage());
            throw e.malformed() ? validation(e.getMessage()) : accessDenied(e.getMessage());
        }
        String region = verified.scope().region();
        List<String> violations = new ArrayList<>();
        requirePresent(trustAnchorArn, "trustAnchorArn", violations);
        requirePresent(profileArn, "profileArn", violations);
        requirePresent(roleArn, "roleArn", violations);
        SessionRequest sessionRequest = sessionRequest(body, violations);
        if (!violations.isEmpty()) {
            throw SmithyValidationErrors.validationException(violations);
        }

        AwsArnUtils.Arn anchorArn = resourceArn(trustAnchorArn, "trustAnchorArn", RolesAnywhereService.TRUST_ANCHOR,
                region);
        TrustAnchor anchor = rolesAnywhere.trustAnchorInAccount(anchorArn.accountId(), region,
                        resourceId(anchorArn))
                .orElseThrow(() -> notFound("Trust anchor " + trustAnchorArn + " not found."));
        AwsArnUtils.Arn parsedProfileArn = resourceArn(profileArn, "profileArn", RolesAnywhereService.PROFILE, region);
        Profile profile = rolesAnywhere.profileInAccount(parsedProfileArn.accountId(), region,
                        resourceId(parsedProfileArn))
                .orElseThrow(() -> notFound("Profile " + profileArn + " not found."));
        String accountId = anchorArn.accountId();
        if (!accountId.equals(parsedProfileArn.accountId())) {
            throw accessDenied("The profile " + profileArn + " and the trust anchor " + trustAnchorArn
                    + " belong to different accounts.");
        }
        if (!anchor.isEnabled()) {
            throw accessDenied("Trust anchor " + anchor.getTrustAnchorArn() + " is disabled.");
        }
        if (!profile.isEnabled()) {
            throw accessDenied("Profile " + profile.getProfileArn() + " is disabled.");
        }
        if (!profile.getRoleArns().contains(roleArn)) {
            throw accessDenied("The role " + roleArn + " is not one of the roles of profile "
                    + profile.getProfileArn() + ".");
        }
        IamRole role = role(roleArn);

        X509Certificate certificate = verified.certificate();
        try {
            RolesAnywhereCertificates.requireTrusted(anchor, rolesAnywhere.crlsOf(accountId, region,
                    anchor.getTrustAnchorArn()), certificate, verified.chain());
            Map<String, String> tags = RolesAnywhereCertificates.sessionTags(profile.getAttributeMappings(),
                    certificate);
            String sourceIdentity = RolesAnywhereCertificates.commonName(certificate);
            Optional<String> refused = trustPolicyEvaluator.refusedAction(role, anchor.getTrustAnchorArn(),
                    accountId, tags, sourceIdentity != null);
            if (refused.isPresent()) {
                throw accessDenied("User: " + ServicePrincipals.of(SERVICE) + " is not authorized to perform: "
                        + refused.get() + " on resource: " + roleArn);
            }
            int durationSeconds = durationSeconds(sessionRequest, profile, role);
            String sessionName = sessionName(sessionRequest, profile, certificate, roleArn);
            String roleAccountId = AwsArnUtils.parse(roleArn).accountId();
            RoleSessionMinter.MintedSession credentials = sessionMinter.mint(role, roleAccountId, sessionName,
                    now.plusSeconds(durationSeconds), profile.getSessionPolicy(), roleAccountId, tags, List.of());
            String subjectArn = rolesAnywhere.recordSubject(accountId, region, certificate,
                    sessionRequest.instanceProperties(), false, now);
            LOG.debugv("Vended a {0}s session on {1} to certificate {2}", durationSeconds, roleArn,
                    certificate.getSerialNumber());
            return new Session(credentials, sourceIdentity, subjectArn);
        } catch (AwsException e) {
            rolesAnywhere.recordSubject(accountId, region, certificate, sessionRequest.instanceProperties(), true,
                    now);
            throw e;
        }
    }

    /**
     * The role {@code roleArn} names, refused as STS refuses an assume of a role it does not hold, with the service
     * as the caller.
     */
    private IamRole role(String roleArn) {
        AwsException denied = accessDenied("User: " + ServicePrincipals.of(SERVICE)
                + " is not authorized to perform: sts:AssumeRole on resource: " + roleArn);
        if (!AwsArnUtils.isArnFor(roleArn, "iam")) {
            throw denied;
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(roleArn);
        String roleName = arn.resource().substring(arn.resource().lastIndexOf('/') + 1);
        IamRole role = iamService.findRole(arn.accountId(), roleName).orElse(null);
        if (role == null || !IamService.roleArnMatches(roleArn, role)) {
            throw denied;
        }
        return role;
    }

    /**
     * The session's length: the request's {@code durationSeconds}, else the profile's, from 900 seconds to the
     * profile's, and never longer than the role's maximum session duration.
     */
    private static int durationSeconds(SessionRequest request, Profile profile, IamRole role) {
        int profileDuration = profile.getDurationSeconds() == null ? RolesAnywhereService.DEFAULT_DURATION_SECONDS
                : profile.getDurationSeconds();
        int duration = request.durationSeconds() == null ? profileDuration : request.durationSeconds();
        String violation = SmithyValidationErrors.outOfRange("durationSeconds", duration, MIN_DURATION_SECONDS,
                profileDuration);
        if (violation != null) {
            throw SmithyValidationErrors.validationException(violation);
        }
        if (RoleSessionMinter.exceedsMaxSessionDuration(duration, role)) {
            throw validation(RoleSessionMinter.MAX_SESSION_DURATION_MESSAGE);
        }
        return duration;
    }

    /**
     * The session's name: the request's {@code roleSessionName} when the profile accepts one, else the certificate's
     * serial number in decimal, held to STS's rules for a role session name.
     */
    private String sessionName(SessionRequest request, Profile profile, X509Certificate certificate, String roleArn) {
        String name = Boolean.TRUE.equals(profile.getAcceptRoleSessionName()) && request.roleSessionName() != null
                ? request.roleSessionName() : certificate.getSerialNumber().toString();
        List<String> violations = sessionMinter.roleSessionNameViolations(roleArn, name);
        if (!violations.isEmpty()) {
            throw SmithyValidationErrors.validationException(violations);
        }
        return name;
    }

    private static SessionRequest sessionRequest(JsonNode body, List<String> violations) {
        Integer durationSeconds = null;
        JsonNode duration = body.path("durationSeconds");
        if (!duration.isMissingNode() && !duration.isNull()) {
            if (duration.isIntegralNumber() && duration.canConvertToInt()) {
                durationSeconds = duration.intValue();
            } else {
                violations.add("Value at 'durationSeconds' failed to satisfy constraint: Member must be an integer");
            }
        }
        Map<String, String> instanceProperties = new LinkedHashMap<>();
        JsonNode properties = body.path("instanceProperties");
        if (!properties.isMissingNode() && !properties.isNull()) {
            if (!properties.isObject()) {
                violations.add("Value at 'instanceProperties' failed to satisfy constraint: Member must be a map");
            } else {
                Iterator<Map.Entry<String, JsonNode>> entries = properties.fields();
                while (entries.hasNext()) {
                    Map.Entry<String, JsonNode> entry = entries.next();
                    if (!entry.getValue().isTextual()) {
                        violations.add("Value at 'instanceProperties." + entry.getKey()
                                + "' failed to satisfy constraint: Member must be a string");
                        continue;
                    }
                    instanceProperties.put(entry.getKey(), entry.getValue().asText());
                }
            }
        }
        String roleSessionName = null;
        JsonNode sessionName = body.path("roleSessionName");
        if (!sessionName.isMissingNode() && !sessionName.isNull()) {
            if (sessionName.isTextual()) {
                roleSessionName = sessionName.asText();
            } else {
                violations.add("Value at 'roleSessionName' failed to satisfy constraint: Member must be a string");
            }
        }
        return new SessionRequest(durationSeconds, instanceProperties, roleSessionName);
    }

    /**
     * The resource ARN of {@code type} a query parameter names, in the Region the request is signed for and its
     * partition. An alias ARN, or an ARN of another type, is malformed here: the credential helper only ever sends
     * resource ARNs. One of another Region or partition names nothing.
     */
    private AwsArnUtils.Arn resourceArn(String value, String member, String type, String region) {
        if (!AwsArnUtils.isArnFor(value, SERVICE)) {
            throw validation("The " + member + " " + value + " is not an IAM Roles Anywhere ARN.");
        }
        AwsArnUtils.Arn arn = AwsArnUtils.parse(value);
        String prefix = type + "/";
        if (!arn.resource().startsWith(prefix)
                || !UUID_PATTERN.matcher(arn.resource().substring(prefix.length())).matches()) {
            throw validation("The " + member + " " + value + " is not the ARN of a " + type + ".");
        }
        if (!arn.region().equals(region) || !arn.partition().equals(regionResolver.partitionForRegion(region))
                || !arn.accountId().matches("\\d{12}")) {
            throw notFound("The " + type + " " + value + " was not found in " + region + ".");
        }
        return arn;
    }

    private static String resourceId(AwsArnUtils.Arn arn) {
        return arn.resource().substring(arn.resource().indexOf('/') + 1);
    }

    private static void requirePresent(String value, String member, List<String> violations) {
        if (value == null || value.isBlank()) {
            violations.add(SmithyValidationErrors.notNull(member));
        }
    }

    private static AwsException validation(String message) {
        return new AwsException("ValidationException", message, 400);
    }

    private static AwsException accessDenied(String message) {
        return new AwsException("AccessDeniedException", message, 403);
    }

    private static AwsException notFound(String message) {
        return new AwsException("ResourceNotFoundException", message, 404);
    }
}
