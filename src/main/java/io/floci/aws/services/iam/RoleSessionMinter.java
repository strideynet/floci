package io.floci.aws.services.iam;

import io.floci.aws.core.common.AwsArnUtils;
import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.services.iam.model.IamRole;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Mints the temporary credentials of a role session: the {@code ASIA} key, its secret and token, the ARNs and id the
 * session answers to, and its registration with IAM, so the keys route to the role's account, are evaluated against
 * the role's policies and the session policy, and carry their session tags.
 *
 * <p>{@link StsQueryHandler} reads its role-session helpers from here, and IAM Roles Anywhere's {@code CreateSession}
 * mints through {@link #mint}, so a session vended to an X.509 workload is the same session STS vends to an
 * {@code AssumeRole} caller.
 */
@ApplicationScoped
public class RoleSessionMinter {

    private static final String CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    /** The session token this emulator has always minted, and the floor a request cannot go under. */
    static final int SESSION_TOKEN_LENGTH = 200;
    /** STS's refusal for a session longer than the role allows, which every caller of the minter answers too. */
    public static final String MAX_SESSION_DURATION_MESSAGE =
            "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.";

    private final IamService iamService;
    private final RegionResolver regionResolver;

    /** CSPRNG for session secret keys and session tokens; ordinary IDs keep using {@link ThreadLocalRandom}. */
    private final SecureRandom secureRandom = new SecureRandom();

    @Inject
    public RoleSessionMinter(IamService iamService, RegionResolver regionResolver) {
        this.iamService = iamService;
        this.regionResolver = regionResolver;
    }

    /** The credentials and identity of a session {@link #mint} registered. */
    public record MintedSession(String accessKeyId, String secretAccessKey, String sessionToken, Instant expiration,
                                String roleArn, String assumedRoleArn, String assumedRoleId) {
    }

    /**
     * Mints and registers a session on {@code role}, of the account {@code roleAccountId}, named {@code sessionName}
     * and valid until {@code expiration}. {@code sessionPolicy} is the inline session policy, or null;
     * {@code originAccountId} is the account of the caller that minted it; {@code tags} are the session's tags, the
     * ones named by {@code transitiveTagKeys} transitive.
     */
    public MintedSession mint(IamRole role, String roleAccountId, String sessionName, Instant expiration,
                              String sessionPolicy, String originAccountId, Map<String, String> tags,
                              List<String> transitiveTagKeys) {
        String accessKeyId = "ASIA" + randomId(16);
        String secretKey = randomSecret(40);
        String sessionToken = randomSecret(SESSION_TOKEN_LENGTH);
        String roleName = role.getRoleName();
        String sessionRoleArn = canonicalRoleArn(role, roleAccountId, roleName);
        String assumedRoleArn = assumedRoleArn(sessionRoleArn, roleAccountId, roleName, sessionName);
        String assumedRoleId = assumedRoleId(role, sessionName);
        iamService.registerSession(accessKeyId, secretKey, sessionToken, sessionRoleArn, expiration, sessionPolicy,
                originAccountId, sessionName, assumedRoleId);
        iamService.recordSessionTags(accessKeyId, tags, transitiveTagKeys);
        return new MintedSession(accessKeyId, secretKey, sessionToken, expiration, sessionRoleArn, assumedRoleArn,
                assumedRoleId);
    }

    /** Whether a session of {@code durationSeconds} is longer than {@code role} allows. */
    public static boolean exceedsMaxSessionDuration(int durationSeconds, IamRole role) {
        return durationSeconds > role.getMaxSessionDuration();
    }

    /**
     * The violations STS answers for {@code sessionName} as the {@code RoleSessionName} of an {@code AssumeRole} on
     * {@code roleArn}: its length and its pattern, read from the same generated shapes STS reads.
     */
    public List<String> roleSessionNameViolations(String roleArn, String sessionName) {
        MultivaluedMap<String, String> params = new MultivaluedHashMap<>();
        params.putSingle("RoleArn", roleArn);
        params.putSingle("RoleSessionName", sessionName);
        return StsRequestShapes.violations("AssumeRole", params);
    }

    String canonicalRoleArn(IamRole role, String accountId, String roleName) {
        if (role.getArn() != null && AwsArnUtils.isArn(role.getArn())) {
            return role.getArn();
        }
        return regionResolver.buildGlobalArn("iam", accountId,
                "role" + IamService.normalizePath(role.getPath()) + roleName);
    }

    static String assumedRoleId(IamRole role, String sessionName) {
        String roleId = (role != null && role.getRoleId() != null) ? role.getRoleId() : ("AROA" + randomId(16));
        return roleId + ":" + sessionName;
    }

    /**
     * A session on a role lives in the role's partition, whatever region AssumeRole is signed
     * for. Callers pass the stored role's ARN when the role exists, not the RoleArn the request
     * named, and register the session under the same ARN, so {@link IamService#resolveCallerArn}
     * always agrees with the ARN returned here.
     */
    String assumedRoleArn(String roleArn, String accountId, String roleName, String sessionName) {
        return AwsArnUtils.Arn.global(AwsArnUtils.partitionOrDefault(roleArn, regionResolver.getPartition()),
                "sts", accountId, "assumed-role/" + roleName + "/" + sessionName).toString();
    }

    static String randomId(int length) {
        StringBuilder sb = new StringBuilder(length);
        String upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        for (int i = 0; i < length; i++) {
            sb.append(upper.charAt(ThreadLocalRandom.current().nextInt(upper.length())));
        }
        return sb.toString();
    }

    String randomSecret(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(CHARS.charAt(secureRandom.nextInt(CHARS.length())));
        }
        return sb.toString();
    }
}
