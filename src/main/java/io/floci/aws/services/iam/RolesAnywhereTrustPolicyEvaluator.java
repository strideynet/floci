package io.floci.aws.services.iam;

import io.floci.aws.core.common.IamConditionContextResolver;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.iam.model.IamRole;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Evaluates a role's trust policy for the session IAM Roles Anywhere's {@code CreateSession} assumes on behalf of an
 * X.509 workload.
 *
 * <p>The principal is the service, {@code rolesanywhere.amazonaws.com} in every partition, and the session it mints
 * is always tagged with the attributes of the workload's certificate, so a trust policy must allow it
 * {@code sts:AssumeRole} and {@code sts:TagSession}, and {@code sts:SetSourceIdentity} when the session carries a
 * source identity. Each is decided by {@link AssumeRolePolicyEvaluator}'s matching of {@code Principal.Service}
 * statements, as for any other service that assumes a role, with the conditions read against the service call's
 * context ({@code aws:SourceArn} is the trust anchor's ARN and {@code aws:SourceAccount} its account), the role's
 * own tags, and the certificate's session tags as {@code aws:PrincipalTag/<key>}, which is how the documented
 * {@code "aws:PrincipalTag/x509Subject/CN"} condition pins a role to one certificate subject.
 */
@ApplicationScoped
public class RolesAnywhereTrustPolicyEvaluator {

    static final String ASSUME_ROLE_ACTION = "sts:AssumeRole";
    static final String SET_SOURCE_IDENTITY_ACTION = "sts:SetSourceIdentity";

    private final AssumeRolePolicyEvaluator assumeRolePolicyEvaluator;

    @Inject
    public RolesAnywhereTrustPolicyEvaluator(AssumeRolePolicyEvaluator assumeRolePolicyEvaluator) {
        this.assumeRolePolicyEvaluator = assumeRolePolicyEvaluator;
    }

    /**
     * The first action the trust policy of {@code role} refuses Roles Anywhere for this session, or empty when it
     * allows every one the session needs.
     *
     * @param trustAnchorArn the trust anchor the certificate was validated against, the call's {@code aws:SourceArn}
     * @param sourceAccount  the account of the trust anchor, the call's {@code aws:SourceAccount}
     * @param sessionTags    the tags derived from the certificate, each published as {@code aws:PrincipalTag/<key>}
     * @param sourceIdentity whether the session carries a source identity
     */
    public Optional<String> refusedAction(IamRole role, String trustAnchorArn, String sourceAccount,
                                          Map<String, String> sessionTags, boolean sourceIdentity) {
        String principal = ServicePrincipals.of("rolesanywhere");
        Map<String, List<String>> context = IamConditionContextResolver.withResourceTags(
                IamConditionContextResolver.serviceCallContext(principal, null, null, trustAnchorArn, sourceAccount),
                IamConditionContextResolver.resourceTagKeys(role.getArn(), role.getTags()));
        sessionTags.forEach((key, value) -> context.put("aws:PrincipalTag/" + key, List.of(value)));
        List<String> actions = new ArrayList<>(List.of(ASSUME_ROLE_ACTION, AssumeRolePolicyEvaluator.TAG_SESSION_ACTION));
        if (sourceIdentity) {
            actions.add(SET_SOURCE_IDENTITY_ACTION);
        }
        for (String action : actions) {
            if (!assumeRolePolicyEvaluator.allowsServiceAction(action, role.getAssumeRolePolicyDocument(), principal,
                    context)) {
                return Optional.of(action);
            }
        }
        return Optional.empty();
    }
}
