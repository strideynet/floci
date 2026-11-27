package io.floci.aws.services.rolesanywhere;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.core.common.JsonErrorResponseUtils;
import io.floci.aws.core.common.RequestHost;
import io.floci.aws.core.common.auth.X509SigV4Signature;
import io.floci.aws.services.iam.RoleSessionMinter;
import io.quarkus.vertx.http.runtime.CurrentVertxRequest;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.inject.Inject;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;

import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * IAM Roles Anywhere's credential exchange, {@code POST /sessions} ({@code CreateSession}), mounted under
 * {@link RolesAnywhereRouteFilter#INTERNAL_PREFIX} beside the control plane.
 *
 * <p>The request is signed with the workload's X.509 certificate rather than an access key, so this resource
 * verifies its own signature ({@code SigV4HeaderSignatureFilter} and {@code IamEnforcementFilter} leave it alone) over
 * the path and query exactly as the client sent them, which the route filter's rewrite does not change on the
 * Vert.x request. The answer is the {@code credentialSet} document the credential helper reads.
 */
@Path(RolesAnywhereRouteFilter.INTERNAL_PREFIX)
@Produces(MediaType.APPLICATION_JSON)
public class RolesAnywhereSessionController {

    private final RolesAnywhereSessionService service;
    private final ObjectMapper objectMapper;
    private final CurrentVertxRequest currentVertxRequest;

    @Inject
    public RolesAnywhereSessionController(RolesAnywhereSessionService service, ObjectMapper objectMapper,
                                          CurrentVertxRequest currentVertxRequest) {
        this.service = service;
        this.objectMapper = objectMapper;
        this.currentVertxRequest = currentVertxRequest;
    }

    @POST
    @Path("/sessions")
    public Response createSession(@QueryParam("profileArn") String profileArn, @QueryParam("roleArn") String roleArn,
                                  @QueryParam("trustAnchorArn") String trustAnchorArn,
                                  @Context HttpHeaders headers, @Context UriInfo uriInfo, byte[] body) {
        byte[] payload = body == null ? new byte[0] : body;
        X509SigV4Signature.SignedRequest request = new X509SigV4Signature.SignedRequest("POST", rawPath(uriInfo),
                rawQuery(uriInfo), name -> headerValue(headers, uriInfo, name), payload);
        RolesAnywhereSessionService.Session session = service.createSession(request, profileArn, roleArn,
                trustAnchorArn, readTree(payload));
        return Response.ok(sessionResponse(session)).build();
    }

    private ObjectNode sessionResponse(RolesAnywhereSessionService.Session session) {
        RoleSessionMinter.MintedSession credentials = session.credentials();
        ObjectNode response = objectMapper.createObjectNode();
        ObjectNode entry = response.putArray("credentialSet").addObject();
        entry.putObject("assumedRoleUser")
                .put("arn", credentials.assumedRoleArn())
                .put("assumedRoleId", credentials.assumedRoleId());
        entry.putObject("credentials")
                .put("accessKeyId", credentials.accessKeyId())
                .put("expiration", credentials.expiration().truncatedTo(ChronoUnit.SECONDS).toString())
                .put("secretAccessKey", credentials.secretAccessKey())
                .put("sessionToken", credentials.sessionToken());
        entry.put("packedPolicySize", 0);
        entry.put("roleArn", credentials.roleArn());
        if (session.sourceIdentity() != null) {
            entry.put("sourceIdentity", session.sourceIdentity());
        }
        response.put("subjectArn", session.subjectArn());
        return response;
    }

    /** The path as the client sent and signed it, before the route filter moved it under the internal prefix. */
    private String rawPath(UriInfo uriInfo) {
        HttpServerRequest request = vertxRequest();
        if (request != null && request.path() != null && !request.path().isEmpty()) {
            return request.path();
        }
        String path = uriInfo.getRequestUri().getRawPath();
        return path.startsWith(RolesAnywhereRouteFilter.INTERNAL_PREFIX + "/")
                ? path.substring(RolesAnywhereRouteFilter.INTERNAL_PREFIX.length()) : path;
    }

    private String rawQuery(UriInfo uriInfo) {
        HttpServerRequest request = vertxRequest();
        return request != null ? request.query() : uriInfo.getRequestUri().getRawQuery();
    }

    private HttpServerRequest vertxRequest() {
        RoutingContext routingContext = currentVertxRequest != null ? currentVertxRequest.getCurrent() : null;
        return routingContext != null ? routingContext.request() : null;
    }

    /** A header's value as sent, repeated values joined with commas as SigV4 does; null when the request lacks it. */
    private static String headerValue(HttpHeaders headers, UriInfo uriInfo, String name) {
        List<String> values = headers.getRequestHeader(name);
        if (values != null && !values.isEmpty()) {
            return String.join(",", values);
        }
        if ("host".equals(name)) {
            return RequestHost.of(null, uriInfo.getRequestUri());
        }
        return null;
    }

    private JsonNode readTree(byte[] body) {
        try {
            return body.length == 0 ? objectMapper.createObjectNode() : objectMapper.readTree(body);
        } catch (Exception e) {
            throw new WebApplicationException(JsonErrorResponseUtils.createSerializationErrorResponse());
        }
    }
}
