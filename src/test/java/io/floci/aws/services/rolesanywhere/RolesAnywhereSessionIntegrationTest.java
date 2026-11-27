package io.floci.aws.services.rolesanywhere;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.X509RequestSigner;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.config.EncoderConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.response.Response;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;

/**
 * {@code CreateSession} end to end: a CA and its end-entity certificates issued in the test, a trust anchor and a
 * profile created over the wire, a role trusting the service, and {@code POST /sessions} signed with the
 * certificate's key the way {@code aws_signing_helper} signs it.
 */
@QuarkusTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RolesAnywhereSessionIntegrationTest {

    private static final String ACCOUNT = "724681000042";
    private static final String REGION = "us-east-1";
    private static final String TIMESTAMP = "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z";
    private static final String TRUST_ALL_ACTIONS = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"Service":"rolesanywhere.amazonaws.com"},
              "Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]%s}]}""";
    private static final String ROLE_POLICY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}""";

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final PartitionCleanup cleanup = new PartitionCleanup();

    @RegisterExtension
    final AfterAllCallback classCleanup = cleanup::afterEach;

    @TestHTTPResource("/")
    URI baseUri;

    private RolesAnywhereTestPki.Identity ca;
    private String anchorArn;
    private String roleArn;
    private String profileArn;

    @BeforeAll
    void createAnchorRoleAndProfile() {
        ca = RolesAnywhereTestPki.ca("Session Test CA");
        anchorArn = createAnchor("CERTIFICATE_BUNDLE", ca.pem());
        roleArn = createRole("ra-session-" + suffix(), TRUST_ALL_ACTIONS.formatted(""));
        profileArn = createProfile(List.of(roleArn), null);
    }

    @Test
    void aSignedRequestVendsCredentialsThatActAsTheAssumedRole() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca,
                "CN=vended.workload,OU=Payments,O=Example Corp,C=US", List.of("vended.example.com"), false);
        String serial = leaf.certificate().getSerialNumber().toString();
        String roleName = roleArn.substring(roleArn.lastIndexOf('/') + 1);

        Response vended = createSession(leaf, profileArn, roleArn, anchorArn,
                "{\"durationSeconds\":1200,\"instanceProperties\":{\"host\":\"vm-1\"}}")
                .statusCode(200)
                .body("credentialSet", hasSize(1))
                .body("credentialSet[0].roleArn", equalTo(roleArn))
                .body("credentialSet[0].assumedRoleUser.arn",
                        equalTo("arn:aws:sts::" + ACCOUNT + ":assumed-role/" + roleName + "/" + serial))
                .body("credentialSet[0].assumedRoleUser.assumedRoleId", matchesPattern("AROA[A-Z0-9]+:" + serial))
                .body("credentialSet[0].credentials.accessKeyId", startsWith("ASIA"))
                .body("credentialSet[0].credentials.expiration", matchesPattern(TIMESTAMP))
                .body("credentialSet[0].packedPolicySize", equalTo(0))
                .body("credentialSet[0].sourceIdentity", equalTo("vended.workload"))
                .body("subjectArn", startsWith("arn:aws:rolesanywhere:us-east-1:" + ACCOUNT + ":subject/"))
                .extract().response();

        String accessKeyId = vended.path("credentialSet[0].credentials.accessKeyId");
        given()
                .formParam("Action", "GetCallerIdentity")
                .formParam("Version", "2011-06-15")
                .header("Authorization", auth(accessKeyId, "sts"))
                .header("X-Amz-Security-Token", (String) vended.path("credentialSet[0].credentials.sessionToken"))
        .when()
                .post("/")
        .then()
                .statusCode(200)
                .body("GetCallerIdentityResponse.GetCallerIdentityResult.Arn",
                        equalTo("arn:aws:sts::" + ACCOUNT + ":assumed-role/" + roleName + "/" + serial))
                .body("GetCallerIdentityResponse.GetCallerIdentityResult.Account", equalTo(ACCOUNT));

        String subjectId = subjectId(vended.path("subjectArn"));
        controlPlane().when().get("/subject/" + subjectId)
                .then().statusCode(200)
                .body("subject.x509Subject", containsString("CN=vended.workload"))
                .body("subject.enabled", is(true))
                .body("subject.lastSeenAt", matchesPattern(TIMESTAMP))
                .body("subject.credentials[0].serialNumber", equalTo(serial))
                .body("subject.credentials[0].issuer", equalTo("CN=Session Test CA"))
                .body("subject.credentials[0].failed", is(false))
                .body("subject.credentials[0].x509CertificateData", startsWith("-----BEGIN CERTIFICATE-----"))
                .body("subject.instanceProperties[0].properties.host", equalTo("vm-1"))
                .body("subject.instanceProperties[0].failed", is(false));
        controlPlane().when().get("/subjects")
                .then().statusCode(200).body("subjects.subjectId", hasItem(subjectId));
    }

    @Test
    void anEcCertificateVendsCredentialsToo() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=ec.workload", List.of(), true);

        createSession(leaf, profileArn, roleArn, anchorArn, "{}")
                .statusCode(200)
                .body("credentialSet[0].credentials.accessKeyId", startsWith("ASIA"));
    }

    @Test
    void aTrustPolicyOnThePrincipalTagAdmitsOneCommonNameAndRefusesAnother() {
        String pinnedRole = createRole("ra-pinned-" + suffix(), TRUST_ALL_ACTIONS.formatted(
                ",\"Condition\":{\"StringEquals\":{\"aws:PrincipalTag/x509Subject/CN\":\"allowed.workload\"}}"));
        String pinnedProfile = createProfile(List.of(pinnedRole), null);

        createSession(RolesAnywhereTestPki.leaf(ca, "CN=allowed.workload", List.of(), false), pinnedProfile,
                pinnedRole, anchorArn, "{}")
                .statusCode(200);
        createSession(RolesAnywhereTestPki.leaf(ca, "CN=other.workload", List.of(), false), pinnedProfile,
                pinnedRole, anchorArn, "{}")
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"))
                .body("message", equalTo("User: rolesanywhere.amazonaws.com is not authorized to perform: "
                        + "sts:AssumeRole on resource: " + pinnedRole));
    }

    @Test
    void theSanAndIssuerTagsAreReadByTheTrustPolicy() {
        String sanRole = createRole("ra-san-" + suffix(), TRUST_ALL_ACTIONS.formatted(
                ",\"Condition\":{\"StringEquals\":{\"aws:PrincipalTag/x509SAN/Name/DNS\":\"api.example.com\","
                        + "\"aws:PrincipalTag/x509Issuer/CN\":\"Session Test CA\"}}"));
        String sanProfile = createProfile(List.of(sanRole), null);

        createSession(RolesAnywhereTestPki.leaf(ca, "CN=san.workload", List.of("api.example.com"), false),
                sanProfile, sanRole, anchorArn, "{}")
                .statusCode(200);
        createSession(RolesAnywhereTestPki.leaf(ca, "CN=san.workload", List.of("web.example.com"), false),
                sanProfile, sanRole, anchorArn, "{}")
                .statusCode(403);
    }

    @Test
    void theSourceArnPinsTheTrustAnchor() {
        String otherAnchor = createAnchor("CERTIFICATE_BUNDLE", ca.pem());
        String pinnedRole = createRole("ra-source-" + suffix(), TRUST_ALL_ACTIONS.formatted(
                ",\"Condition\":{\"ArnEquals\":{\"aws:SourceArn\":\"" + anchorArn + "\"}}"));
        String pinnedProfile = createProfile(List.of(pinnedRole), null);
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=source.workload", List.of(), false);

        createSession(leaf, pinnedProfile, pinnedRole, anchorArn, "{}").statusCode(200);
        createSession(leaf, pinnedProfile, pinnedRole, otherAnchor, "{}")
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"));
    }

    @Test
    void aTrustPolicyThatDoesNotAllowTaggingRefusesTheSession() {
        String untaggedRole = createRole("ra-untagged-" + suffix(), """
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                  "Principal":{"Service":"rolesanywhere.amazonaws.com"},"Action":"sts:AssumeRole"}]}""");
        String untaggedProfile = createProfile(List.of(untaggedRole), null);

        createSession(RolesAnywhereTestPki.leaf(ca, "CN=untagged.workload", List.of(), false), untaggedProfile,
                untaggedRole, anchorArn, "{}")
                .statusCode(403)
                .body("message", containsString("sts:TagSession"));
    }

    @Test
    void aDisabledTrustAnchorOrProfileRefuses() {
        String anchor = createAnchor("CERTIFICATE_BUNDLE", ca.pem());
        String profile = createProfile(List.of(roleArn), null);
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=toggled.workload", List.of(), false);

        controlPlane().when().post("/trustanchor/" + anchor + "/disable").then().statusCode(200);
        createSession(leaf, profile, roleArn, anchor, "{}")
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"))
                .body("message", containsString("disabled"));
        controlPlane().when().post("/trustanchor/" + anchor + "/enable").then().statusCode(200);

        controlPlane().when().post("/profile/" + profile + "/disable").then().statusCode(200);
        createSession(leaf, profile, roleArn, anchor, "{}")
                .statusCode(403)
                .body("message", containsString("disabled"));
        controlPlane().when().post("/profile/" + profile + "/enable").then().statusCode(200);

        createSession(leaf, profile, roleArn, anchor, "{}").statusCode(200);
    }

    @Test
    void aRevokedSerialIsRefusedWhileItsCrlIsEnabled() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=revoked.workload", List.of(), false);
        ObjectNode crl = objectMapper.createObjectNode();
        crl.put("name", "revocations");
        crl.put("trustAnchorArn", anchorArn);
        crl.put("crlData", RolesAnywhereTestPki.crlData(ca, leaf.certificate().getSerialNumber()));
        String crlId = controlPlane().body(crl.toString()).when().post("/crls")
                .then().statusCode(201).extract().path("crl.crlId");
        try {
            createSession(leaf, profileArn, roleArn, anchorArn, "{}")
                    .statusCode(403)
                    .body("__type", equalTo("AccessDeniedException"))
                    .body("message", containsString("revoked"));

            controlPlane().when().post("/crl/" + crlId + "/disable").then().statusCode(200);
            createSession(leaf, profileArn, roleArn, anchorArn, "{}").statusCode(200);
        } finally {
            controlPlane().when().delete("/crl/" + crlId).then().statusCode(200);
        }
    }

    @Test
    void aSelfSignedRepositoryAcceptsOnlyItsOwnCertificate() {
        RolesAnywhereTestPki.Identity registered = RolesAnywhereTestPki.selfSigned("CN=registered.workload");
        RolesAnywhereTestPki.Identity stranger = RolesAnywhereTestPki.selfSigned("CN=registered.workload");
        String repository = createAnchor("SELF_SIGNED_REPOSITORY", registered.pem());

        createSession(registered, profileArn, roleArn, repository, "{}").statusCode(200);
        createSession(stranger, profileArn, roleArn, repository, "{}")
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"));
    }

    @Test
    void aCertificateTheAnchorDoesNotTrustIsRefusedAndRecordedAsFailed() {
        RolesAnywhereTestPki.Identity otherCa = RolesAnywhereTestPki.ca("Untrusted CA");
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(otherCa, "CN=untrusted.workload", List.of(),
                false);

        createSession(leaf, profileArn, roleArn, anchorArn, "{\"instanceProperties\":{\"host\":\"vm-9\"}}")
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"))
                .body("message", containsString("does not chain"));

        Response subjects = controlPlane().when().get("/subjects").then().statusCode(200).extract().response();
        List<Map<String, Object>> listed = subjects.path("subjects");
        String subjectId = listed.stream().filter(subject -> "CN=untrusted.workload".equals(subject.get("x509Subject")))
                .map(subject -> (String) subject.get("subjectId")).findFirst().orElseThrow();
        controlPlane().when().get("/subject/" + subjectId)
                .then().statusCode(200)
                .body("subject.credentials[0].failed", is(true))
                .body("subject.credentials[0].issuer", equalTo("CN=Untrusted CA"))
                .body("subject.instanceProperties[0].failed", is(true))
                .body("subject.instanceProperties[0].properties.host", equalTo("vm-9"));
    }

    @Test
    void anExpiredOrCaCertificateIsRefused() {
        createSession(RolesAnywhereTestPki.expiredLeaf(ca, "CN=expired.workload"), profileArn, roleArn, anchorArn,
                "{}")
                .statusCode(403)
                .body("message", containsString("validity period"));
        createSession(RolesAnywhereTestPki.caLeaf(ca, "CN=intermediate.workload"), profileArn, roleArn, anchorArn,
                "{}")
                .statusCode(403)
                .body("message", containsString("CA certificate"));
    }

    @Test
    void anIntermediateInTheChainHeaderLinksTheLeafToTheRoot() {
        RolesAnywhereTestPki.Identity intermediate = RolesAnywhereTestPki.caLeaf(ca, "CN=Session Test Intermediate");
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(intermediate, "CN=chained.workload",
                List.of(), true);

        createSession(leaf, profileArn, roleArn, anchorArn, "{}").statusCode(403);
        X509RequestSigner signer = signer(leaf, profileArn, roleArn, anchorArn, "{}")
                .chain(List.of(intermediate.certificate()));
        send(signer, profileArn, roleArn, anchorArn).statusCode(200);
    }

    @Test
    void aRoleTheProfileDoesNotListIsRefused() {
        String unlisted = createRole("ra-unlisted-" + suffix(), TRUST_ALL_ACTIONS.formatted(""));

        createSession(RolesAnywhereTestPki.leaf(ca, "CN=unlisted.workload", List.of(), false), profileArn, unlisted,
                anchorArn, "{}")
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"));
    }

    @Test
    void anUnknownTrustAnchorIsNotFound() {
        String unknown = anchorArn.substring(0, anchorArn.lastIndexOf('/') + 1) + UUID.randomUUID();

        createSession(RolesAnywhereTestPki.leaf(ca, "CN=lost.workload", List.of(), false), profileArn, roleArn,
                unknown, "{}")
                .statusCode(404)
                .body("__type", equalTo("ResourceNotFoundException"));
    }

    @Test
    void aDurationLongerThanTheProfileAllowsIsRefused() {
        createSession(RolesAnywhereTestPki.leaf(ca, "CN=long.workload", List.of(), false), profileArn, roleArn,
                anchorArn, "{\"durationSeconds\":7200}")
                .statusCode(400)
                .body("__type", equalTo("ValidationException"))
                .body("message", containsString("durationSeconds"));
    }

    @Test
    void theRoleSessionNameIsTakenOnlyWhenTheProfileAcceptsIt() {
        String accepting = createProfile(List.of(roleArn), "{\"acceptRoleSessionName\":true}");
        String roleName = roleArn.substring(roleArn.lastIndexOf('/') + 1);
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=named.workload", List.of(), false);

        createSession(leaf, accepting, roleArn, anchorArn, "{\"roleSessionName\":\"named-session\"}")
                .statusCode(200)
                .body("credentialSet[0].assumedRoleUser.arn",
                        equalTo("arn:aws:sts::" + ACCOUNT + ":assumed-role/" + roleName + "/named-session"));
        createSession(leaf, profileArn, roleArn, anchorArn, "{\"roleSessionName\":\"named-session\"}")
                .statusCode(200)
                .body("credentialSet[0].assumedRoleUser.arn", equalTo("arn:aws:sts::" + ACCOUNT
                        + ":assumed-role/" + roleName + "/" + leaf.certificate().getSerialNumber()));
    }

    @Test
    void aTamperedSignatureIsRefused() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=tampered.workload", List.of(), false);
        X509RequestSigner signer = signer(leaf, profileArn, roleArn, anchorArn, "{\"durationSeconds\":900}");
        Map<String, String> headers = signer.sign();

        given().config(noCharset()).urlEncodingEnabled(false).headers(headers)
                .body("{\"durationSeconds\":901}")
        .when()
                .post("/sessions?" + X509RequestSigner.sessionQuery(profileArn, roleArn, anchorArn))
        .then()
                .statusCode(403)
                .body("__type", equalTo("AccessDeniedException"));
    }

    @Test
    void anUnsupportedAlgorithmIsAValidationError() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=mldsa.workload", List.of(), false);
        X509RequestSigner signer = signer(leaf, profileArn, roleArn, anchorArn, "{}").algorithm("AWS4-X509-MLDSA-65");

        send(signer, profileArn, roleArn, anchorArn)
                .statusCode(400)
                .body("__type", equalTo("ValidationException"))
                .body("message", containsString("AWS4-X509-MLDSA-65"));
    }

    // ----------------------------------------------------------------- helpers

    private ValidatableResponse createSession(RolesAnywhereTestPki.Identity identity, String profile, String role,
                                              String anchor, String body) {
        return send(signer(identity, profile, role, anchor, body), profile, role, anchor);
    }

    private X509RequestSigner signer(RolesAnywhereTestPki.Identity identity, String profile, String role,
                                     String anchor, String body) {
        return new X509RequestSigner(identity.certificate(), identity.key())
                .host("localhost:" + baseUri.getPort())
                .query(X509RequestSigner.sessionQuery(profile, role, anchor))
                .region(REGION)
                .body(body);
    }

    private ValidatableResponse send(X509RequestSigner signer, String profile, String role, String anchor) {
        Map<String, String> headers = signer.sign();
        return given().config(noCharset()).urlEncodingEnabled(false).headers(headers).body(signer.body())
                .when().post("/sessions?" + X509RequestSigner.sessionQuery(profile, role, anchor))
                .then();
    }

    private static RestAssuredConfig noCharset() {
        return RestAssuredConfig.config().encoderConfig(
                EncoderConfig.encoderConfig().appendDefaultContentCharsetToContentTypeIfUndefined(false));
    }

    private String createAnchor(String sourceType, String pem) {
        ObjectNode body = objectMapper.createObjectNode();
        body.put("name", "session-anchor");
        ObjectNode source = body.putObject("source");
        source.put("sourceType", sourceType);
        source.putObject("sourceData").put("x509CertificateData", pem);
        Response created = controlPlane().body(body.toString()).when().post("/trustanchors")
                .then().statusCode(201).extract().response();
        String id = created.path("trustAnchor.trustAnchorId");
        cleanup.register(() -> controlPlane().delete("/trustanchor/" + id));
        return created.path("trustAnchor.trustAnchorArn");
    }

    private String createProfile(List<String> roleArns, String extra) {
        ObjectNode body = extra == null ? objectMapper.createObjectNode() : parse(extra);
        body.put("name", "session-profile");
        ArrayNode roles = body.putArray("roleArns");
        roleArns.forEach(roles::add);
        Response created = controlPlane().body(body.toString()).when().post("/profiles")
                .then().statusCode(201).extract().response();
        String id = created.path("profile.profileId");
        cleanup.register(() -> controlPlane().delete("/profile/" + id));
        return created.path("profile.profileArn");
    }

    private String createRole(String roleName, String trustPolicy) {
        return EnforcementFixtures.createRole(cleanup, baseUri.getPort(), ACCOUNT, "/", roleName, trustPolicy,
                ROLE_POLICY);
    }

    private ObjectNode parse(String json) {
        try {
            return (ObjectNode) objectMapper.readTree(json);
        } catch (Exception e) {
            throw new IllegalArgumentException(e);
        }
    }

    private static String subjectId(String subjectArn) {
        return subjectArn.substring(subjectArn.lastIndexOf('/') + 1);
    }

    private static String suffix() {
        return UUID.randomUUID().toString().substring(0, 8);
    }

    private RequestSpecification controlPlane() {
        return given()
                .port(baseUri.getPort())
                .contentType("application/json")
                .urlEncodingEnabled(false)
                .header("Authorization", "AWS4-HMAC-SHA256 Credential=" + ACCOUNT + "/20260101/" + REGION
                        + "/rolesanywhere/aws4_request");
    }
}
