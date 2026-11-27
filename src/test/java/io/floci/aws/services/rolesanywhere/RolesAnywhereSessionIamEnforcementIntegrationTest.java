package io.floci.aws.services.rolesanywhere;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.testing.EnforcementFixtures;
import io.floci.aws.testing.IamEnforcementProfile;
import io.floci.aws.testing.PartitionCleanup;
import io.floci.aws.testing.X509RequestSigner;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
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
import java.util.UUID;

import static io.floci.aws.testing.EnforcementFixtures.auth;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;

/**
 * {@code CreateSession} under IAM enforcement. Its {@code Authorization} header has SigV4's shape but names a
 * certificate serial where an access key would be, so this proves the enforcement filter leaves the request to the
 * controller rather than refusing it as an unreadable credential, and that the session it vends is held to the
 * profile's session policy: the role allows SQS and SNS, the session policy SQS alone.
 */
@QuarkusTest
@TestProfile(IamEnforcementProfile.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RolesAnywhereSessionIamEnforcementIntegrationTest {

    private static final String ACCOUNT = "741686000042";
    private static final String TRUST_POLICY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"Service":"rolesanywhere.amazonaws.com"},
              "Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]}]}""";
    private static final String ROLE_POLICY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*","sns:*"],"Resource":"*"}]}""";
    private static final String SESSION_POLICY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:ListQueues","Resource":"*"}]}""";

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
    private String unscopedProfileArn;

    @BeforeAll
    void createAnchorRoleAndProfile() {
        ca = RolesAnywhereTestPki.ca("Enforcement Test CA");
        ObjectNode anchor = objectMapper.createObjectNode();
        anchor.put("name", "enforced-anchor");
        ObjectNode source = anchor.putObject("source");
        source.put("sourceType", "CERTIFICATE_BUNDLE");
        source.putObject("sourceData").put("x509CertificateData", ca.pem());
        Response createdAnchor = controlPlane().body(anchor.toString()).when().post("/trustanchors")
                .then().statusCode(201).extract().response();
        String anchorId = createdAnchor.path("trustAnchor.trustAnchorId");
        cleanup.register(() -> controlPlane().delete("/trustanchor/" + anchorId));
        anchorArn = createdAnchor.path("trustAnchor.trustAnchorArn");

        roleArn = EnforcementFixtures.createRole(cleanup, baseUri.getPort(), ACCOUNT, "/",
                "ra-enforced-" + UUID.randomUUID().toString().substring(0, 8), TRUST_POLICY, ROLE_POLICY);

        ObjectNode profile = objectMapper.createObjectNode();
        profile.put("name", "enforced-profile");
        profile.putArray("roleArns").add(roleArn);
        profile.put("sessionPolicy", SESSION_POLICY);
        Response createdProfile = controlPlane().body(profile.toString()).when().post("/profiles")
                .then().statusCode(201).extract().response();
        String profileId = createdProfile.path("profile.profileId");
        cleanup.register(() -> controlPlane().delete("/profile/" + profileId));
        profileArn = createdProfile.path("profile.profileArn");

        ObjectNode unscoped = objectMapper.createObjectNode();
        unscoped.put("name", "unscoped-profile");
        unscoped.putArray("roleArns").add(roleArn);
        Response createdUnscoped = controlPlane().body(unscoped.toString()).when().post("/profiles")
                .then().statusCode(201).extract().response();
        String unscopedId = createdUnscoped.path("profile.profileId");
        cleanup.register(() -> controlPlane().delete("/profile/" + unscopedId));
        unscopedProfileArn = createdUnscoped.path("profile.profileArn");
    }

    @Test
    void theX509RequestIsNotRefusedAsAnUnreadableCredential() {
        createSession("CN=enforced.workload")
                .then()
                .statusCode(200)
                .body("credentialSet[0].credentials.accessKeyId", startsWith("ASIA"))
                .body("credentialSet[0].roleArn", equalTo(roleArn));
    }

    @Test
    void theVendedSessionIsHeldToTheProfilesSessionPolicy() {
        Response vended = createSession("CN=scoped.workload", profileArn).then().statusCode(200).extract()
                .response();
        String accessKeyId = vended.path("credentialSet[0].credentials.accessKeyId");
        String sessionToken = vended.path("credentialSet[0].credentials.sessionToken");

        listQueues(accessKeyId, sessionToken).statusCode(200);
        listTopics(accessKeyId, sessionToken).statusCode(403);
    }

    @Test
    void aProfileWithoutASessionPolicyGrantsWhatTheRoleAllows() {
        Response vended = createSession("CN=unscoped.workload", unscopedProfileArn).then().statusCode(200).extract()
                .response();
        String accessKeyId = vended.path("credentialSet[0].credentials.accessKeyId");
        String sessionToken = vended.path("credentialSet[0].credentials.sessionToken");

        listQueues(accessKeyId, sessionToken).statusCode(200);
        listTopics(accessKeyId, sessionToken).statusCode(200);
    }

    private ValidatableResponse listQueues(String accessKeyId, String sessionToken) {
        return given().port(baseUri.getPort())
                .formParam("Action", "ListQueues")
                .formParam("Version", "2012-11-05")
                .header("Authorization", auth(accessKeyId, "sqs"))
                .header("X-Amz-Security-Token", sessionToken)
                .when().post("/")
                .then();
    }

    private ValidatableResponse listTopics(String accessKeyId, String sessionToken) {
        return given().port(baseUri.getPort())
                .formParam("Action", "ListTopics")
                .formParam("Version", "2010-03-31")
                .header("Authorization", auth(accessKeyId, "sns"))
                .header("X-Amz-Security-Token", sessionToken)
                .when().post("/")
                .then();
    }

    private Response createSession(String subjectDn) {
        return createSession(subjectDn, profileArn);
    }

    private Response createSession(String subjectDn, String profile) {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, subjectDn, List.of(), true);
        String query = X509RequestSigner.sessionQuery(profile, roleArn, anchorArn);
        X509RequestSigner signer = new X509RequestSigner(leaf.certificate(), leaf.key())
                .host("localhost:" + baseUri.getPort())
                .query(query)
                .body("{}");
        return given().port(baseUri.getPort())
                .config(RestAssuredConfig.config().encoderConfig(
                        EncoderConfig.encoderConfig().appendDefaultContentCharsetToContentTypeIfUndefined(false)))
                .urlEncodingEnabled(false)
                .headers(signer.sign())
                .body(signer.body())
                .when().post("/sessions?" + query);
    }

    private RequestSpecification controlPlane() {
        return given().port(baseUri.getPort())
                .contentType("application/json")
                .urlEncodingEnabled(false)
                .header("Authorization", auth(ACCOUNT, "rolesanywhere"));
    }
}
