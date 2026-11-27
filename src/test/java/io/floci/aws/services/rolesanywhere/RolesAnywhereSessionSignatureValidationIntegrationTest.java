package io.floci.aws.services.rolesanywhere;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.services.iam.IamService;
import io.floci.aws.services.rolesanywhere.model.Profile;
import io.floci.aws.services.rolesanywhere.model.TrustAnchor;
import io.floci.aws.testing.ValidateSignaturesProfile;
import io.floci.aws.testing.X509RequestSigner;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.config.EncoderConfig;
import io.restassured.config.RestAssuredConfig;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;

/**
 * {@code CreateSession} with {@code floci.auth.validate-signatures} on. Its header names a certificate serial where
 * an access key would be, which the shared SigV4 verifier would answer as an unknown key; the session resource
 * verifies its own X.509 signature instead, so a correctly signed request is served and a forged one is refused by
 * Roles Anywhere in its own error shape. The trust anchor, profile and role are created through the services, as a
 * control-plane request here would have to be signed for real.
 */
@QuarkusTest
@TestProfile(ValidateSignaturesProfile.class)
class RolesAnywhereSessionSignatureValidationIntegrationTest {

    private static final String REGION = "us-east-1";
    private static final String TRUST_POLICY = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
              "Principal":{"Service":"rolesanywhere.amazonaws.com"},
              "Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]}]}""";

    private final ObjectMapper objectMapper = new ObjectMapper();

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    RolesAnywhereService rolesAnywhere;

    @Inject
    IamService iamService;

    @Test
    void aCertificateSignedRequestIsServedAndAForgedOneRefusedByRolesAnywhere() {
        RolesAnywhereTestPki.Identity ca = RolesAnywhereTestPki.ca("Signature Validation CA");
        String roleName = "ra-validated-" + UUID.randomUUID().toString().substring(0, 8);
        String roleArn = iamService.createRole(roleName, "/", TRUST_POLICY, null, 3600, Map.of()).getArn();
        ObjectNode anchorRequest = objectMapper.createObjectNode();
        anchorRequest.put("name", "validated-anchor");
        ObjectNode source = anchorRequest.putObject("source");
        source.put("sourceType", "CERTIFICATE_BUNDLE");
        source.putObject("sourceData").put("x509CertificateData", ca.pem());
        TrustAnchor anchor = rolesAnywhere.createTrustAnchor(anchorRequest, REGION);
        ObjectNode profileRequest = objectMapper.createObjectNode();
        profileRequest.put("name", "validated-profile");
        profileRequest.putArray("roleArns").add(roleArn);
        Profile profile = rolesAnywhere.createProfile(profileRequest, REGION);
        try {
            RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=validated.workload", List.of(),
                    true);
            String query = X509RequestSigner.sessionQuery(profile.getProfileArn(), roleArn,
                    anchor.getTrustAnchorArn());
            X509RequestSigner signer = new X509RequestSigner(leaf.certificate(), leaf.key())
                    .host("localhost:" + baseUri.getPort())
                    .query(query)
                    .body("{}");

            given().config(noCharset()).urlEncodingEnabled(false).headers(signer.sign()).body(signer.body())
                    .when().post("/sessions?" + query)
                    .then()
                    .statusCode(200)
                    .body("credentialSet[0].credentials.accessKeyId", startsWith("ASIA"));

            Map<String, String> forged = signer.sign();
            forged.put("Authorization", forged.get("Authorization").replaceAll("Signature=[0-9a-f]+",
                    "Signature=00"));
            given().config(noCharset()).urlEncodingEnabled(false).headers(forged).body(signer.body())
                    .when().post("/sessions?" + query)
                    .then()
                    .statusCode(403)
                    .body("__type", equalTo("AccessDeniedException"));
        } finally {
            rolesAnywhere.deleteProfile(profile.getProfileId(), REGION);
            rolesAnywhere.deleteTrustAnchor(anchor.getTrustAnchorId(), REGION);
            iamService.deleteRole(roleName);
        }
    }

    private static RestAssuredConfig noCharset() {
        return RestAssuredConfig.config().encoderConfig(
                EncoderConfig.encoderConfig().appendDefaultContentCharsetToContentTypeIfUndefined(false));
    }
}
