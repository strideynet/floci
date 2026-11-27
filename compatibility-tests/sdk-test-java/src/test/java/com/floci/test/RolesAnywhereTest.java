package com.floci.test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.services.iam.IamClient;
import software.amazon.awssdk.services.rolesanywhere.RolesAnywhereClient;
import software.amazon.awssdk.services.rolesanywhere.model.AttributeMapping;
import software.amazon.awssdk.services.rolesanywhere.model.CertificateField;
import software.amazon.awssdk.services.rolesanywhere.model.CrlDetail;
import software.amazon.awssdk.services.rolesanywhere.model.MappingRule;
import software.amazon.awssdk.services.rolesanywhere.model.NotificationEvent;
import software.amazon.awssdk.services.rolesanywhere.model.NotificationSettingDetail;
import software.amazon.awssdk.services.rolesanywhere.model.ProfileDetail;
import software.amazon.awssdk.services.rolesanywhere.model.ResourceNotFoundException;
import software.amazon.awssdk.services.rolesanywhere.model.Tag;
import software.amazon.awssdk.services.rolesanywhere.model.TrustAnchorDetail;
import software.amazon.awssdk.services.rolesanywhere.model.TrustAnchorType;
import software.amazon.awssdk.services.rolesanywhere.model.ValidationException;
import software.amazon.awssdk.services.sts.StsClient;

import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

@DisplayName("IAM Roles Anywhere")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class RolesAnywhereTest {

    /** A fixed EC P-256 test root, valid for a hundred years, and an empty CRL it signed. */
    private static final String CA_PEM = """
            -----BEGIN CERTIFICATE-----
            MIIBwTCCAWegAwIBAgIUD3JHnuHRiTShjlcPjMIvt2sMyFYwCgYIKoZIzj0EAwIw
            LTEbMBkGA1UEAwwSRmxvY2kgVGVzdCBSb290IENBMQ4wDAYDVQQKDAVGbG9jaTAg
            Fw0yNjExMjcwOTI3NDJaGA8yMTI2MTEwMzA5Mjc0MlowLTEbMBkGA1UEAwwSRmxv
            Y2kgVGVzdCBSb290IENBMQ4wDAYDVQQKDAVGbG9jaTBZMBMGByqGSM49AgEGCCqG
            SM49AwEHA0IABFKXI0ucyB/8snrNgxlhJ28pjJoy9WMtntQG/v6Tmj79d04uERJs
            oftCvw+xAzvmy8/Irc3leVB3+/snv5w0SoyjYzBhMB0GA1UdDgQWBBST3W07p8PL
            o7CMtR39TfbFkiQDhzAfBgNVHSMEGDAWgBST3W07p8PLo7CMtR39TfbFkiQDhzAP
            BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBF
            AiEA+wAG4UodsKFZKzzwmNJjf7ahRQnZ1mUquqsunf5vJoACICEIbdzHzvi9HQ4x
            JU3gHpx30DS4USYVNBulmE03K+WG
            -----END CERTIFICATE-----
            """;

    private static final String CRL_PEM = """
            -----BEGIN X509 CRL-----
            MIHHMG8CAQEwCgYIKoZIzj0EAwIwLTEbMBkGA1UEAwwSRmxvY2kgVGVzdCBSb290
            IENBMQ4wDAYDVQQKDAVGbG9jaRcNMjYxMTI3MDkyNzQyWhgPMjEyNjExMDMwOTI3
            NDJaoA8wDTALBgNVHRQEBAICEAAwCgYIKoZIzj0EAwIDSAAwRQIhAM478bBuBcwa
            9dnB4STiqTp6vo43FriThj44Giv0AoTBAiA4v14JlxRGf23PKyc+is02RkkVVr3h
            6QJLJKmJtyaI7g==
            -----END X509 CRL-----
            """;

    private static final String ACCOUNT = "000000000000";

    private static RolesAnywhereClient client;
    private static TrustAnchorDetail anchor;
    private static ProfileDetail profile;
    private static CrlDetail crl;

    @BeforeAll
    static void setup() {
        client = TestFixtures.rolesAnywhereClient();
    }

    @AfterAll
    static void cleanup() {
        if (client == null) {
            return;
        }
        if (profile != null) {
            try {
                client.deleteProfile(r -> r.profileId(profile.profileId()));
            } catch (RuntimeException e) {
                System.out.println("Roles Anywhere cleanup skipped profile: " + e);
            }
        }
        if (anchor != null) {
            try {
                client.deleteTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorId()));
            } catch (RuntimeException e) {
                System.out.println("Roles Anywhere cleanup skipped trust anchor: " + e);
            }
        }
        client.close();
    }

    @Test
    @Order(1)
    @DisplayName("CreateTrustAnchor returns the anchor with its ARN, timestamps and default notification settings")
    void createTrustAnchor() {
        anchor = client.createTrustAnchor(r -> r.name("sdk-test-anchor")
                .enabled(true)
                .aliasName("sdk-test-anchor")
                .source(s -> s.sourceType(TrustAnchorType.CERTIFICATE_BUNDLE)
                        .sourceData(d -> d.x509CertificateData(CA_PEM)))
                .tags(Tag.builder().key("team").value("compat").build())).trustAnchor();

        assertThat(anchor.trustAnchorArn()).contains(":rolesanywhere:").contains(":trust-anchor/" + anchor.trustAnchorId());
        assertThat(anchor.aliasArn()).endsWith(":alias/trust-anchor/sdk-test-anchor");
        assertThat(anchor.enabled()).isTrue();
        assertThat(anchor.createdAt()).isAfter(Instant.parse("2020-01-01T00:00:00Z"));
        assertThat(anchor.notificationSettings()).extracting(NotificationSettingDetail::event)
                .containsExactly(NotificationEvent.CA_CERTIFICATE_EXPIRY, NotificationEvent.END_ENTITY_CERTIFICATE_EXPIRY);
        assertThat(anchor.notificationSettings()).allSatisfy(setting -> assertThat(setting.threshold()).isEqualTo(45));
    }

    @Test
    @Order(2)
    @DisplayName("A trust anchor is read by its id, its ARN and its alias ARN, and lists with pagination")
    void getAndListTrustAnchor() {
        assertThat(client.getTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorId())).trustAnchor().name())
                .isEqualTo("sdk-test-anchor");
        assertThat(client.getTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorArn())).trustAnchor().trustAnchorId())
                .isEqualTo(anchor.trustAnchorId());
        assertThat(client.getTrustAnchor(r -> r.trustAnchorId(anchor.aliasArn())).trustAnchor().trustAnchorId())
                .isEqualTo(anchor.trustAnchorId());
        assertThat(client.listTrustAnchorsPaginator(r -> r.pageSize(1)).trustAnchors())
                .extracting(TrustAnchorDetail::trustAnchorId).contains(anchor.trustAnchorId());
    }

    @Test
    @Order(3)
    @DisplayName("Update, disable and enable change the trust anchor")
    void updateDisableEnableTrustAnchor() {
        TrustAnchorDetail updated = client.updateTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorId())
                .name("sdk-test-anchor-renamed").crlDpRevocationEnabled(true)).trustAnchor();
        assertThat(updated.name()).isEqualTo("sdk-test-anchor-renamed");
        assertThat(updated.crlDpRevocationEnabled()).isTrue();

        assertThat(client.disableTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorId())).trustAnchor().enabled())
                .isFalse();
        assertThat(client.enableTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorId())).trustAnchor().enabled())
                .isTrue();
    }

    @Test
    @Order(4)
    @DisplayName("Notification settings are put and reset")
    void notificationSettings() {
        TrustAnchorDetail changed = client.putNotificationSettings(r -> r.trustAnchorId(anchor.trustAnchorId())
                .notificationSettings(s -> s.event(NotificationEvent.CA_CERTIFICATE_EXPIRY).enabled(false)
                        .threshold(20))).trustAnchor();
        assertThat(changed.notificationSettings().get(0).enabled()).isFalse();
        assertThat(changed.notificationSettings().get(0).threshold()).isEqualTo(20);

        TrustAnchorDetail reset = client.resetNotificationSettings(r -> r.trustAnchorId(anchor.trustAnchorId())
                .notificationSettingKeys(k -> k.event(NotificationEvent.CA_CERTIFICATE_EXPIRY))).trustAnchor();
        assertThat(reset.notificationSettings().get(0).enabled()).isTrue();
        assertThat(reset.notificationSettings().get(0).threshold()).isEqualTo(45);
    }

    @Test
    @Order(5)
    @DisplayName("CreateProfile applies the default duration and attribute mappings")
    void createProfile() {
        String roleArn = "arn:aws:iam::" + ACCOUNT + ":role/sdk-test-workload";
        profile = client.createProfile(r -> r.name("sdk-test-profile").roleArns(roleArn)).profile();

        assertThat(profile.profileArn()).contains(":profile/" + profile.profileId());
        assertThat(profile.durationSeconds()).isEqualTo(3600);
        assertThat(profile.roleArns()).containsExactly(roleArn);
        assertThat(profile.createdAt()).isNotNull();
        assertThat(profile.attributeMappings()).extracting(AttributeMapping::certificateField)
                .containsExactly(CertificateField.X509_SUBJECT, CertificateField.X509_ISSUER, CertificateField.X509_SAN);
    }

    @Test
    @Order(6)
    @DisplayName("Attribute mappings are put and deleted per field")
    void attributeMappings() {
        ProfileDetail mapped = client.putAttributeMapping(r -> r.profileId(profile.profileArn())
                .certificateField(CertificateField.X509_SUBJECT)
                .mappingRules(MappingRule.builder().specifier("CN").build(),
                        MappingRule.builder().specifier("OU").build())).profile();
        assertThat(mapped.attributeMappings().get(0).mappingRules()).extracting(MappingRule::specifier)
                .containsExactly("CN", "OU");

        ProfileDetail narrowed = client.deleteAttributeMapping(r -> r.profileId(profile.profileId())
                .certificateField(CertificateField.X509_SUBJECT).specifiers("OU")).profile();
        assertThat(narrowed.attributeMappings().get(0).mappingRules()).extracting(MappingRule::specifier)
                .containsExactly("CN");

        ProfileDetail dropped = client.deleteAttributeMapping(r -> r.profileId(profile.profileId())
                .certificateField(CertificateField.X509_SAN)).profile();
        assertThat(dropped.attributeMappings()).hasSize(2);
    }

    @Test
    @Order(7)
    @DisplayName("ImportCrl stores the CRL against the trust anchor and echoes its data")
    void importCrl() {
        crl = client.importCrl(r -> r.name("sdk-test-crl").trustAnchorArn(anchor.trustAnchorArn())
                .crlData(SdkBytes.fromString(CRL_PEM, StandardCharsets.US_ASCII))).crl();

        assertThat(crl.crlArn()).contains(":crl/" + crl.crlId());
        assertThat(crl.trustAnchorArn()).isEqualTo(anchor.trustAnchorArn());
        assertThat(crl.crlData().asString(StandardCharsets.US_ASCII)).isEqualTo(CRL_PEM);
        assertThat(client.disableCrl(r -> r.crlId(crl.crlArn())).crl().enabled()).isFalse();
        assertThat(client.updateCrl(r -> r.crlId(crl.crlId()).name("sdk-test-crl-renamed")).crl().name())
                .isEqualTo("sdk-test-crl-renamed");
        assertThat(client.listCrlsPaginator(r -> r.pageSize(10)).crls()).extracting(CrlDetail::crlId)
                .contains(crl.crlId());
    }

    @Test
    @Order(8)
    @DisplayName("Tags are added, listed and removed")
    void tags() {
        client.tagResource(r -> r.resourceArn(profile.profileArn())
                .tags(Tag.builder().key("env").value("compat").build(), Tag.builder().key("tier").value("1").build()));
        List<Tag> tags = client.listTagsForResource(r -> r.resourceArn(profile.profileArn())).tags();
        assertThat(tags).extracting(Tag::key).containsExactly("env", "tier");

        client.untagResource(r -> r.resourceArn(profile.profileArn()).tagKeys("tier"));
        assertThat(client.listTagsForResource(r -> r.resourceArn(profile.profileArn())).tags())
                .extracting(Tag::key).containsExactly("env");
        assertThat(client.listTagsForResource(r -> r.resourceArn(anchor.trustAnchorArn())).tags())
                .extracting(Tag::value).containsExactly("compat");
    }

    @Test
    @Order(9)
    @DisplayName("Validation and not-found errors are typed SDK exceptions")
    void errors() {
        assertThatThrownBy(() -> client.createProfile(r -> r.name("sdk-test-bad").roleArns(
                "arn:aws:iam::" + ACCOUNT + ":role/x").durationSeconds(60)))
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("durationSeconds");
        assertThatThrownBy(() -> client.createTrustAnchor(r -> r.name("sdk-test-pca")
                .source(s -> s.sourceType(TrustAnchorType.AWS_ACM_PCA).sourceData(d -> d.acmPcaArn(
                        "arn:aws:acm-pca:us-east-1:" + ACCOUNT + ":certificate-authority/x")))))
                .isInstanceOf(ValidationException.class);
        assertThatThrownBy(() -> client.getProfile(r -> r.profileId("00000000-0000-0000-0000-000000000000")))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    @Order(10)
    @DisplayName("Deleting the trust anchor deletes its CRLs")
    void deleteTrustAnchor() {
        TrustAnchorDetail deleted = client.deleteTrustAnchor(r -> r.trustAnchorId(anchor.trustAnchorId()))
                .trustAnchor();
        assertThat(deleted.trustAnchorId()).isEqualTo(anchor.trustAnchorId());
        anchor = null;
        assertThatThrownBy(() -> client.getCrl(r -> r.crlId(crl.crlId())))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    @Order(11)
    @DisplayName("CreateSession, hand-signed with a certificate's EC key, vends the role's credentials")
    void createSessionWithAnX509Signature() throws Exception {
        assumeFalse(TestFixtures.isRealAws(), "Trusts a CA generated in the test and a role it creates");
        KeyPair caKeys = ecKeys();
        X500Name caName = new X500Name("CN=sdk-test-session-ca");
        X509Certificate caCertificate = certificate(caName, caKeys, caName, caKeys, true);
        KeyPair leafKeys = ecKeys();
        X509Certificate leaf = certificate(new X500Name("CN=sdk-test-workload"), leafKeys, caName, caKeys, false);
        String caPem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(caCertificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n";

        String roleName = TestFixtures.uniqueName("sdk-test-ra-role");
        try (IamClient iam = TestFixtures.iamClient()) {
            String roleArn = iam.createRole(r -> r.roleName(roleName).assumeRolePolicyDocument("""
                    {"Version":"2012-10-17","Statement":[{"Effect":"Allow",
                      "Principal":{"Service":"rolesanywhere.amazonaws.com"},
                      "Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]}]}""")).role().arn();
            TrustAnchorDetail sessionAnchor = client.createTrustAnchor(r -> r.name("sdk-test-session-anchor")
                    .source(s -> s.sourceType(TrustAnchorType.CERTIFICATE_BUNDLE)
                            .sourceData(d -> d.x509CertificateData(caPem)))).trustAnchor();
            ProfileDetail sessionProfile = client.createProfile(r -> r.name("sdk-test-session-profile")
                    .roleArns(roleArn)).profile();
            try {
                String query = "profileArn=" + encode(sessionProfile.profileArn()) + "&roleArn=" + encode(roleArn)
                        + "&trustAnchorArn=" + encode(sessionAnchor.trustAnchorArn());
                String body = "{\"durationSeconds\":900}";
                HttpResponse<String> response = createSession(query, body, leaf, leafKeys);
                assertThat(response.statusCode()).as(response.body()).isEqualTo(200);

                JsonNode credentialSet = new ObjectMapper().readTree(response.body()).path("credentialSet").get(0);
                String serial = leaf.getSerialNumber().toString();
                assertThat(credentialSet.path("roleArn").asText()).isEqualTo(roleArn);
                assertThat(credentialSet.path("sourceIdentity").asText()).isEqualTo("sdk-test-workload");
                assertThat(credentialSet.path("assumedRoleUser").path("arn").asText())
                        .endsWith(":assumed-role/" + roleName + "/" + serial);
                JsonNode credentials = credentialSet.path("credentials");
                assertThat(Instant.parse(credentials.path("expiration").asText())).isAfter(Instant.now());

                try (StsClient sts = StsClient.builder().endpointOverride(TestFixtures.endpoint())
                        .region(TestFixtures.region())
                        .credentialsProvider(StaticCredentialsProvider.create(AwsSessionCredentials.create(
                                credentials.path("accessKeyId").asText(),
                                credentials.path("secretAccessKey").asText(),
                                credentials.path("sessionToken").asText())))
                        .build()) {
                    assertThat(sts.getCallerIdentity().arn()).endsWith(":assumed-role/" + roleName + "/" + serial);
                }
            } finally {
                client.deleteProfile(r -> r.profileId(sessionProfile.profileId()));
                client.deleteTrustAnchor(r -> r.trustAnchorId(sessionAnchor.trustAnchorId()));
                iam.deleteRole(r -> r.roleName(roleName));
            }
        }
    }

    /**
     * {@code POST /sessions} signed as {@code aws_signing_helper} signs it: SigV4's canonical request, the string to
     * sign under {@code AWS4-X509-ECDSA-SHA256}, the certificate's key signing it, and the serial in decimal as the
     * credential. No SDK models this operation.
     */
    private static HttpResponse<String> createSession(String query, String body, X509Certificate leaf,
                                                      KeyPair leafKeys) throws Exception {
        URI endpoint = TestFixtures.endpoint();
        boolean defaultPort = endpoint.getPort() == -1
                || endpoint.getPort() == ("https".equals(endpoint.getScheme()) ? 443 : 80);
        String host = defaultPort ? endpoint.getHost() : endpoint.getHost() + ":" + endpoint.getPort();
        String amzDate = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC)
                .format(Instant.now());
        String certificate = Base64.getEncoder().encodeToString(leaf.getEncoded());
        String region = TestFixtures.region().id();
        String signedHeaders = "content-type;host;x-amz-date;x-amz-x509";
        String canonicalRequest = "POST\n/sessions\n" + query + "\n"
                + "content-type:application/json\nhost:" + host + "\nx-amz-date:" + amzDate + "\nx-amz-x509:"
                + certificate + "\n\n" + signedHeaders + "\n" + sha256Hex(body.getBytes(StandardCharsets.UTF_8));
        String scope = amzDate.substring(0, 8) + "/" + region + "/rolesanywhere/aws4_request";
        String stringToSign = "AWS4-X509-ECDSA-SHA256\n" + amzDate + "\n" + scope + "\n"
                + sha256Hex(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(leafKeys.getPrivate());
        signer.update(stringToSign.getBytes(StandardCharsets.UTF_8));
        String authorization = "AWS4-X509-ECDSA-SHA256 Credential=" + leaf.getSerialNumber() + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + HexFormat.of().formatHex(signer.sign());

        HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint.toString().replaceAll("/$", "")
                        + "/sessions?" + query))
                .header("Content-Type", "application/json")
                .header("X-Amz-Date", amzDate)
                .header("X-Amz-X509", certificate)
                .header("Authorization", authorization)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpClient http = TestFixtures.emulatorHttpClient();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static X509Certificate certificate(X500Name subject, KeyPair subjectKeys, X500Name issuer,
                                               KeyPair issuerKeys, boolean ca) throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuer,
                new BigInteger(64, new SecureRandom()).abs().add(BigInteger.ONE),
                Date.from(now.minus(Duration.ofMinutes(5))), Date.from(now.plus(Duration.ofDays(1))), subject,
                subjectKeys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(ca
                ? KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature
                : KeyUsage.digitalSignature));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKeys.getPrivate())));
    }

    private static KeyPair ecKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private static String sha256Hex(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    /** SigV4's URI encoding: every character but the unreserved ones escaped, {@code /} and {@code :} included. */
    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20").replace("*", "%2A")
                .replace("%7E", "~");
    }
}
