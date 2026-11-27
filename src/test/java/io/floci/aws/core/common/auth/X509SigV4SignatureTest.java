package io.floci.aws.core.common.auth;

import io.floci.aws.core.common.Pem;
import io.floci.aws.services.acm.CertificateGenerator;
import io.floci.aws.services.acm.model.KeyAlgorithm;
import io.floci.aws.testing.X509RequestSigner;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.UnaryOperator;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

class X509SigV4SignatureTest {

    private static final String PROFILE_ARN =
            "arn:aws:rolesanywhere:us-east-1:111122223333:profile/0f8a6c2e-1d3b-4c5a-9e7f-2a4b6c8d0e1f";
    private static final String ROLE_ARN = "arn:aws:iam::111122223333:role/workload";
    private static final String ANCHOR_ARN =
            "arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/5b9d7f1e-3c2a-4b6d-8e0f-1a3c5e7b9d2f";
    private static final String BODY = "{\"durationSeconds\":3600}";

    private static X509Certificate caCertificate;
    private static X509Certificate rsaLeaf;
    private static PrivateKey rsaKey;
    private static X509Certificate ecLeaf;
    private static PrivateKey ecKey;

    @BeforeAll
    static void issueCertificates() {
        CertificateGenerator generator = new CertificateGenerator();
        CertificateGenerator.GeneratedCertificate ca = generator.generateCaCertificate("X509 SigV4 Test CA");
        caCertificate = Pem.parseCertificate(ca.certificatePem());
        CertificateGenerator.Issuer issuer =
                new CertificateGenerator.Issuer(caCertificate, Pem.parsePrivateKey(ca.privateKeyPem()));
        CertificateGenerator.GeneratedCertificate rsa = generator.generateIssuedCertificate("rsa.workload",
                List.of(), KeyAlgorithm.RSA_2048, null, issuer, CertificateGenerator.LeafUsage.CLIENT);
        rsaLeaf = Pem.parseCertificate(rsa.certificatePem());
        rsaKey = Pem.parsePrivateKey(rsa.privateKeyPem());
        CertificateGenerator.GeneratedCertificate ec = generator.generateIssuedCertificate("ec.workload",
                List.of(), KeyAlgorithm.EC_prime256v1, null, issuer, CertificateGenerator.LeafUsage.CLIENT);
        ecLeaf = Pem.parseCertificate(ec.certificatePem());
        ecKey = Pem.parsePrivateKey(ec.privateKeyPem());
    }

    @Test
    void anRsaSignatureVerifiesAndNamesTheCertificate() throws Exception {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey);

        X509SigV4Signature.Verified verified = X509SigV4Signature.verify(request(signer, signer.sign()),
                "rolesanywhere", Instant.now());

        assertThat(verified.algorithm(), equalTo(X509SigV4Signature.RSA_ALGORITHM));
        assertThat(verified.certificate(), equalTo(rsaLeaf));
        assertThat(verified.scope().region(), equalTo("us-east-1"));
        assertThat(verified.scope().accessKeyId(), equalTo(rsaLeaf.getSerialNumber().toString()));
        assertThat(verified.chain().isEmpty(), is(true));
    }

    @Test
    void anEcdsaSignatureInDerVerifies() throws Exception {
        X509RequestSigner signer = signer(ecLeaf, ecKey);

        X509SigV4Signature.Verified verified = X509SigV4Signature.verify(request(signer, signer.sign()),
                "rolesanywhere", Instant.now());

        assertThat(verified.algorithm(), equalTo(X509SigV4Signature.ECDSA_ALGORITHM));
        assertThat(verified.certificate(), equalTo(ecLeaf));
    }

    @Test
    void theChainHeaderIsDecodedAndSigned() throws Exception {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey).chain(List.of(caCertificate));

        X509SigV4Signature.Verified verified = X509SigV4Signature.verify(request(signer, signer.sign()),
                "rolesanywhere", Instant.now());

        assertThat(verified.chain(), contains(caCertificate));
    }

    @Test
    void aTamperedBodyDoesNotVerify() {
        X509RequestSigner signer = signer(ecLeaf, ecKey);
        Map<String, String> headers = signer.sign();
        X509SigV4Signature.SignedRequest tampered = new X509SigV4Signature.SignedRequest("POST", "/sessions",
                X509RequestSigner.sessionQuery(PROFILE_ARN, ROLE_ARN, ANCHOR_ARN), lookup(headers),
                "{\"durationSeconds\":43200}".getBytes(StandardCharsets.UTF_8));

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(tampered, "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(false));
        assertThat(rejected.getMessage(), containsString("does not verify"));
    }

    @Test
    void aTamperedQueryDoesNotVerify() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey);
        Map<String, String> headers = signer.sign();
        X509SigV4Signature.SignedRequest tampered = new X509SigV4Signature.SignedRequest("POST", "/sessions",
                X509RequestSigner.sessionQuery(PROFILE_ARN, ROLE_ARN + "-admin", ANCHOR_ARN), lookup(headers),
                signer.body());

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(tampered, "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(false));
    }

    @Test
    void anotherCertificatesKeyDoesNotVerify() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey);
        Map<String, String> headers = signer.sign();
        X509RequestSigner forger = signer(ecLeaf, ecKey);
        headers.put("X-Amz-X509", forger.sign().get("X-Amz-X509"));

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, headers), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(false));
    }

    @Test
    void aCredentialNamingAnotherSerialIsRefused() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey).serial(ecLeaf.getSerialNumber().toString());

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(false));
        assertThat(rejected.getMessage(), containsString("serial number"));
    }

    @Test
    void aSerialNotWrittenInDecimalIsMalformed() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey).serial(rsaLeaf.getSerialNumber().toString(16) + "ff");

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(true));
    }

    @Test
    void aDateMoreThanFifteenMinutesOffIsRefused() {
        Instant now = Instant.now();
        X509RequestSigner stale = signer(ecLeaf, ecKey).date(now.minus(Duration.ofMinutes(16)));
        X509RequestSigner early = signer(ecLeaf, ecKey).date(now.plus(Duration.ofMinutes(16)));

        X509SigV4Signature.RejectedException expired = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(stale, stale.sign()), "rolesanywhere", now));
        X509SigV4Signature.RejectedException notYet = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(early, early.sign()), "rolesanywhere", now));

        assertThat(expired.malformed(), is(false));
        assertThat(expired.getMessage(), containsString("Signature expired"));
        assertThat(notYet.getMessage(), containsString("Signature not yet current"));
    }

    @Test
    void aDateWithinTheSkewVerifies() throws Exception {
        Instant now = Instant.now();
        X509RequestSigner signer = signer(ecLeaf, ecKey).date(now.minus(Duration.ofMinutes(14)));

        X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", now);
    }

    @Test
    void signedHeadersWithoutTheCertificateAreMalformed() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey).signedHeaders("content-type;host;x-amz-date");

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(true));
        assertThat(rejected.getMessage(), containsString("x-amz-x509"));
    }

    @Test
    void signedHeadersWithoutHostAreMalformed() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey).signedHeaders("content-type;x-amz-date;x-amz-x509");

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(true));
        assertThat(rejected.getMessage(), containsString("'host'"));
    }

    @Test
    void theMlDsaAlgorithmIsRefusedByName() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey).algorithm("AWS4-X509-MLDSA-65");

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(true));
        assertThat(rejected.getMessage(), containsString("AWS4-X509-MLDSA-65 is not supported"));
    }

    @Test
    void anAlgorithmThatIsNotTheKeysIsMalformed() {
        X509RequestSigner signer = signer(ecLeaf, ecKey).algorithm(X509RequestSigner.RSA);

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(true));
    }

    @Test
    void aScopeForAnotherServiceIsMalformed() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey);

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, signer.sign()), "sts", Instant.now()));

        assertThat(rejected.malformed(), is(true));
    }

    @Test
    void aCertificateThatDoesNotDecodeIsMalformed() {
        X509RequestSigner signer = signer(rsaLeaf, rsaKey);
        Map<String, String> headers = signer.sign();
        headers.put("X-Amz-X509", "bm90IGEgY2VydGlmaWNhdGU=");

        X509SigV4Signature.RejectedException rejected = assertThrows(X509SigV4Signature.RejectedException.class,
                () -> X509SigV4Signature.verify(request(signer, headers), "rolesanywhere", Instant.now()));

        assertThat(rejected.malformed(), is(true));
    }

    @Test
    void onlyAnX509AuthorizationHeaderIsRecognised() {
        assertThat(X509SigV4Signature.isX509("AWS4-X509-RSA-SHA256 Credential=1/20260101/us-east-1/"
                + "rolesanywhere/aws4_request"), is(true));
        assertThat(X509SigV4Signature.isX509("AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/"
                + "rolesanywhere/aws4_request"), is(false));
        assertThat(X509SigV4Signature.isX509(null), is(false));
    }

    private static X509RequestSigner signer(X509Certificate certificate, PrivateKey key) {
        return new X509RequestSigner(certificate, key)
                .host("rolesanywhere.us-east-1.amazonaws.com")
                .query(X509RequestSigner.sessionQuery(PROFILE_ARN, ROLE_ARN, ANCHOR_ARN))
                .body(BODY);
    }

    private static X509SigV4Signature.SignedRequest request(X509RequestSigner signer, Map<String, String> headers) {
        return new X509SigV4Signature.SignedRequest("POST", "/sessions",
                X509RequestSigner.sessionQuery(PROFILE_ARN, ROLE_ARN, ANCHOR_ARN), lookup(headers), signer.body());
    }

    private static UnaryOperator<String> lookup(Map<String, String> headers) {
        Map<String, String> byName = new TreeMap<>();
        headers.forEach((name, value) -> byName.put(name.toLowerCase(Locale.ROOT), value));
        return byName::get;
    }
}
