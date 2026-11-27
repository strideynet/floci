package io.floci.aws.services.rolesanywhere;

import io.floci.aws.core.common.Pem;
import io.floci.aws.services.acm.CertificateGenerator;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

/**
 * Certificates and CRLs for the {@code CreateSession} tests, issued on the fly: a CA from {@link CertificateGenerator}
 * and end-entity certificates it signs through the same generator, with whatever subject DN, SANs, key type and
 * validity a test needs.
 */
final class RolesAnywhereTestPki {

    private static final CertificateGenerator GENERATOR = new CertificateGenerator();

    /** A certificate and the private key of its subject. */
    record Identity(X509Certificate certificate, PrivateKey key) {

        String pem() {
            try {
                return GENERATOR.toPem(certificate);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private RolesAnywhereTestPki() {
    }

    /** A root CA with an RSA 2048 key, the shape {@link CertificateGenerator#generateCaCertificate} issues. */
    static Identity ca(String commonName) {
        CertificateGenerator.GeneratedCertificate ca = GENERATOR.generateCaCertificate(commonName);
        return new Identity(Pem.parseCertificate(ca.certificatePem()), Pem.parsePrivateKey(ca.privateKeyPem()));
    }

    /** An end-entity certificate {@code issuer} signs for {@code subjectDn}, valid from a minute ago for a day. */
    static Identity leaf(Identity issuer, String subjectDn, List<String> dnsNames, boolean ec) {
        Instant now = Instant.now();
        return issue(issuer, subjectDn, dnsNames, ec, false, now.minus(Duration.ofMinutes(1)),
                now.plus(Duration.ofDays(1)));
    }

    /** As {@link #leaf}, but its validity ended an hour ago. */
    static Identity expiredLeaf(Identity issuer, String subjectDn) {
        Instant now = Instant.now();
        return issue(issuer, subjectDn, List.of(), false, false, now.minus(Duration.ofDays(2)),
                now.minus(Duration.ofHours(1)));
    }

    /** As {@link #leaf}, but marked as a CA. */
    static Identity caLeaf(Identity issuer, String subjectDn) {
        Instant now = Instant.now();
        return issue(issuer, subjectDn, List.of(), false, true, now.minus(Duration.ofMinutes(1)),
                now.plus(Duration.ofDays(1)));
    }

    /** A certificate signed with its own EC key, issuer and subject both {@code subjectDn}. */
    static Identity selfSigned(String subjectDn) {
        try {
            KeyPair keys = keyPair(true);
            X500Name name = new X500Name(subjectDn);
            Instant now = Instant.now();
            X509Certificate certificate = GENERATOR.signCertificate(name, keys.getPublic(), name, keys.getPrivate(),
                    List.of(), false, CertificateGenerator.LeafUsage.CLIENT, now.minus(Duration.ofMinutes(1)),
                    now.plus(Duration.ofDays(1)), keys.getPublic());
            return new Identity(certificate, keys.getPrivate());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** A CRL {@code issuer} signs revoking {@code serials}, base64 encoded as {@code ImportCrl} carries it. */
    static String crlData(Identity issuer, BigInteger... serials) {
        try {
            Instant now = Instant.now();
            X509v2CRLBuilder builder = new JcaX509v2CRLBuilder(issuer.certificate().getSubjectX500Principal(),
                    Date.from(now.minus(Duration.ofMinutes(1))));
            builder.setNextUpdate(Date.from(now.plus(Duration.ofDays(7))));
            for (BigInteger serial : serials) {
                builder.addCRLEntry(serial, Date.from(now.minus(Duration.ofMinutes(1))), CRLReason.keyCompromise);
            }
            byte[] der = builder.build(new JcaContentSignerBuilder("SHA256WithRSA").build(issuer.key())).getEncoded();
            return Base64.getEncoder().encodeToString(der);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Identity issue(Identity issuer, String subjectDn, List<String> dnsNames, boolean ec, boolean asCa,
                                  Instant notBefore, Instant notAfter) {
        try {
            KeyPair keys = keyPair(ec);
            X500Name issuerDn = X500Name.getInstance(issuer.certificate().getSubjectX500Principal().getEncoded());
            X509Certificate certificate = GENERATOR.signCertificate(new X500Name(subjectDn), keys.getPublic(),
                    issuerDn, issuer.key(), dnsNames, asCa, asCa ? null : CertificateGenerator.LeafUsage.CLIENT,
                    notBefore, notAfter, issuer.certificate().getPublicKey());
            return new Identity(certificate, keys.getPrivate());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyPair keyPair(boolean ec) throws Exception {
        if (ec) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    /** The PEM of several certificates, one after another, as a bundle's {@code x509CertificateData} holds them. */
    static String bundle(Identity... identities) {
        StringBuilder pem = new StringBuilder();
        for (Identity identity : identities) {
            pem.append(identity.pem());
        }
        return pem.toString();
    }
}
