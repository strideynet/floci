package io.floci.aws.services.rolesanywhere;

import io.floci.aws.core.common.AwsException;
import io.floci.aws.services.rolesanywhere.model.AttributeMapping;
import io.floci.aws.services.rolesanywhere.model.Crl;
import io.floci.aws.services.rolesanywhere.model.TrustAnchor;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.jboss.logging.Logger;

import javax.security.auth.x500.X500Principal;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.X509CRL;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validates the certificate a {@code CreateSession} request presents against the trust anchor it names.
 *
 * <p>A {@code CERTIFICATE_BUNDLE} anchor trusts any end-entity certificate that chains, through the intermediates
 * the request sends in {@code X-Amz-X509-Chain}, to one of the bundle's certificates: the path is built and checked
 * with the JDK's PKIX implementation, revocation checking off, and revocation is then decided by the anchor's own
 * enabled CRLs, as Roles Anywhere does with the CRLs imported against it. The end-entity certificate must be within
 * its validity period, must not be a CA, and must allow {@code digitalSignature} when it declares a key usage. A
 * {@code SELF_SIGNED_REPOSITORY} anchor trusts exactly the certificates it holds, compared byte for byte, while each
 * is within its validity period. Every refusal is {@code AccessDeniedException}. No CRL distribution point is ever
 * fetched.
 */
final class RolesAnywhereCertificates {

    private static final Logger LOG = Logger.getLogger(RolesAnywhereCertificates.class);
    static final String CERTIFICATE_BUNDLE = "CERTIFICATE_BUNDLE";
    static final String SELF_SIGNED_REPOSITORY = "SELF_SIGNED_REPOSITORY";
    private static final int DIGITAL_SIGNATURE = 0;
    private static final int MAX_TAG_VALUE_LENGTH = 256;
    private static final Map<String, Integer> SAN_TYPES = Map.of("Name/DNS", 2, "Name/URI", 6);

    private RolesAnywhereCertificates() {
    }

    /**
     * Refuses {@code certificate} unless {@code anchor} trusts it, with {@code chain} as its intermediates, and none
     * of the enabled {@code crls} revokes it.
     *
     * @throws AwsException {@code AccessDeniedException} naming why the certificate is not trusted
     */
    static void requireTrusted(TrustAnchor anchor, List<Crl> crls, X509Certificate certificate,
                               List<X509Certificate> chain) {
        requireCurrent(certificate);
        List<X509Certificate> anchorCertificates = certificates(anchor.getX509CertificateData());
        if (SELF_SIGNED_REPOSITORY.equals(anchor.getSourceType())) {
            for (X509Certificate trusted : anchorCertificates) {
                if (sameEncoding(trusted, certificate)) {
                    return;
                }
            }
            throw denied("The certificate is not one of the certificates of trust anchor "
                    + anchor.getTrustAnchorArn() + ".");
        }
        if (!CERTIFICATE_BUNDLE.equals(anchor.getSourceType())) {
            throw denied("Trust anchor " + anchor.getTrustAnchorArn() + " of type " + anchor.getSourceType()
                    + " cannot validate a certificate.");
        }
        if (certificate.getBasicConstraints() >= 0) {
            throw denied("The end-entity certificate is a CA certificate.");
        }
        boolean[] keyUsage = certificate.getKeyUsage();
        if (keyUsage != null && (keyUsage.length <= DIGITAL_SIGNATURE || !keyUsage[DIGITAL_SIGNATURE])) {
            throw denied("The end-entity certificate does not allow digitalSignature.");
        }
        buildPath(anchor, anchorCertificates, certificate, chain);
        for (Crl crl : crls) {
            if (crl.isEnabled() && revokes(crl, certificate)) {
                throw denied("The certificate with serial number " + certificate.getSerialNumber()
                        + " is revoked by CRL " + crl.getCrlArn() + ".");
            }
        }
    }

    /**
     * The session tags the certificate's attributes give through the profile's {@code mappings}: for each specifier
     * of {@code x509Subject} and {@code x509Issuer}, the first value of that RDN of the subject or issuer DN under
     * {@code x509Subject/<specifier>} or {@code x509Issuer/<specifier>}, and for {@code Name/DNS} and
     * {@code Name/URI} of {@code x509SAN}, the first subject alternative name of that type under
     * {@code x509SAN/<specifier>}. An attribute the certificate lacks, a specifier that names no attribute, and a
     * value longer than a session tag value may be are left out.
     */
    static Map<String, String> sessionTags(List<AttributeMapping> mappings, X509Certificate certificate) {
        Map<String, String> tags = new LinkedHashMap<>();
        for (AttributeMapping mapping : mappings) {
            for (String specifier : mapping.getSpecifiers()) {
                String value = switch (mapping.getCertificateField()) {
                    case "x509Subject" -> rdnValue(certificate.getSubjectX500Principal(), specifier);
                    case "x509Issuer" -> rdnValue(certificate.getIssuerX500Principal(), specifier);
                    case "x509SAN" -> subjectAlternativeName(certificate, specifier);
                    default -> null;
                };
                if (value != null && value.length() <= MAX_TAG_VALUE_LENGTH) {
                    tags.put(mapping.getCertificateField() + "/" + specifier, value);
                }
            }
        }
        return tags;
    }

    /** The first common name of the certificate's subject, its session's source identity; null when it has none. */
    static String commonName(X509Certificate certificate) {
        return rdnValue(certificate.getSubjectX500Principal(), "CN");
    }

    private static String rdnValue(X500Principal principal, String specifier) {
        ASN1ObjectIdentifier type;
        try {
            type = BCStyle.INSTANCE.attrNameToOID(specifier);
        } catch (IllegalArgumentException e) {
            return null;
        }
        RDN[] rdns = X500Name.getInstance(principal.getEncoded()).getRDNs(type);
        if (rdns.length == 0) {
            return null;
        }
        ASN1Encodable value = rdns[0].getFirst().getValue();
        return value instanceof ASN1String text ? text.getString() : IETFUtils.valueToString(value);
    }

    private static String subjectAlternativeName(X509Certificate certificate, String specifier) {
        Integer type = SAN_TYPES.get(specifier);
        if (type == null) {
            return null;
        }
        try {
            Collection<List<?>> names = certificate.getSubjectAlternativeNames();
            if (names == null) {
                return null;
            }
            for (List<?> name : names) {
                if (name.size() >= 2 && type.equals(name.get(0)) && name.get(1) instanceof String value) {
                    return value;
                }
            }
        } catch (CertificateException e) {
            LOG.debugv("Could not read the subject alternative names of a certificate: {0}", e.getMessage());
        }
        return null;
    }

    private static void buildPath(TrustAnchor anchor, List<X509Certificate> anchorCertificates,
                                  X509Certificate certificate, List<X509Certificate> chain) {
        // java.security.cert.TrustAnchor is qualified: it clashes with the Roles Anywhere model's TrustAnchor.
        Set<java.security.cert.TrustAnchor> trustAnchors = new HashSet<>();
        for (X509Certificate trusted : anchorCertificates) {
            trustAnchors.add(new java.security.cert.TrustAnchor(trusted, null));
        }
        List<Certificate> candidates = new ArrayList<>();
        candidates.add(certificate);
        for (X509Certificate intermediate : chain) {
            if (anchorCertificates.stream().noneMatch(trusted -> sameEncoding(trusted, intermediate))) {
                candidates.add(intermediate);
            }
        }
        try {
            X509CertSelector target = new X509CertSelector();
            target.setCertificate(certificate);
            PKIXBuilderParameters parameters = new PKIXBuilderParameters(trustAnchors, target);
            parameters.setRevocationEnabled(false);
            parameters.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(candidates)));
            CertPathBuilder.getInstance("PKIX").build(parameters);
        } catch (GeneralSecurityException e) {
            LOG.debugv("No certification path from {0} to trust anchor {1}: {2}",
                    certificate.getSubjectX500Principal().getName(), anchor.getTrustAnchorArn(), e.getMessage());
            throw denied("The certificate does not chain to trust anchor " + anchor.getTrustAnchorArn() + ".");
        }
    }

    private static void requireCurrent(X509Certificate certificate) {
        try {
            certificate.checkValidity();
        } catch (CertificateException e) {
            throw denied("The certificate is outside its validity period.");
        }
    }

    private static boolean revokes(Crl crl, X509Certificate certificate) {
        try {
            byte[] data = Base64.getMimeDecoder().decode(crl.getCrlData());
            X509CRL parsed = (X509CRL) CertificateFactory.getInstance("X.509")
                    .generateCRL(new ByteArrayInputStream(data));
            return parsed.isRevoked(certificate);
        } catch (GeneralSecurityException | RuntimeException e) {
            // ImportCrl and UpdateCrl refuse data that does not parse, so a stored CRL always does.
            LOG.warnv("Stored CRL {0} could not be read: {1}", crl.getCrlArn(), e.getMessage());
            return false;
        }
    }

    private static List<X509Certificate> certificates(String pem) {
        List<X509Certificate> result = new ArrayList<>();
        if (pem == null) {
            return result;
        }
        try {
            Collection<? extends Certificate> parsed = CertificateFactory.getInstance("X.509")
                    .generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
            for (Certificate certificate : parsed) {
                if (certificate instanceof X509Certificate x509) {
                    result.add(x509);
                }
            }
        } catch (CertificateException e) {
            // CreateTrustAnchor and UpdateTrustAnchor refuse data that does not parse, so stored data always does.
            LOG.warnv("Stored trust anchor certificates could not be read: {0}", e.getMessage());
        }
        return result;
    }

    private static boolean sameEncoding(X509Certificate left, X509Certificate right) {
        try {
            return Arrays.equals(left.getEncoded(), right.getEncoded());
        } catch (CertificateException e) {
            return false;
        }
    }

    private static AwsException denied(String message) {
        return new AwsException("AccessDeniedException", message, 403);
    }
}
