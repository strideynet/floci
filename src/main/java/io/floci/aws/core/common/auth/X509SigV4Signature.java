package io.floci.aws.core.common.auth;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.function.UnaryOperator;

/**
 * Verification of the X.509 form of SigV4 that IAM Roles Anywhere's {@code CreateSession} takes, as
 * {@code aws_signing_helper} produces it.
 *
 * <p>The canonical request and the string to sign are the ordinary SigV4 ones, built by
 * {@link SigV4Canonicalization}; what differs is the key and the header around them. The
 * {@code Authorization} header names {@code AWS4-X509-RSA-SHA256} or {@code AWS4-X509-ECDSA-SHA256},
 * its {@code Credential} is {@code <serial>/<yyyyMMdd>/<region>/<service>/aws4_request} where the serial
 * is the end-entity certificate's serial number in decimal, and the certificate itself travels base64
 * DER in {@code X-Amz-X509}, its intermediates comma-separated in {@code X-Amz-X509-Chain}. No signing
 * key is derived: the certificate's own private key signs the UTF-8 bytes of the string to sign with
 * SHA-256, PKCS#1 v1.5 for RSA and an ASN.1 DER {@code (r, s)} pair for ECDSA, hex encoded in
 * {@code Signature}. {@code SignedHeaders} must cover {@code host} and {@code x-amz-x509}, and
 * {@code X-Amz-Date} must be within the 15 minutes of clock skew {@code SigV4HeaderSignatureFilter} allows.
 *
 * <p>A request that cannot be read (an unknown or unsupported algorithm, a header missing a part, a
 * certificate that does not decode, a signature that is not hex) is rejected as malformed; one that
 * reads but does not authenticate (a skewed date, a scope dated another day, a serial that is not the
 * certificate's, a signature that does not verify) is rejected as not authenticated.
 */
public final class X509SigV4Signature {

    public static final String RSA_ALGORITHM = "AWS4-X509-RSA-SHA256";
    public static final String ECDSA_ALGORITHM = "AWS4-X509-ECDSA-SHA256";
    public static final String CERTIFICATE_HEADER = "x-amz-x509";
    public static final String CHAIN_HEADER = "x-amz-x509-chain";

    private static final String X509_PREFIX = "AWS4-X509-";
    private static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(15);
    private static final DateTimeFormatter AMZ_DATE =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);

    private X509SigV4Signature() {
    }

    /**
     * The parts of a request the signature covers: the method, the path and query exactly as the client
     * sent them, each header by its lowercase name (null when the request does not carry it), and the body.
     */
    public record SignedRequest(String method, String rawPath, String rawQuery, UnaryOperator<String> headers,
                                byte[] body) {
    }

    /** A request whose signature verified: the algorithm, the scope, the end-entity certificate and its chain. */
    public record Verified(String algorithm, CredentialScope scope, X509Certificate certificate,
                           List<X509Certificate> chain) {
    }

    /** Why a request was refused; {@link #malformed()} tells a request that cannot be read from one that does not authenticate. */
    public static final class RejectedException extends Exception {

        private final boolean malformed;

        private RejectedException(String message, boolean malformed) {
            super(message);
            this.malformed = malformed;
        }

        static RejectedException malformed(String message) {
            return new RejectedException(message, true);
        }

        static RejectedException notAuthenticated(String message) {
            return new RejectedException(message, false);
        }

        public boolean malformed() {
            return malformed;
        }
    }

    /** Whether {@code authorization} names an X.509 signing algorithm, supported or not. */
    public static boolean isX509(String authorization) {
        return authorization != null && authorization.trim().regionMatches(true, 0, X509_PREFIX, 0,
                X509_PREFIX.length());
    }

    /**
     * Verifies {@code request} as signed for {@code service} at {@code now}.
     *
     * @throws RejectedException when the request is malformed or its signature does not authenticate it
     */
    public static Verified verify(SignedRequest request, String service, Instant now) throws RejectedException {
        String authorization = request.headers().apply("authorization");
        if (authorization == null || authorization.isBlank()) {
            throw RejectedException.malformed("The request carries no Authorization header.");
        }
        String trimmed = authorization.trim();
        int space = firstWhitespace(trimmed);
        String algorithm = space < 0 ? trimmed : trimmed.substring(0, space);
        if (!RSA_ALGORITHM.equals(algorithm) && !ECDSA_ALGORITHM.equals(algorithm)) {
            throw RejectedException.malformed("The signing algorithm " + algorithm + " is not supported. Use "
                    + RSA_ALGORITHM + " or " + ECDSA_ALGORITHM + ".");
        }
        SigV4AuthorizationHeader header = SigV4AuthorizationHeader.parse(trimmed, algorithm);
        if (header == null || header.credential() == null || header.signedHeaders() == null
                || header.signature() == null) {
            throw RejectedException.malformed("Authorization header requires 'Credential' (in the form "
                    + "<serial number>/<date>/<region>/" + service + "/aws4_request), 'SignedHeaders' and "
                    + "'Signature' parameters.");
        }
        CredentialScope scope = CredentialScope.parse(header.credential());
        if (scope == null || !service.equals(scope.service())) {
            throw RejectedException.malformed("The Credential " + header.credential() + " is not of the form "
                    + "<serial number>/<date>/<region>/" + service + "/aws4_request.");
        }
        String signedHeaders = header.signedHeaders().toLowerCase(Locale.ROOT);
        for (String required : List.of("host", CERTIFICATE_HEADER)) {
            if (!SigV4RequestValidator.containsHeader(signedHeaders, required)) {
                throw RejectedException.malformed("'" + required + "' must be a 'SignedHeader' in the AWS "
                        + "Authorization.");
            }
        }
        Instant requestTime = requestTime(request.headers().apply("x-amz-date"));
        String amzDate = AMZ_DATE.format(requestTime);
        if (requestTime.isAfter(now.plus(MAX_CLOCK_SKEW))) {
            throw RejectedException.notAuthenticated("Signature not yet current: " + amzDate
                    + " is still later than " + AMZ_DATE.format(now.plus(MAX_CLOCK_SKEW)));
        }
        if (requestTime.isBefore(now.minus(MAX_CLOCK_SKEW))) {
            throw RejectedException.notAuthenticated("Signature expired: " + amzDate + " is now earlier than "
                    + AMZ_DATE.format(now.minus(MAX_CLOCK_SKEW)));
        }
        if (!amzDate.startsWith(scope.date())) {
            throw RejectedException.notAuthenticated("Date in Credential scope does not match YYYYMMDD from "
                    + "ISO-8601 version of date from HTTP: '" + scope.date() + "' != '" + amzDate.substring(0, 8)
                    + "'.");
        }

        X509Certificate certificate = certificate(request.headers().apply(CERTIFICATE_HEADER), "X-Amz-X509");
        List<X509Certificate> chain = chain(request.headers().apply(CHAIN_HEADER));
        if (!scope.accessKeyId().chars().allMatch(Character::isDigit)) {
            throw RejectedException.malformed("The Credential must name the certificate's serial number in "
                    + "decimal, not " + scope.accessKeyId() + ".");
        }
        if (!new BigInteger(scope.accessKeyId()).equals(certificate.getSerialNumber())) {
            throw RejectedException.notAuthenticated("The serial number in the Credential is not the serial "
                    + "number of the certificate in X-Amz-X509.");
        }
        PublicKey key = certificate.getPublicKey();
        boolean rsa = RSA_ALGORITHM.equals(algorithm);
        if (rsa ? !(key instanceof RSAPublicKey) : !(key instanceof ECPublicKey)) {
            throw RejectedException.malformed("The signing algorithm " + algorithm + " does not match the "
                    + key.getAlgorithm() + " key of the certificate in X-Amz-X509.");
        }
        byte[] signature;
        try {
            signature = HexFormat.of().parseHex(header.signature());
        } catch (IllegalArgumentException e) {
            throw RejectedException.malformed("The Signature must be hex encoded.");
        }

        List<String> stringsToSign;
        try {
            stringsToSign = SigV4Canonicalization.stringsToSign(request.method(), request.rawPath(),
                    SigV4Canonicalization.canonicalQueryString(request.rawQuery(), false),
                    SigV4Canonicalization.canonicalHeaders(signedHeaders, name -> {
                        String value = request.headers().apply(name);
                        return value == null ? "" : value;
                    }),
                    signedHeaders,
                    SigV4Canonicalization.payloadHash(request.headers().apply("x-amz-content-sha256"),
                            signedHeaders, request.body(), false),
                    algorithm, amzDate, scope.credentialScope());
        } catch (Exception e) {
            throw RejectedException.malformed("The request could not be canonicalized: " + e.getMessage());
        }
        for (String stringToSign : stringsToSign) {
            if (verifies(rsa ? "SHA256withRSA" : "SHA256withECDSA", key, stringToSign, signature)) {
                return new Verified(algorithm, scope, certificate, chain);
            }
        }
        throw RejectedException.notAuthenticated("The request signature does not verify against the public key "
                + "of the certificate in X-Amz-X509.");
    }

    private static boolean verifies(String jcaAlgorithm, PublicKey key, String stringToSign, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(jcaAlgorithm);
            verifier.initVerify(key);
            verifier.update(stringToSign.getBytes(StandardCharsets.UTF_8));
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            // A signature that is not a valid encoding for the key (an ECDSA value that is not DER) does not verify.
            return false;
        }
    }

    private static Instant requestTime(String value) throws RejectedException {
        if (value == null || value.isBlank()) {
            throw RejectedException.malformed("The request carries no X-Amz-Date header.");
        }
        try {
            return Instant.from(AMZ_DATE.parse(value.trim()));
        } catch (DateTimeParseException e) {
            throw RejectedException.malformed("X-Amz-Date " + value + " is not of the form yyyyMMdd'T'HHmmss'Z'.");
        }
    }

    private static X509Certificate certificate(String encoded, String header) throws RejectedException {
        if (encoded == null || encoded.isBlank()) {
            throw RejectedException.malformed("The request carries no " + header + " certificate.");
        }
        try {
            byte[] der = Base64.getMimeDecoder().decode(encoded.trim());
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(der));
        } catch (IllegalArgumentException | CertificateException | ClassCastException e) {
            throw RejectedException.malformed(header + " is not a base64-encoded DER X.509 certificate.");
        }
    }

    private static List<X509Certificate> chain(String encoded) throws RejectedException {
        List<X509Certificate> chain = new ArrayList<>();
        if (encoded == null || encoded.isBlank()) {
            return chain;
        }
        for (String part : encoded.split(",")) {
            if (!part.isBlank()) {
                chain.add(certificate(part, "X-Amz-X509-Chain"));
            }
        }
        return chain;
    }

    private static int firstWhitespace(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isWhitespace(value.charAt(i))) {
                return i;
            }
        }
        return -1;
    }
}
