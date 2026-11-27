package io.floci.aws.testing;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * Signs a request the way {@code aws_signing_helper} signs IAM Roles Anywhere's {@code CreateSession}, written here
 * from the helper's description rather than from Floci's own canonicalization so a test checks one against the
 * other: SigV4's canonical request, the string to sign under {@code AWS4-X509-RSA-SHA256} or
 * {@code AWS4-X509-ECDSA-SHA256}, and the certificate's key signing its UTF-8 bytes with SHA-256 (PKCS#1 v1.5 for
 * RSA, ASN.1 DER for ECDSA), hex encoded. The {@code Credential} names the certificate's serial number in decimal.
 *
 * <p>Every part a test may want to get wrong can be overridden: the algorithm word, the serial, the signed headers
 * and the date.
 */
public final class X509RequestSigner {

    public static final String RSA = "AWS4-X509-RSA-SHA256";
    public static final String ECDSA = "AWS4-X509-ECDSA-SHA256";
    private static final DateTimeFormatter AMZ_DATE =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);

    private final X509Certificate certificate;
    private final PrivateKey key;
    private List<X509Certificate> chain = List.of();
    private String method = "POST";
    private String host = "localhost";
    private String path = "/sessions";
    private String query = "";
    private String region = "us-east-1";
    private String service = "rolesanywhere";
    private String contentType = "application/json";
    private byte[] body = new byte[0];
    private Instant date = Instant.now();
    private String algorithm;
    private String serial;
    private String signedHeaders;

    public X509RequestSigner(X509Certificate certificate, PrivateKey key) {
        this.certificate = certificate;
        this.key = key;
    }

    public X509RequestSigner chain(List<X509Certificate> chain) {
        this.chain = chain;
        return this;
    }

    public X509RequestSigner method(String method) {
        this.method = method;
        return this;
    }

    public X509RequestSigner host(String host) {
        this.host = host;
        return this;
    }

    public X509RequestSigner path(String path) {
        this.path = path;
        return this;
    }

    /** The query string as it is sent, already percent-encoded, without the {@code ?}. */
    public X509RequestSigner query(String query) {
        this.query = query;
        return this;
    }

    public X509RequestSigner region(String region) {
        this.region = region;
        return this;
    }

    public X509RequestSigner body(String body) {
        this.body = body.getBytes(StandardCharsets.UTF_8);
        return this;
    }

    public X509RequestSigner date(Instant date) {
        this.date = date;
        return this;
    }

    public X509RequestSigner algorithm(String algorithm) {
        this.algorithm = algorithm;
        return this;
    }

    public X509RequestSigner serial(String serial) {
        this.serial = serial;
        return this;
    }

    /** The semicolon-separated, lowercase, sorted names to sign, in place of every header this signer sends. */
    public X509RequestSigner signedHeaders(String signedHeaders) {
        this.signedHeaders = signedHeaders;
        return this;
    }

    public byte[] body() {
        return body.clone();
    }

    /** The query parameters of {@code CreateSession}, percent-encoded as the helper's SDK serializer sends them. */
    public static String sessionQuery(String profileArn, String roleArn, String trustAnchorArn) {
        return "profileArn=" + encode(profileArn) + "&roleArn=" + encode(roleArn) + "&trustAnchorArn="
                + encode(trustAnchorArn);
    }

    /** The headers to send, {@code Authorization} included, in the case the helper sends them. */
    public Map<String, String> sign() {
        try {
            String amzDate = AMZ_DATE.format(date);
            Map<String, String> sent = new LinkedHashMap<>();
            sent.put("Content-Type", contentType);
            sent.put("Host", host);
            sent.put("X-Amz-Date", amzDate);
            sent.put("X-Amz-X509", Base64.getEncoder().encodeToString(certificate.getEncoded()));
            if (!chain.isEmpty()) {
                List<String> encoded = new ArrayList<>();
                for (X509Certificate intermediate : chain) {
                    encoded.add(Base64.getEncoder().encodeToString(intermediate.getEncoded()));
                }
                sent.put("X-Amz-X509-Chain", String.join(",", encoded));
            }
            Map<String, String> byName = new TreeMap<>();
            sent.forEach((name, value) -> byName.put(name.toLowerCase(Locale.ROOT), value.trim()));
            String names = signedHeaders != null ? signedHeaders : String.join(";", byName.keySet());
            StringBuilder canonicalHeaders = new StringBuilder();
            for (String name : names.split(";")) {
                canonicalHeaders.append(name).append(':').append(byName.getOrDefault(name, "")).append('\n');
            }
            String canonicalRequest = method + "\n" + path + "\n" + canonicalQuery(query) + "\n"
                    + canonicalHeaders + "\n" + names + "\n" + hex(sha256(body));
            String word = algorithm != null ? algorithm : (key instanceof ECPrivateKey ? ECDSA : RSA);
            String scope = amzDate.substring(0, 8) + "/" + region + "/" + service + "/aws4_request";
            String stringToSign = word + "\n" + amzDate + "\n" + scope + "\n"
                    + hex(sha256(canonicalRequest.getBytes(StandardCharsets.UTF_8)));
            Signature signer = Signature.getInstance(key instanceof ECPrivateKey ? "SHA256withECDSA"
                    : "SHA256withRSA");
            signer.initSign(key);
            signer.update(stringToSign.getBytes(StandardCharsets.UTF_8));
            String credentialSerial = serial != null ? serial : certificate.getSerialNumber().toString();
            sent.put("Authorization", word + " Credential=" + credentialSerial + "/" + scope + ", SignedHeaders="
                    + names + ", Signature=" + hex(signer.sign()));
            return sent;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not sign the request: " + e.getMessage(), e);
        }
    }

    private static String canonicalQuery(String query) {
        if (query == null || query.isEmpty()) {
            return "";
        }
        List<String[]> pairs = new ArrayList<>();
        for (String pair : query.split("&")) {
            int equals = pair.indexOf('=');
            String name = URLDecoder.decode(equals < 0 ? pair : pair.substring(0, equals), StandardCharsets.UTF_8);
            String value = equals < 0 ? "" : URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8);
            pairs.add(new String[] {encode(name), encode(value)});
        }
        return pairs.stream().sorted((a, b) -> a[0].equals(b[0]) ? a[1].compareTo(b[1]) : a[0].compareTo(b[0]))
                .map(pair -> pair[0] + "=" + pair[1]).collect(Collectors.joining("&"));
    }

    /** RFC 3986 percent-encoding: unreserved characters stay, everything else, {@code /} included, is escaped. */
    private static String encode(String value) {
        StringBuilder encoded = new StringBuilder();
        for (byte raw : value.getBytes(StandardCharsets.UTF_8)) {
            int b = raw & 0xFF;
            if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
                    || b == '-' || b == '_' || b == '.' || b == '~') {
                encoded.append((char) b);
            } else {
                encoded.append(String.format("%%%02X", b));
            }
        }
        return encoded.toString();
    }

    private static byte[] sha256(byte[] data) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private static String hex(byte[] data) {
        return HexFormat.of().formatHex(data);
    }
}
