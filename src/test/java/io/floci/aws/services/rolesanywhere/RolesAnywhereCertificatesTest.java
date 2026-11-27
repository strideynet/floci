package io.floci.aws.services.rolesanywhere;

import io.floci.aws.core.common.RegionResolver;
import io.floci.aws.core.storage.AccountAwareStorageBackend;
import io.floci.aws.services.rolesanywhere.model.AttributeMapping;
import io.floci.aws.services.rolesanywhere.model.Crl;
import io.floci.aws.services.rolesanywhere.model.Profile;
import io.floci.aws.services.rolesanywhere.model.Subject;
import io.floci.aws.services.rolesanywhere.model.TrustAnchor;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

class RolesAnywhereCertificatesTest {

    private static final String REGION = "us-east-1";
    private static final String ACCOUNT = "000000000000";

    private static RolesAnywhereTestPki.Identity ca;

    @BeforeAll
    static void issueCa() {
        ca = RolesAnywhereTestPki.ca("Tags Test CA");
    }

    @Test
    void theDefaultMappingsTagTheSubjectIssuerAndDnsName() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca,
                "CN=tagged.workload,OU=Payments,O=Example Corp,L=Seattle,ST=Washington,C=US",
                List.of("tagged.example.com", "second.example.com"), false);

        Map<String, String> tags = RolesAnywhereCertificates.sessionTags(defaultMappings(), leaf.certificate());

        assertThat(tags.get("x509Subject/CN"), equalTo("tagged.workload"));
        assertThat(tags.get("x509Subject/OU"), equalTo("Payments"));
        assertThat(tags.get("x509Subject/O"), equalTo("Example Corp"));
        assertThat(tags.get("x509Subject/L"), equalTo("Seattle"));
        assertThat(tags.get("x509Subject/ST"), equalTo("Washington"));
        assertThat(tags.get("x509Subject/C"), equalTo("US"));
        assertThat(tags.get("x509Issuer/CN"), equalTo("Tags Test CA"));
        assertThat(tags, not(hasKey("x509Issuer/O")));
        assertThat(tags.get("x509SAN/Name/DNS"), equalTo("tagged.example.com"));
        assertThat(tags, not(hasKey("x509SAN/Name/URI")));
        assertThat(RolesAnywhereCertificates.commonName(leaf.certificate()), equalTo("tagged.workload"));
    }

    @Test
    void onlyTheMappedSpecifiersBecomeTags() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=narrow.workload,O=Example Corp",
                List.of("narrow.example.com"), true);

        Map<String, String> tags = RolesAnywhereCertificates.sessionTags(
                List.of(new AttributeMapping("x509Subject", List.of("O", "SERIALNUMBER", "NOT-AN-RDN"))),
                leaf.certificate());

        assertThat(tags, equalTo(Map.of("x509Subject/O", "Example Corp")));
    }

    @Test
    void aValueLongerThanATagValueMayBeIsDropped() {
        String longOrganization = "O".repeat(257);
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca,
                "CN=long.workload,O=" + longOrganization, List.of(), false);

        Map<String, String> tags = RolesAnywhereCertificates.sessionTags(defaultMappings(), leaf.certificate());

        assertThat(tags, not(hasKey("x509Subject/O")));
        assertThat(tags.get("x509Subject/CN"), equalTo("long.workload"));
    }

    @Test
    void aSubjectWithoutACommonNameHasNoSourceIdentity() {
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "O=Nameless Corp", List.of(), false);

        assertThat(RolesAnywhereCertificates.commonName(leaf.certificate()), nullValue());
    }

    @Test
    void aSubjectKeepsItsLatestTwentyAttempts() {
        AccountAwareStorageBackend<TrustAnchor> trustAnchors = AccountAwareStorageBackend.inMemory(ACCOUNT);
        AccountAwareStorageBackend<Profile> profiles = AccountAwareStorageBackend.inMemory(ACCOUNT);
        AccountAwareStorageBackend<Crl> crls = AccountAwareStorageBackend.inMemory(ACCOUNT);
        AccountAwareStorageBackend<Subject> subjects = AccountAwareStorageBackend.inMemory(ACCOUNT);
        RolesAnywhereService service = new RolesAnywhereService(trustAnchors, profiles, crls, subjects,
                new RegionResolver(REGION, ACCOUNT));
        RolesAnywhereTestPki.Identity leaf = RolesAnywhereTestPki.leaf(ca, "CN=busy.workload", List.of(), false);

        String subjectArn = null;
        for (int i = 0; i < 25; i++) {
            subjectArn = service.recordSubject(ACCOUNT, REGION, leaf.certificate(), Map.of("attempt", "" + i),
                    i % 2 == 0, Instant.now());
        }

        Subject subject = service.getSubject(subjectArn.substring(subjectArn.lastIndexOf('/') + 1), REGION);
        assertThat(subject.getCredentials(), hasSize(RolesAnywhereService.MAX_SUBJECT_HISTORY));
        assertThat(subject.getInstanceProperties(), hasSize(RolesAnywhereService.MAX_SUBJECT_HISTORY));
        assertThat(subject.getInstanceProperties().get(0).getProperties().get("attempt"), equalTo("5"));
        assertThat(subject.getInstanceProperties().get(19).getProperties().get("attempt"), equalTo("24"));
        assertThat(subject.getCredentials().get(19).isFailed(), is(true));
        assertThat(subject.getCredentials().get(18).isFailed(), is(false));
        assertThat(service.listSubjects(null, null, REGION).items(), hasSize(1));
    }

    private static List<AttributeMapping> defaultMappings() {
        List<AttributeMapping> mappings = new ArrayList<>();
        RolesAnywhereService.DEFAULT_ATTRIBUTE_MAPPINGS.forEach((field, specifiers) ->
                mappings.add(new AttributeMapping(field, specifiers)));
        return mappings;
    }
}
