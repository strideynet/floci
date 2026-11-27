package io.floci.aws.services.cloudformation.provisioners;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.services.cloudformation.CloudFormationTemplateEngine;
import io.floci.aws.services.cloudformation.model.StackResource;
import io.floci.aws.services.rolesanywhere.RolesAnywhereService;
import io.floci.aws.services.rolesanywhere.model.AttributeMapping;
import io.floci.aws.services.rolesanywhere.model.Crl;
import io.floci.aws.services.rolesanywhere.model.NotificationSetting;
import io.floci.aws.services.rolesanywhere.model.Profile;
import io.floci.aws.services.rolesanywhere.model.TrustAnchor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RolesAnywhereCfnProvisionerTest {

    private static final String REGION = "eu-west-1";
    private static final String ARN_PREFIX = "arn:aws:rolesanywhere:eu-west-1:000000000000:";
    private static final String ANCHOR_ID = "11111111-1111-1111-1111-111111111111";
    private static final String PROFILE_ID = "22222222-2222-2222-2222-222222222222";
    private static final String CRL_ID = "33333333-3333-3333-3333-333333333333";
    private static final String NEW_PROFILE_ID = "44444444-4444-4444-4444-444444444444";
    private static final String NEW_CRL_ID = "55555555-5555-5555-5555-555555555555";
    private static final String ROLE_ARN = "arn:aws:iam::000000000000:role/workload";
    private static final String CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    private static final String CRL_PEM = "-----BEGIN X509 CRL-----\nMIHH\n-----END X509 CRL-----";

    private final RolesAnywhereService service = mock(RolesAnywhereService.class);
    private final RolesAnywhereCfnProvisioner provisioner = new RolesAnywhereCfnProvisioner(service);
    private final ObjectMapper mapper = new ObjectMapper();
    private final Map<String, Map<String, String>> tags = new HashMap<>();
    private TrustAnchor anchor;
    private Profile profile;
    private Crl crl;

    /**
     * A stand-in for the service: it answers the identifiers the Roles Anywhere API would, and keeps
     * the tags so a reconcile can be checked. That a stack-created resource reads back through the
     * API is asserted by {@code RolesAnywhereCfnIntegrationTest}.
     */
    @BeforeEach
    void stubService() {
        anchor = new TrustAnchor();
        anchor.setTrustAnchorId(ANCHOR_ID);
        anchor.setTrustAnchorArn(ARN_PREFIX + "trust-anchor/" + ANCHOR_ID);
        anchor.setName("anchor");
        anchor.setSourceType("CERTIFICATE_BUNDLE");
        anchor.setX509CertificateData(CA_PEM);
        anchor.setEnabled(true);
        anchor.setCrlDpRevocationEnabled(false);
        anchor.setNotificationSettings(new ArrayList<>(List.of(
                new NotificationSetting("CA_CERTIFICATE_EXPIRY", "ALL", true, 45, "rolesanywhere.amazonaws.com"),
                new NotificationSetting("END_ENTITY_CERTIFICATE_EXPIRY", "ALL", true, 45,
                        "rolesanywhere.amazonaws.com"))));
        when(service.createTrustAnchor(any(), eq(REGION))).thenReturn(anchor);
        when(service.getTrustAnchor(ANCHOR_ID, REGION)).thenReturn(anchor);

        profile = profileWithId(PROFILE_ID);
        when(service.createProfile(any(), eq(REGION))).thenReturn(profile);
        when(service.getProfile(PROFILE_ID, REGION)).thenReturn(profile);

        crl = crlWithId(CRL_ID);
        when(service.importCrl(any(), eq(REGION))).thenReturn(crl);
        when(service.getCrl(CRL_ID, REGION)).thenReturn(crl);

        when(service.listTagsForResource(anyString(), eq(REGION)))
                .thenAnswer(inv -> new LinkedHashMap<>(tags.getOrDefault(inv.<String>getArgument(0), Map.of())));
    }

    private static Profile profileWithId(String id) {
        Profile p = new Profile();
        p.setProfileId(id);
        p.setProfileArn(ARN_PREFIX + "profile/" + id);
        p.setName("profile");
        p.setRoleArns(List.of(ROLE_ARN));
        p.setManagedPolicyArns(List.of());
        p.setDurationSeconds(3600);
        p.setEnabled(true);
        p.setAcceptRoleSessionName(false);
        p.setAttributeMappings(new ArrayList<>(List.of(
                new AttributeMapping("x509Subject", List.of("CN")),
                new AttributeMapping("x509SAN", List.of("Name/DNS")))));
        return p;
    }

    private static Crl crlWithId(String id) {
        Crl c = new Crl();
        c.setCrlId(id);
        c.setCrlArn(ARN_PREFIX + "crl/" + id);
        c.setName("crl");
        c.setCrlData("AAAA");
        c.setTrustAnchorArn(ARN_PREFIX + "trust-anchor/" + ANCHOR_ID);
        c.setEnabled(true);
        return c;
    }

    private ProvisionContext ctx(String priorPhysicalId, JsonNode priorProperties) {
        CloudFormationTemplateEngine engine = mock(CloudFormationTemplateEngine.class);
        when(engine.resolve(any())).thenAnswer(inv -> {
            JsonNode node = inv.getArgument(0);
            return node == null || node.isMissingNode() ? null : node.asText();
        });
        when(engine.resolveNode(any())).thenAnswer(inv -> inv.getArgument(0));
        when(engine.resolveNodeOmittingNoValue(any())).thenAnswer(inv -> inv.getArgument(0));
        when(engine.resolveStringList(any())).thenAnswer(inv -> {
            JsonNode node = inv.getArgument(0);
            List<String> values = new ArrayList<>();
            node.forEach(value -> values.add(value.asText()));
            return values;
        });
        return new ProvisionContext(engine, REGION, "000000000000", "my-stack", priorPhysicalId, event -> { },
                priorProperties);
    }

    private ProvisionContext ctx() {
        return ctx(null, null);
    }

    private static StackResource resource(String type, String logicalId) {
        StackResource r = new StackResource();
        r.setLogicalId(logicalId);
        r.setResourceType(type);
        r.setAttributes(new HashMap<>());
        return r;
    }

    private ObjectNode anchorProps() {
        ObjectNode props = mapper.createObjectNode().put("Name", "anchor");
        ObjectNode source = props.putObject("Source").put("SourceType", "CERTIFICATE_BUNDLE");
        source.putObject("SourceData").put("X509CertificateData", CA_PEM);
        return props;
    }

    private ObjectNode profileProps() {
        ObjectNode props = mapper.createObjectNode().put("Name", "profile");
        props.putArray("RoleArns").add(ROLE_ARN);
        return props;
    }

    private ObjectNode crlProps() {
        return mapper.createObjectNode().put("Name", "crl").put("CrlData", CRL_PEM)
                .put("TrustAnchorArn", ARN_PREFIX + "trust-anchor/" + ANCHOR_ID);
    }

    @Test
    void trustAnchorRefsItsIdAndExposesTheSchemaAttributes() {
        StackResource r = resource("AWS::RolesAnywhere::TrustAnchor", "Anchor");

        provisioner.provision(r, anchorProps(), ctx());

        assertEquals(ANCHOR_ID, r.getPhysicalId());
        assertEquals(ANCHOR_ID, r.getAttributes().get("TrustAnchorId"));
        assertEquals(ARN_PREFIX + "trust-anchor/" + ANCHOR_ID, r.getAttributes().get("TrustAnchorArn"));
    }

    @Test
    void trustAnchorPropertiesReachTheServiceAsWireMembers() {
        ObjectNode props = anchorProps().put("Enabled", false).put("CrlDpRevocationEnabled", true);
        props.putArray("NotificationSettings").addObject().put("Enabled", false)
                .put("Event", "CA_CERTIFICATE_EXPIRY").put("Threshold", "30").put("Channel", "ALL");
        props.putArray("Tags").addObject().put("Key", "team").put("Value", "identity");

        provisioner.provision(resource("AWS::RolesAnywhere::TrustAnchor", "Anchor"), props, ctx());

        ArgumentCaptor<JsonNode> request = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).createTrustAnchor(request.capture(), eq(REGION));
        JsonNode wire = request.getValue();
        assertEquals("anchor", wire.path("name").asText());
        assertEquals("CERTIFICATE_BUNDLE", wire.path("source").path("sourceType").asText());
        assertEquals(CA_PEM, wire.path("source").path("sourceData").path("x509CertificateData").asText());
        assertFalse(wire.path("enabled").asBoolean(true));
        assertTrue(wire.path("crlDpRevocationEnabled").asBoolean());
        JsonNode setting = wire.path("notificationSettings").get(0);
        assertFalse(setting.path("enabled").asBoolean(true));
        assertEquals("CA_CERTIFICATE_EXPIRY", setting.path("event").asText());
        assertEquals(30, setting.path("threshold").asInt());
        assertTrue(setting.path("threshold").isInt());
        assertEquals("ALL", setting.path("channel").asText());
        assertEquals("team", wire.path("tags").get(0).path("key").asText());
        assertEquals("identity", wire.path("tags").get(0).path("value").asText());
    }

    @Test
    void omittedEnabledIsLeftToTheServiceDefault() {
        provisioner.provision(resource("AWS::RolesAnywhere::TrustAnchor", "Anchor"), anchorProps(), ctx());
        provisioner.provision(resource("AWS::RolesAnywhere::Profile", "Profile"), profileProps(), ctx());
        provisioner.provision(resource("AWS::RolesAnywhere::CRL", "Crl"), crlProps(), ctx());

        ArgumentCaptor<JsonNode> anchorRequest = ArgumentCaptor.forClass(JsonNode.class);
        ArgumentCaptor<JsonNode> profileRequest = ArgumentCaptor.forClass(JsonNode.class);
        ArgumentCaptor<JsonNode> crlRequest = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).createTrustAnchor(anchorRequest.capture(), eq(REGION));
        verify(service).createProfile(profileRequest.capture(), eq(REGION));
        verify(service).importCrl(crlRequest.capture(), eq(REGION));
        assertFalse(anchorRequest.getValue().has("enabled"));
        assertFalse(profileRequest.getValue().has("enabled"));
        assertFalse(crlRequest.getValue().has("enabled"));
    }

    @Test
    void profileRefsItsIdAndPutsTheDeclaredAttributeMappings() {
        ObjectNode props = profileProps().put("DurationSeconds", 1800).put("RequireInstanceProperties", true)
                .put("AcceptRoleSessionName", true).put("SessionPolicy", "{\"Version\":\"2012-10-17\"}");
        props.putArray("ManagedPolicyArns").add("arn:aws:iam::aws:policy/ReadOnlyAccess");
        ObjectNode mapping = props.putArray("AttributeMappings").addObject().put("CertificateField", "x509Subject");
        mapping.putArray("MappingRules").addObject().put("Specifier", "CN");
        StackResource r = resource("AWS::RolesAnywhere::Profile", "Profile");

        provisioner.provision(r, props, ctx());

        assertEquals(PROFILE_ID, r.getPhysicalId());
        assertEquals(PROFILE_ID, r.getAttributes().get("ProfileId"));
        assertEquals(ARN_PREFIX + "profile/" + PROFILE_ID, r.getAttributes().get("ProfileArn"));
        ArgumentCaptor<JsonNode> request = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).createProfile(request.capture(), eq(REGION));
        JsonNode wire = request.getValue();
        assertEquals(ROLE_ARN, wire.path("roleArns").get(0).asText());
        assertEquals("arn:aws:iam::aws:policy/ReadOnlyAccess", wire.path("managedPolicyArns").get(0).asText());
        assertEquals(1800, wire.path("durationSeconds").asInt());
        assertTrue(wire.path("requireInstanceProperties").asBoolean());
        assertTrue(wire.path("acceptRoleSessionName").asBoolean());
        assertEquals("{\"Version\":\"2012-10-17\"}", wire.path("sessionPolicy").asText());
        ArgumentCaptor<JsonNode> put = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).putAttributeMapping(eq(PROFILE_ID), put.capture(), eq(REGION));
        assertEquals("x509Subject", put.getValue().path("certificateField").asText());
        assertEquals("CN", put.getValue().path("mappingRules").get(0).path("specifier").asText());
    }

    @Test
    void aProfileWhoseMappingsCannotBePutIsDeletedAgain() {
        ObjectNode props = profileProps();
        ObjectNode mapping = props.putArray("AttributeMappings").addObject().put("CertificateField", "x509Subject");
        mapping.putArray("MappingRules").addObject().put("Specifier", "CN");
        doThrow(new AwsException("ValidationException", "bad", 400))
                .when(service).putAttributeMapping(anyString(), any(), anyString());

        assertThrows(AwsException.class,
                () -> provisioner.provision(resource("AWS::RolesAnywhere::Profile", "Profile"), props, ctx()));

        verify(service).deleteProfile(PROFILE_ID, REGION);
    }

    @Test
    void crlRefsItsIdAndCarriesPemDataAsTheBase64Blob() {
        StackResource r = resource("AWS::RolesAnywhere::CRL", "Crl");

        provisioner.provision(r, crlProps(), ctx());

        assertEquals(CRL_ID, r.getPhysicalId());
        assertEquals(Map.of("CrlId", CRL_ID), withoutBookkeeping(r.getAttributes()));
        ArgumentCaptor<JsonNode> request = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).importCrl(request.capture(), eq(REGION));
        assertEquals(Base64.getEncoder().encodeToString(CRL_PEM.getBytes(StandardCharsets.US_ASCII)),
                request.getValue().path("crlData").asText());
        assertEquals(ARN_PREFIX + "trust-anchor/" + ANCHOR_ID, request.getValue().path("trustAnchorArn").asText());
    }

    @Test
    void base64CrlDataIsPassedThrough() {
        String encoded = Base64.getEncoder().encodeToString(CRL_PEM.getBytes(StandardCharsets.US_ASCII));

        provisioner.provision(resource("AWS::RolesAnywhere::CRL", "Crl"), crlProps().put("CrlData", encoded), ctx());

        ArgumentCaptor<JsonNode> request = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).importCrl(request.capture(), eq(REGION));
        assertEquals(encoded, request.getValue().path("crlData").asText());
    }

    @Test
    void trustAnchorUpdateChangesItInPlaceAndReconcilesTags() {
        StackResource r = resource("AWS::RolesAnywhere::TrustAnchor", "Anchor");
        provisioner.provision(r, anchorProps(), ctx());
        tags.put(anchor.getTrustAnchorArn(), Map.of("old", "1", "team", "a"));

        ObjectNode updated = anchorProps().put("Name", "renamed").put("Enabled", false);
        updated.putArray("Tags").addObject().put("Key", "team").put("Value", "b");
        provisioner.provision(r, updated, ctx(ANCHOR_ID, anchorProps()));

        assertEquals(ANCHOR_ID, r.getPhysicalId());
        verify(service, never()).deleteTrustAnchor(anyString(), anyString());
        ArgumentCaptor<JsonNode> update = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).updateTrustAnchor(eq(ANCHOR_ID), update.capture(), eq(REGION));
        assertEquals("renamed", update.getValue().path("name").asText());
        assertEquals(CA_PEM, update.getValue().path("source").path("sourceData").path("x509CertificateData").asText());
        verify(service).setTrustAnchorEnabled(ANCHOR_ID, false, REGION);
        ArgumentCaptor<JsonNode> untag = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).untagResource(untag.capture(), eq(REGION));
        assertEquals("[\"old\"]", untag.getValue().path("tagKeys").toString());
        ArgumentCaptor<JsonNode> tag = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).tagResource(tag.capture(), eq(REGION));
        assertEquals("[{\"key\":\"team\",\"value\":\"b\"}]", tag.getValue().path("tags").toString());
        assertEquals(ANCHOR_ID, r.getAttributes().get("TrustAnchorId"));
        assertEquals(anchor.getTrustAnchorArn(), r.getAttributes().get("TrustAnchorArn"));
    }

    @Test
    void anUpdateWithEnabledOmittedReEnablesADisabledResource() {
        StackResource r = resource("AWS::RolesAnywhere::CRL", "Crl");
        provisioner.provision(r, crlProps(), ctx());
        crl.setEnabled(false);

        provisioner.provision(r, crlProps(), ctx(CRL_ID, crlProps()));

        verify(service).setCrlEnabled(CRL_ID, true, REGION);
    }

    @Test
    void aNotificationSettingTheTemplateNoLongerDeclaresIsReset() {
        StackResource r = resource("AWS::RolesAnywhere::TrustAnchor", "Anchor");
        ObjectNode declared = anchorProps();
        declared.putArray("NotificationSettings").addObject().put("Enabled", false)
                .put("Event", "END_ENTITY_CERTIFICATE_EXPIRY");
        provisioner.provision(r, declared, ctx());

        provisioner.provision(r, anchorProps(), ctx(ANCHOR_ID, declared));

        ArgumentCaptor<JsonNode> reset = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).resetNotificationSettings(reset.capture(), eq(REGION));
        assertEquals(ANCHOR_ID, reset.getValue().path("trustAnchorId").asText());
        assertEquals("[{\"event\":\"END_ENTITY_CERTIFICATE_EXPIRY\",\"channel\":\"ALL\"}]",
                reset.getValue().path("notificationSettingKeys").toString());
        verify(service, never()).putNotificationSettings(any(), anyString());
    }

    @Test
    void profileUpdateWritesEveryMutablePropertyAndDropsAFieldNoLongerMapped() {
        StackResource r = resource("AWS::RolesAnywhere::Profile", "Profile");
        ObjectNode prior = profileProps().put("DurationSeconds", 900);
        ObjectNode mapping = prior.putArray("AttributeMappings").addObject().put("CertificateField", "x509SAN");
        mapping.putArray("MappingRules").addObject().put("Specifier", "Name/DNS");
        provisioner.provision(r, prior, ctx());

        ObjectNode updated = profileProps().put("Name", "renamed");
        provisioner.provision(r, updated, ctx(PROFILE_ID, prior));

        assertEquals(PROFILE_ID, r.getPhysicalId());
        ArgumentCaptor<JsonNode> update = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).updateProfile(eq(PROFILE_ID), update.capture(), eq(REGION));
        JsonNode wire = update.getValue();
        assertEquals("renamed", wire.path("name").asText());
        assertEquals(3600, wire.path("durationSeconds").asInt());
        assertEquals("[]", wire.path("managedPolicyArns").toString());
        assertFalse(wire.path("acceptRoleSessionName").asBoolean(true));
        verify(service).deleteAttributeMapping(PROFILE_ID, "x509SAN", null, REGION);
        verify(service, never()).setProfileEnabled(anyString(), anyBoolean(), anyString());
    }

    @Test
    void changedRequireInstancePropertiesReplacesTheProfile() {
        StackResource r = resource("AWS::RolesAnywhere::Profile", "Profile");
        provisioner.provision(r, profileProps(), ctx());
        Profile replacement = profileWithId(NEW_PROFILE_ID);
        when(service.createProfile(any(), eq(REGION))).thenReturn(replacement);

        ObjectNode changed = profileProps().put("RequireInstanceProperties", true);
        provisioner.provision(r, changed, ctx(PROFILE_ID, profileProps()));

        assertEquals(NEW_PROFILE_ID, r.getPhysicalId());
        assertEquals(ARN_PREFIX + "profile/" + NEW_PROFILE_ID, r.getAttributes().get("ProfileArn"));
        verify(service, never()).updateProfile(anyString(), any(), anyString());
        assertTrue(provisioner.hasReplacementUpdate(r));
        assertEquals(PROFILE_ID, provisioner.updateCleanupPhysicalId(r));
        assertTrue(provisioner.completeUpdate(r).complete());
        verify(service).deleteProfile(PROFILE_ID, REGION);
    }

    @Test
    void rolledBackProfileReplacementRestoresThePriorProfile() {
        StackResource r = resource("AWS::RolesAnywhere::Profile", "Profile");
        provisioner.provision(r, profileProps(), ctx());
        when(service.createProfile(any(), eq(REGION))).thenReturn(profileWithId(NEW_PROFILE_ID));
        provisioner.provision(r, profileProps().put("RequireInstanceProperties", true),
                ctx(PROFILE_ID, profileProps()));

        assertTrue(provisioner.rollbackUpdate(r));

        assertEquals(PROFILE_ID, r.getPhysicalId());
        assertEquals(PROFILE_ID, r.getAttributes().get("ProfileId"));
        verify(service).deleteProfile(NEW_PROFILE_ID, REGION);
    }

    @Test
    void changedTrustAnchorArnReplacesTheCrl() {
        StackResource r = resource("AWS::RolesAnywhere::CRL", "Crl");
        provisioner.provision(r, crlProps(), ctx());
        when(service.importCrl(any(), eq(REGION))).thenReturn(crlWithId(NEW_CRL_ID));

        ObjectNode moved = crlProps().put("TrustAnchorArn", ARN_PREFIX + "trust-anchor/other");
        provisioner.provision(r, moved, ctx(CRL_ID, crlProps()));

        assertEquals(NEW_CRL_ID, r.getPhysicalId());
        verify(service, never()).updateCrl(anyString(), any(), anyString());
        assertEquals(CRL_ID, provisioner.updateCleanupPhysicalId(r));
    }

    @Test
    void crlUpdateInPlaceRenamesIt() {
        StackResource r = resource("AWS::RolesAnywhere::CRL", "Crl");
        provisioner.provision(r, crlProps(), ctx());

        provisioner.provision(r, crlProps().put("Name", "renamed"), ctx(CRL_ID, crlProps()));

        assertEquals(CRL_ID, r.getPhysicalId());
        ArgumentCaptor<JsonNode> update = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).updateCrl(eq(CRL_ID), update.capture(), eq(REGION));
        assertEquals("renamed", update.getValue().path("name").asText());
        assertFalse(provisioner.hasReplacementUpdate(r));
    }

    @Test
    void rollbackOfAnInPlaceUpdatePutsThePriorStateBack() {
        StackResource r = resource("AWS::RolesAnywhere::TrustAnchor", "Anchor");
        provisioner.provision(r, anchorProps(), ctx());
        tags.put(anchor.getTrustAnchorArn(), Map.of("team", "a"));
        ObjectNode updated = anchorProps().put("Name", "renamed");
        provisioner.provision(r, updated, ctx(ANCHOR_ID, anchorProps()));
        tags.put(anchor.getTrustAnchorArn(), Map.of());

        assertTrue(provisioner.rollbackUpdate(r));

        ArgumentCaptor<JsonNode> update = ArgumentCaptor.forClass(JsonNode.class);
        verify(service, times(2)).updateTrustAnchor(eq(ANCHOR_ID), update.capture(), eq(REGION));
        assertEquals("anchor", update.getAllValues().get(1).path("name").asText());
        ArgumentCaptor<JsonNode> tag = ArgumentCaptor.forClass(JsonNode.class);
        verify(service).tagResource(tag.capture(), eq(REGION));
        assertEquals("[{\"key\":\"team\",\"value\":\"a\"}]", tag.getValue().path("tags").toString());
        assertFalse(r.getAttributes().containsKey("__FlociRolesAnywhereUpdateSnapshot"));
    }

    @Test
    void deleteUsesTheServiceDeleteForEachType() {
        provisioner.delete("AWS::RolesAnywhere::TrustAnchor", ANCHOR_ID, REGION);
        provisioner.delete("AWS::RolesAnywhere::Profile", PROFILE_ID, REGION);
        provisioner.delete("AWS::RolesAnywhere::CRL", CRL_ID, REGION);

        verify(service).deleteTrustAnchor(ANCHOR_ID, REGION);
        verify(service).deleteProfile(PROFILE_ID, REGION);
        verify(service).deleteCrl(CRL_ID, REGION);
    }

    @Test
    void anAlreadyDeletedResourceCountsAsDeleted() {
        when(service.deleteCrl(CRL_ID, REGION))
                .thenThrow(new AwsException("ResourceNotFoundException", "gone", 404));

        provisioner.delete("AWS::RolesAnywhere::CRL", CRL_ID, REGION);

        verify(service).deleteCrl(CRL_ID, REGION);
    }

    @Test
    void anyOtherDeleteFailurePropagates() {
        when(service.deleteProfile(PROFILE_ID, REGION))
                .thenThrow(new AwsException("AccessDeniedException", "no", 403));

        AwsException e = assertThrows(AwsException.class,
                () -> provisioner.delete("AWS::RolesAnywhere::Profile", PROFILE_ID, REGION));

        assertEquals("AccessDeniedException", e.getErrorCode());
    }

    @Test
    void missingRequiredPropertiesAreRefused() {
        Map<String, ObjectNode> cases = new LinkedHashMap<>();
        cases.put("AWS::RolesAnywhere::TrustAnchor|Name", (ObjectNode) anchorProps().without("Name"));
        cases.put("AWS::RolesAnywhere::TrustAnchor|Source", (ObjectNode) anchorProps().without("Source"));
        cases.put("AWS::RolesAnywhere::Profile|Name", (ObjectNode) profileProps().without("Name"));
        cases.put("AWS::RolesAnywhere::Profile|RoleArns", (ObjectNode) profileProps().without("RoleArns"));
        cases.put("AWS::RolesAnywhere::CRL|Name", (ObjectNode) crlProps().without("Name"));
        cases.put("AWS::RolesAnywhere::CRL|CrlData", (ObjectNode) crlProps().without("CrlData"));
        for (Map.Entry<String, ObjectNode> entry : cases.entrySet()) {
            String type = entry.getKey().split("\\|")[0];
            String property = entry.getKey().split("\\|")[1];

            AwsException e = assertThrows(AwsException.class,
                    () -> provisioner.provision(resource(type, "R"), entry.getValue(), ctx()), entry.getKey());

            assertEquals("ValidationError", e.getErrorCode(), entry.getKey());
            assertEquals(type + " requires " + property, e.getMessage(), entry.getKey());
        }
        verify(service, never()).createTrustAnchor(any(), anyString());
        verify(service, never()).createProfile(any(), anyString());
        verify(service, never()).importCrl(any(), anyString());
    }

    @Test
    void aStubFromBeforeTheProvisionerIsReplacedByARealResource() {
        StackResource r = resource("AWS::RolesAnywhere::Profile", "Profile");
        String stubId = "Profile-0a1b2c3d";
        r.setPhysicalId(stubId);
        r.getAttributes().put("Arn", "arn:aws:stub:::Profile");

        provisioner.provision(r, profileProps(), ctx(stubId, profileProps()));

        assertNotEquals(stubId, r.getPhysicalId());
        verify(service, never()).getProfile(eq(stubId), anyString());
        verify(service).createProfile(any(), eq(REGION));
    }

    @Test
    void deletingAStubDeletesNothing() {
        StackResource r = resource("AWS::RolesAnywhere::Profile", "Profile");
        r.setPhysicalId("Profile-0a1b2c3d");
        r.getAttributes().put("Arn", "arn:aws:stub:::Profile");

        provisioner.delete(r, REGION);

        verify(service, never()).deleteProfile(anyString(), anyString());
        verify(service, never()).deleteAttributeMapping(anyString(), anyString(), isNull(), anyString());
    }

    private static Map<String, String> withoutBookkeeping(Map<String, String> attributes) {
        Map<String, String> out = new HashMap<>(attributes);
        out.keySet().removeIf(key -> key.startsWith("__Floci"));
        return out;
    }
}
