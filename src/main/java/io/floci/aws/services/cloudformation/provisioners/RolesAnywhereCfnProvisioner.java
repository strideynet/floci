package io.floci.aws.services.cloudformation.provisioners;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.floci.aws.core.common.AwsException;
import io.floci.aws.core.common.ServicePrincipals;
import io.floci.aws.services.cloudformation.model.StackResource;
import io.floci.aws.services.rolesanywhere.RolesAnywhereService;
import io.floci.aws.services.rolesanywhere.model.AttributeMapping;
import io.floci.aws.services.rolesanywhere.model.Crl;
import io.floci.aws.services.rolesanywhere.model.NotificationSetting;
import io.floci.aws.services.rolesanywhere.model.Profile;
import io.floci.aws.services.rolesanywhere.model.TrustAnchor;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Provisions {@code AWS::RolesAnywhere::TrustAnchor}, {@code AWS::RolesAnywhere::Profile} and
 * {@code AWS::RolesAnywhere::CRL} through {@link RolesAnywhereService}, so what a stack creates is
 * what the Roles Anywhere API serves. The template's PascalCase properties become the API's
 * camelCase request members and go through the service's own create, update, enable, disable,
 * tag and delete operations, which validate them as the API does.
 *
 * <p>{@code Ref} is each schema's primary identifier, the resource's UUID ({@code TrustAnchorId},
 * {@code ProfileId}, {@code CrlId}), and {@code Fn::GetAtt} carries every read-only property:
 * {@code TrustAnchorArn} and {@code TrustAnchorId}, {@code ProfileArn} and {@code ProfileId},
 * {@code CrlId}.
 *
 * <p>An update changes the resource in place: every mutable property is written, so one the
 * template drops is back at the service default ({@code Enabled} true, {@code DurationSeconds}
 * 3600, no managed policies, {@code CrlDpRevocationEnabled} and {@code AcceptRoleSessionName}
 * false), the tags are driven to the template's set, a notification setting or attribute mapping
 * field the previous template declared and this one does not is reset or removed, and what the
 * update replaces is kept on the resource so a failed stack update can put it back. A
 * {@code SessionPolicy} the template drops stays, because UpdateProfile cannot clear one. A
 * profile's {@code RequireInstanceProperties} is create-only, so changing it replaces the profile;
 * a CRL whose {@code TrustAnchorArn} changes is replaced too, because UpdateCrl cannot move a CRL to
 * another trust anchor. The displaced entity is left to the {@link ReplacementCleanup} record.
 */
@ApplicationScoped
public class RolesAnywhereCfnProvisioner implements CfnResourceProvisioner {

    private static final String TRUST_ANCHOR = "AWS::RolesAnywhere::TrustAnchor";
    private static final String PROFILE = "AWS::RolesAnywhere::Profile";
    private static final String CRL = "AWS::RolesAnywhere::CRL";
    private static final String NOT_FOUND = "ResourceNotFoundException";
    private static final int DEFAULT_DURATION_SECONDS = 3600;
    /**
     * What a trust anchor, profile or CRL was before an in-place update changed it, as the update
     * request that writes it back plus its enabled state, tags and, for a trust anchor or profile,
     * its notification settings or attribute mappings. Spent by {@link #rollbackUpdate}.
     */
    private static final String SNAPSHOT_ATTR = "__FlociRolesAnywhereUpdateSnapshot";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final RolesAnywhereService service;

    @Inject
    public RolesAnywhereCfnProvisioner(RolesAnywhereService service) {
        this.service = service;
    }

    @Override
    public Set<String> resourceTypes() {
        return Set.of(TRUST_ANCHOR, PROFILE, CRL);
    }

    @Override
    public void provision(StackResource r, JsonNode props, ProvisionContext ctx) {
        Map<String, String> attributesBefore = new HashMap<>(r.getAttributes());
        // A snapshot describes the update in flight; one an earlier update left behind is stale.
        r.getAttributes().remove(SNAPSHOT_ATTR);
        if (ctx.isUpdate()) {
            ReplacementCleanup.endRollbackRetry(r);
        }
        // A stack from before these types had a provisioner holds the dispatcher's stub, which
        // names nothing, so the entity is created as on a first deploy.
        boolean updating = ctx.isUpdate() && !CfnResourceDispatcher.isStub(ctx.priorPhysicalId(), attributesBefore);
        switch (r.getResourceType()) {
            case TRUST_ANCHOR -> provisionTrustAnchor(r, props, ctx, updating);
            case PROFILE -> provisionProfile(r, props, ctx, updating);
            case CRL -> provisionCrl(r, props, ctx, updating);
            default -> throw new IllegalArgumentException("Unsupported Roles Anywhere resource type "
                    + r.getResourceType());
        }
        ReplacementCleanup.record(r, ctx, attributesBefore);
    }

    // ------------------------------------------------------------ trust anchors

    /** A trust anchor has no create-only property, so an update always changes it in place. */
    private void provisionTrustAnchor(StackResource r, JsonNode props, ProvisionContext ctx, boolean updating) {
        String name = required(TRUST_ANCHOR, props, "Name", ctx);
        JsonNode source = resolved(props, "Source", ctx);
        if (source == null) {
            throw requiredMissing(TRUST_ANCHOR, "Source");
        }
        ObjectNode wireSource = trustAnchorSource(source);
        Boolean crlDpRevocationEnabled = ctx.resolveOptionalBoolean(props, "CrlDpRevocationEnabled");
        Boolean enabled = ctx.resolveOptionalBoolean(props, "Enabled");
        ArrayNode settings = notificationSettings(resolved(props, "NotificationSettings", ctx));
        Map<String, String> tags = ctx.resolveTags(props, "Tags");
        PropertyChanges changes = ctx.changes(TRUST_ANCHOR, props);

        if (updating && !changes.requiresReplacement()) {
            String id = ctx.priorPhysicalId();
            TrustAnchor current = service.getTrustAnchor(id, ctx.region());
            ObjectNode snapshot = trustAnchorSnapshot(current, ctx.region());
            r.getAttributes().put(SNAPSHOT_ATTR, snapshot.toString());
            ObjectNode update = MAPPER.createObjectNode().put("name", name);
            update.set("source", wireSource);
            update.put("crlDpRevocationEnabled", crlDpRevocationEnabled != null && crlDpRevocationEnabled);
            List<ObjectNode> resetKeys = new ArrayList<>();
            for (String key : settingKeys(notificationSettings(priorNode(changes, "NotificationSettings", ctx)))) {
                if (!settingKeys(settings).contains(key)) {
                    resetKeys.add(settingKey(key));
                }
            }
            CfnRollback.guarded(r, ctx, false, () -> { }, () -> restoreSnapshot(r), () ->
                    applyTrustAnchor(current.getTrustAnchorId(), current.getTrustAnchorArn(), ctx.region(), update,
                            enabled == null || enabled, snapshot.path("enabled").asBoolean(), settings, resetKeys,
                            tags, tagMap(snapshot.path("tags"))));
            setTrustAnchorAttributes(r, service.getTrustAnchor(id, ctx.region()));
            return;
        }
        ObjectNode request = MAPPER.createObjectNode().put("name", name);
        request.set("source", wireSource);
        if (crlDpRevocationEnabled != null) {
            request.put("crlDpRevocationEnabled", crlDpRevocationEnabled);
        }
        if (enabled != null) {
            request.put("enabled", enabled);
        }
        if (!settings.isEmpty()) {
            request.set("notificationSettings", settings);
        }
        request.set("tags", tagList(tags));
        setTrustAnchorAttributes(r, service.createTrustAnchor(request, ctx.region()));
    }

    private static void setTrustAnchorAttributes(StackResource r, TrustAnchor anchor) {
        r.setPhysicalId(anchor.getTrustAnchorId());
        r.getAttributes().put("TrustAnchorId", anchor.getTrustAnchorId());
        r.getAttributes().put("TrustAnchorArn", anchor.getTrustAnchorArn());
    }

    /** {@code Source.SourceType} and {@code Source.SourceData.X509CertificateData} or {@code AcmPcaArn}, as the API's members. */
    private static ObjectNode trustAnchorSource(JsonNode source) {
        ObjectNode wire = MAPPER.createObjectNode();
        putText(wire, "sourceType", source.path("SourceType"));
        JsonNode data = source.path("SourceData");
        if (data.isObject()) {
            ObjectNode wireData = wire.putObject("sourceData");
            putText(wireData, "x509CertificateData", data.path("X509CertificateData"));
            putText(wireData, "acmPcaArn", data.path("AcmPcaArn"));
        }
        return wire;
    }

    /** {@code NotificationSettings[] {Enabled, Event, Threshold, Channel}} as the API's members. */
    private static ArrayNode notificationSettings(JsonNode settings) {
        ArrayNode wire = MAPPER.createArrayNode();
        if (settings == null || !settings.isArray()) {
            return wire;
        }
        for (JsonNode setting : settings) {
            ObjectNode out = wire.addObject();
            putBoolean(out, "enabled", setting.path("Enabled"));
            putText(out, "event", setting.path("Event"));
            putInteger(out, "threshold", setting.path("Threshold"));
            putText(out, "channel", setting.path("Channel"));
        }
        return wire;
    }

    /** The {@code event|channel} keys of wire-shaped settings, the channel defaulting to ALL as the service does. */
    private static Set<String> settingKeys(ArrayNode settings) {
        Set<String> keys = new LinkedHashSet<>();
        for (JsonNode setting : settings) {
            keys.add(setting.path("event").asText() + "|" + setting.path("channel").asText("ALL"));
        }
        return keys;
    }

    private static ObjectNode settingKey(String key) {
        String[] parts = key.split("\\|", 2);
        return MAPPER.createObjectNode().put("event", parts[0]).put("channel", parts[1]);
    }

    private void applyTrustAnchor(String id, String arn, String region, ObjectNode update, boolean enabled,
                                  boolean currentlyEnabled, ArrayNode settings, List<ObjectNode> resetKeys,
                                  Map<String, String> tags, Map<String, String> currentTags) {
        service.updateTrustAnchor(id, update, region);
        if (enabled != currentlyEnabled) {
            service.setTrustAnchorEnabled(id, enabled, region);
        }
        if (!settings.isEmpty()) {
            ObjectNode put = MAPPER.createObjectNode().put("trustAnchorId", id);
            put.set("notificationSettings", settings);
            service.putNotificationSettings(put, region);
        }
        if (!resetKeys.isEmpty()) {
            ObjectNode reset = MAPPER.createObjectNode().put("trustAnchorId", id);
            reset.putArray("notificationSettingKeys").addAll(resetKeys);
            service.resetNotificationSettings(reset, region);
        }
        reconcileTags(arn, region, tags, currentTags);
    }

    private ObjectNode trustAnchorSnapshot(TrustAnchor anchor, String region) {
        ObjectNode snapshot = MAPPER.createObjectNode().put("region", region)
                .put("id", anchor.getTrustAnchorId()).put("arn", anchor.getTrustAnchorArn())
                .put("enabled", anchor.isEnabled());
        ObjectNode update = snapshot.putObject("update").put("name", anchor.getName());
        ObjectNode source = update.putObject("source").put("sourceType", anchor.getSourceType());
        source.putObject("sourceData").put("x509CertificateData", anchor.getX509CertificateData());
        update.put("crlDpRevocationEnabled", Boolean.TRUE.equals(anchor.getCrlDpRevocationEnabled()));
        ArrayNode settings = snapshot.putArray("notificationSettings");
        for (NotificationSetting setting : anchor.getNotificationSettings()) {
            ObjectNode out = settings.addObject().put("event", setting.getEvent())
                    .put("channel", setting.getChannel()).put("enabled", setting.isEnabled())
                    .put("configuredBy", setting.getConfiguredBy());
            if (setting.getThreshold() != null) {
                out.put("threshold", setting.getThreshold());
            }
        }
        snapshot.set("tags", MAPPER.valueToTree(currentTags(anchor.getTrustAnchorArn(), region)));
        return snapshot;
    }

    /**
     * Puts a trust anchor back as its snapshot holds it. A notification setting the service still
     * configured is reset to the service's default rather than put, so it reads back configured by
     * the service principal as it did.
     */
    private void restoreTrustAnchor(JsonNode snapshot) {
        String region = snapshot.path("region").asText();
        String id = snapshot.path("id").asText();
        TrustAnchor current = service.getTrustAnchor(id, region);
        ArrayNode put = MAPPER.createArrayNode();
        List<ObjectNode> reset = new ArrayList<>();
        String servicePrincipal = ServicePrincipals.of("rolesanywhere");
        for (JsonNode setting : snapshot.path("notificationSettings")) {
            if (servicePrincipal.equals(setting.path("configuredBy").asText())) {
                reset.add(MAPPER.createObjectNode().put("event", setting.path("event").asText())
                        .put("channel", setting.path("channel").asText()));
            } else {
                ObjectNode out = put.addObject().put("event", setting.path("event").asText())
                        .put("channel", setting.path("channel").asText())
                        .put("enabled", setting.path("enabled").asBoolean());
                if (setting.has("threshold")) {
                    out.put("threshold", setting.path("threshold").asInt());
                }
            }
        }
        applyTrustAnchor(id, current.getTrustAnchorArn(), region, (ObjectNode) snapshot.path("update"),
                snapshot.path("enabled").asBoolean(), current.isEnabled(), put, reset,
                tagMap(snapshot.path("tags")), currentTags(current.getTrustAnchorArn(), region));
    }

    // ----------------------------------------------------------------- profiles

    private void provisionProfile(StackResource r, JsonNode props, ProvisionContext ctx, boolean updating) {
        String name = required(PROFILE, props, "Name", ctx);
        if (resolved(props, "RoleArns", ctx) == null) {
            throw requiredMissing(PROFILE, "RoleArns");
        }
        List<String> roleArns = ctx.resolveStringList(props, "RoleArns");
        List<String> managedPolicyArns = resolved(props, "ManagedPolicyArns", ctx) == null
                ? null : ctx.resolveStringList(props, "ManagedPolicyArns");
        Integer durationSeconds = ctx.resolveOptionalInt(props, "DurationSeconds");
        String sessionPolicy = jsonText(resolved(props, "SessionPolicy", ctx));
        Boolean requireInstanceProperties = ctx.resolveOptionalBoolean(props, "RequireInstanceProperties");
        Boolean acceptRoleSessionName = ctx.resolveOptionalBoolean(props, "AcceptRoleSessionName");
        Boolean enabled = ctx.resolveOptionalBoolean(props, "Enabled");
        Map<String, List<String>> mappings = attributeMappings(resolved(props, "AttributeMappings", ctx));
        Map<String, String> tags = ctx.resolveTags(props, "Tags");
        // The engine's change decides: RequireInstanceProperties is create-only in the registry.
        PropertyChanges changes = ctx.changes(PROFILE, props);

        if (updating && !changes.requiresReplacement()) {
            String id = ctx.priorPhysicalId();
            Profile current = service.getProfile(id, ctx.region());
            ObjectNode snapshot = profileSnapshot(current, ctx.region());
            r.getAttributes().put(SNAPSHOT_ATTR, snapshot.toString());
            ObjectNode update = MAPPER.createObjectNode().put("name", name);
            update.set("roleArns", MAPPER.valueToTree(roleArns));
            update.set("managedPolicyArns", MAPPER.valueToTree(managedPolicyArns == null ? List.of() : managedPolicyArns));
            update.put("durationSeconds", durationSeconds == null ? DEFAULT_DURATION_SECONDS : durationSeconds);
            if (sessionPolicy != null) {
                update.put("sessionPolicy", sessionPolicy);
            }
            update.put("acceptRoleSessionName", acceptRoleSessionName != null && acceptRoleSessionName);
            Set<String> removed = new LinkedHashSet<>(
                    attributeMappings(priorNode(changes, "AttributeMappings", ctx)).keySet());
            removed.removeAll(mappings.keySet());
            CfnRollback.guarded(r, ctx, false, () -> { }, () -> restoreSnapshot(r), () ->
                    applyProfile(current.getProfileId(), current.getProfileArn(), ctx.region(), update,
                            enabled == null || enabled, snapshot.path("enabled").asBoolean(), mappings, removed,
                            tags, tagMap(snapshot.path("tags"))));
            setProfileAttributes(r, service.getProfile(id, ctx.region()));
            return;
        }
        ObjectNode request = MAPPER.createObjectNode().put("name", name);
        request.set("roleArns", MAPPER.valueToTree(roleArns));
        if (managedPolicyArns != null) {
            request.set("managedPolicyArns", MAPPER.valueToTree(managedPolicyArns));
        }
        if (durationSeconds != null) {
            request.put("durationSeconds", durationSeconds);
        }
        if (sessionPolicy != null) {
            request.put("sessionPolicy", sessionPolicy);
        }
        if (requireInstanceProperties != null) {
            request.put("requireInstanceProperties", requireInstanceProperties);
        }
        if (acceptRoleSessionName != null) {
            request.put("acceptRoleSessionName", acceptRoleSessionName);
        }
        if (enabled != null) {
            request.put("enabled", enabled);
        }
        request.set("tags", tagList(tags));
        Profile profile = service.createProfile(request, ctx.region());
        setProfileAttributes(r, profile);
        String region = ctx.region();
        CfnRollback.guarded(r, ctx, true, () -> service.deleteProfile(profile.getProfileId(), region), () -> { },
                () -> putAttributeMappings(profile.getProfileId(), region, mappings));
    }

    private static void setProfileAttributes(StackResource r, Profile profile) {
        r.setPhysicalId(profile.getProfileId());
        r.getAttributes().put("ProfileId", profile.getProfileId());
        r.getAttributes().put("ProfileArn", profile.getProfileArn());
    }

    /** {@code AttributeMappings[] {CertificateField, MappingRules[] {Specifier}}} as field to specifiers, in template order. */
    private static Map<String, List<String>> attributeMappings(JsonNode mappings) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        if (mappings == null || !mappings.isArray()) {
            return out;
        }
        for (JsonNode mapping : mappings) {
            String field = mapping.path("CertificateField").asText(null);
            if (field == null) {
                throw new AwsException("ValidationError",
                        PROFILE + " AttributeMappings requires CertificateField on every mapping", 400);
            }
            if (!mapping.path("MappingRules").isArray()) {
                throw new AwsException("ValidationError",
                        PROFILE + " AttributeMappings requires MappingRules on every mapping", 400);
            }
            List<String> specifiers = new ArrayList<>();
            for (JsonNode rule : mapping.path("MappingRules")) {
                String specifier = rule.path("Specifier").asText(null);
                if (specifier == null) {
                    throw new AwsException("ValidationError",
                            PROFILE + " AttributeMappings requires Specifier on every mapping rule", 400);
                }
                specifiers.add(specifier);
            }
            out.put(field, specifiers);
        }
        return out;
    }

    private void putAttributeMappings(String id, String region, Map<String, List<String>> mappings) {
        mappings.forEach((field, specifiers) -> {
            ObjectNode request = MAPPER.createObjectNode().put("certificateField", field);
            ArrayNode rules = request.putArray("mappingRules");
            specifiers.forEach(specifier -> rules.addObject().put("specifier", specifier));
            service.putAttributeMapping(id, request, region);
        });
    }

    private void applyProfile(String id, String arn, String region, ObjectNode update, boolean enabled,
                              boolean currentlyEnabled, Map<String, List<String>> mappings, Set<String> removedFields,
                              Map<String, String> tags, Map<String, String> currentTags) {
        service.updateProfile(id, update, region);
        if (enabled != currentlyEnabled) {
            service.setProfileEnabled(id, enabled, region);
        }
        putAttributeMappings(id, region, mappings);
        for (String field : removedFields) {
            service.deleteAttributeMapping(id, field, null, region);
        }
        reconcileTags(arn, region, tags, currentTags);
    }

    private ObjectNode profileSnapshot(Profile profile, String region) {
        ObjectNode snapshot = MAPPER.createObjectNode().put("region", region)
                .put("id", profile.getProfileId()).put("arn", profile.getProfileArn())
                .put("enabled", profile.isEnabled());
        ObjectNode update = snapshot.putObject("update").put("name", profile.getName());
        update.set("roleArns", MAPPER.valueToTree(profile.getRoleArns()));
        update.set("managedPolicyArns", MAPPER.valueToTree(
                profile.getManagedPolicyArns() == null ? List.of() : profile.getManagedPolicyArns()));
        if (profile.getDurationSeconds() != null) {
            update.put("durationSeconds", profile.getDurationSeconds());
        }
        if (profile.getSessionPolicy() != null) {
            update.put("sessionPolicy", profile.getSessionPolicy());
        }
        update.put("acceptRoleSessionName", Boolean.TRUE.equals(profile.getAcceptRoleSessionName()));
        ObjectNode mappings = snapshot.putObject("attributeMappings");
        if (profile.getAttributeMappings() != null) {
            for (AttributeMapping mapping : profile.getAttributeMappings()) {
                mappings.set(mapping.getCertificateField(), MAPPER.valueToTree(mapping.getSpecifiers()));
            }
        }
        snapshot.set("tags", MAPPER.valueToTree(currentTags(profile.getProfileArn(), region)));
        return snapshot;
    }

    /** Puts a profile back as its snapshot holds it, removing a mapping field the snapshot did not have. */
    private void restoreProfile(JsonNode snapshot) {
        String region = snapshot.path("region").asText();
        String id = snapshot.path("id").asText();
        Profile current = service.getProfile(id, region);
        Map<String, List<String>> mappings = new LinkedHashMap<>();
        snapshot.path("attributeMappings").fields().forEachRemaining(entry -> {
            List<String> specifiers = new ArrayList<>();
            entry.getValue().forEach(specifier -> specifiers.add(specifier.asText()));
            mappings.put(entry.getKey(), specifiers);
        });
        Set<String> removed = new LinkedHashSet<>();
        if (current.getAttributeMappings() != null) {
            for (AttributeMapping mapping : current.getAttributeMappings()) {
                if (!mappings.containsKey(mapping.getCertificateField())) {
                    removed.add(mapping.getCertificateField());
                }
            }
        }
        applyProfile(id, current.getProfileArn(), region, (ObjectNode) snapshot.path("update"),
                snapshot.path("enabled").asBoolean(), current.isEnabled(), mappings, removed,
                tagMap(snapshot.path("tags")), currentTags(current.getProfileArn(), region));
    }

    // --------------------------------------------------------------------- CRLs

    private void provisionCrl(StackResource r, JsonNode props, ProvisionContext ctx, boolean updating) {
        String name = required(CRL, props, "Name", ctx);
        String crlData = wireCrlData(required(CRL, props, "CrlData", ctx));
        String trustAnchorArn = ctx.resolveOptional(props, "TrustAnchorArn");
        Boolean enabled = ctx.resolveOptionalBoolean(props, "Enabled");
        Map<String, String> tags = ctx.resolveTags(props, "Tags");
        PropertyChanges changes = ctx.changes(CRL, props);

        if (updating && !changes.requiresReplacement()) {
            String id = ctx.priorPhysicalId();
            Crl current = service.getCrl(id, ctx.region());
            // UpdateCrl cannot move a CRL to another trust anchor, so a new one replaces it.
            if (Objects.equals(trustAnchorArn, current.getTrustAnchorArn())) {
                ObjectNode snapshot = crlSnapshot(current, ctx.region());
                r.getAttributes().put(SNAPSHOT_ATTR, snapshot.toString());
                ObjectNode update = MAPPER.createObjectNode().put("name", name).put("crlData", crlData);
                CfnRollback.guarded(r, ctx, false, () -> { }, () -> restoreSnapshot(r), () ->
                        applyCrl(current.getCrlId(), current.getCrlArn(), ctx.region(), update,
                                enabled == null || enabled, snapshot.path("enabled").asBoolean(), tags,
                                tagMap(snapshot.path("tags"))));
                setCrlAttributes(r, service.getCrl(id, ctx.region()));
                return;
            }
        }
        ObjectNode request = MAPPER.createObjectNode().put("name", name).put("crlData", crlData);
        if (trustAnchorArn != null) {
            request.put("trustAnchorArn", trustAnchorArn);
        }
        if (enabled != null) {
            request.put("enabled", enabled);
        }
        request.set("tags", tagList(tags));
        setCrlAttributes(r, service.importCrl(request, ctx.region()));
    }

    private static void setCrlAttributes(StackResource r, Crl crl) {
        r.setPhysicalId(crl.getCrlId());
        r.getAttributes().put("CrlId", crl.getCrlId());
    }

    /**
     * The template's {@code CrlData} as the API's base64 blob: PEM text is encoded, as the bytes
     * the API takes are the CRL file's, and anything else is taken to be base64 already, of a DER
     * or PEM CRL, with its whitespace removed.
     */
    private static String wireCrlData(String crlData) {
        if (crlData.contains("-----BEGIN")) {
            return Base64.getEncoder().encodeToString(crlData.strip().getBytes(StandardCharsets.US_ASCII));
        }
        return crlData.replaceAll("\\s+", "");
    }

    private void applyCrl(String id, String arn, String region, ObjectNode update, boolean enabled,
                          boolean currentlyEnabled, Map<String, String> tags, Map<String, String> currentTags) {
        service.updateCrl(id, update, region);
        if (enabled != currentlyEnabled) {
            service.setCrlEnabled(id, enabled, region);
        }
        reconcileTags(arn, region, tags, currentTags);
    }

    private ObjectNode crlSnapshot(Crl crl, String region) {
        ObjectNode snapshot = MAPPER.createObjectNode().put("region", region)
                .put("id", crl.getCrlId()).put("arn", crl.getCrlArn()).put("enabled", crl.isEnabled());
        snapshot.putObject("update").put("name", crl.getName()).put("crlData", crl.getCrlData());
        snapshot.set("tags", MAPPER.valueToTree(currentTags(crl.getCrlArn(), region)));
        return snapshot;
    }

    private void restoreCrl(JsonNode snapshot) {
        String region = snapshot.path("region").asText();
        String id = snapshot.path("id").asText();
        Crl current = service.getCrl(id, region);
        applyCrl(id, current.getCrlArn(), region, (ObjectNode) snapshot.path("update"),
                snapshot.path("enabled").asBoolean(), current.isEnabled(), tagMap(snapshot.path("tags")),
                currentTags(current.getCrlArn(), region));
    }

    // --------------------------------------------------------------------- tags

    private Map<String, String> currentTags(String arn, String region) {
        Map<String, String> tags = service.listTagsForResource(arn, region);
        return tags == null ? new LinkedHashMap<>() : new LinkedHashMap<>(tags);
    }

    /**
     * Drives the resource's tags to {@code desired}: CloudFormation sets a resource's tags to what
     * the template declares, and TagResource alone never removes one.
     */
    private void reconcileTags(String arn, String region, Map<String, String> desired, Map<String, String> current) {
        List<String> stale = ProvisionContext.staleTagKeys(current, desired);
        if (!stale.isEmpty()) {
            ObjectNode untag = MAPPER.createObjectNode().put("resourceArn", arn);
            untag.set("tagKeys", MAPPER.valueToTree(stale));
            service.untagResource(untag, region);
        }
        Map<String, String> changed = new LinkedHashMap<>();
        desired.forEach((key, value) -> {
            if (!value.equals(current.get(key))) {
                changed.put(key, value);
            }
        });
        if (!changed.isEmpty()) {
            ObjectNode tag = MAPPER.createObjectNode().put("resourceArn", arn);
            tag.set("tags", tagList(changed));
            service.tagResource(tag, region);
        }
    }

    /** {@code {key: value}} as the API's list of {@code {key, value}} tags. */
    private static ArrayNode tagList(Map<String, String> tags) {
        ArrayNode list = MAPPER.createArrayNode();
        tags.forEach((key, value) -> list.addObject().put("key", key).put("value", value));
        return list;
    }

    private static Map<String, String> tagMap(JsonNode tags) {
        Map<String, String> out = new LinkedHashMap<>();
        tags.fields().forEachRemaining(entry -> out.put(entry.getKey(), entry.getValue().asText()));
        return out;
    }

    // ------------------------------------------------------------------ reading

    /**
     * The resolved property, or null when it is absent or {@code AWS::NoValue}, directly or as the
     * {@code Fn::If} branch its condition chooses.
     */
    private static JsonNode resolved(JsonNode props, String name, ProvisionContext ctx) {
        if (props == null || !props.has(name)) {
            return null;
        }
        JsonNode value = ctx.engine().resolveNodeOmittingNoValue(props.get(name));
        return value == null || value.isNull() || value.isMissingNode() ? null : value;
    }

    /** The property as the previous template declared it, resolved, or null when it did not. */
    private static JsonNode priorNode(PropertyChanges changes, String name, ProvisionContext ctx) {
        PropertyChanges.PropertyChange change = changes.byName().get(name);
        if (change == null || change.prior() == null) {
            return null;
        }
        JsonNode value = ctx.engine().resolveNodeOmittingNoValue(change.prior());
        return value == null || value.isNull() || value.isMissingNode() ? null : value;
    }

    private static String required(String type, JsonNode props, String name, ProvisionContext ctx) {
        String value = ctx.resolveOptionalWritten(props, name);
        if (value == null || value.isEmpty()) {
            throw requiredMissing(type, name);
        }
        return value;
    }

    private static AwsException requiredMissing(String type, String name) {
        return new AwsException("ValidationError", type + " requires " + name, 400);
    }

    /** A string property a template may also give as a JSON document, such as a session policy. */
    private static String jsonText(JsonNode value) {
        if (value == null) {
            return null;
        }
        return value.isContainerNode() ? value.toString() : value.asText();
    }

    private static void putText(ObjectNode out, String member, JsonNode value) {
        if (value != null && !value.isNull() && !value.isMissingNode()) {
            out.put(member, value.asText());
        }
    }

    /** A boolean member, from a JSON boolean or the string form a parameter gives; other values reach the service as given. */
    private static void putBoolean(ObjectNode out, String member, JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) {
            return;
        }
        String text = value.asText().trim();
        if (value.isBoolean() || "true".equalsIgnoreCase(text) || "false".equalsIgnoreCase(text)) {
            out.put(member, Boolean.parseBoolean(text));
        } else {
            out.set(member, value);
        }
    }

    /** A whole-number member, from a JSON number or the string form a parameter gives; other values reach the service as given. */
    private static void putInteger(ObjectNode out, String member, JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) {
            return;
        }
        if (value.isIntegralNumber()) {
            out.put(member, value.asInt());
            return;
        }
        try {
            out.put(member, Integer.parseInt(value.asText().trim()));
        } catch (NumberFormatException e) {
            out.set(member, value);
        }
    }

    // ------------------------------------------------------------------- delete

    /** A stub left from before these types had a provisioner names nothing, so nothing is deleted. */
    @Override
    public void delete(StackResource resource, String region) {
        if (CfnResourceDispatcher.isStub(resource.getPhysicalId(), resource.getAttributes())) {
            return;
        }
        delete(resource.getResourceType(), resource.getPhysicalId(), region);
    }

    /**
     * Deletes the entity the UUID names. One already gone counts as deleted: deleting a trust
     * anchor also deletes the CRLs imported against it, so a CRL whose trust anchor went first is.
     */
    @Override
    public void delete(String resourceType, String physicalId, String region) {
        if (physicalId == null || physicalId.isBlank()) {
            return;
        }
        Runnable delete = switch (resourceType) {
            case TRUST_ANCHOR -> () -> service.deleteTrustAnchor(physicalId, region);
            case PROFILE -> () -> service.deleteProfile(physicalId, region);
            case CRL -> () -> service.deleteCrl(physicalId, region);
            default -> throw new IllegalArgumentException("Unsupported Roles Anywhere resource type " + resourceType);
        };
        CfnDeletes.safeDelete(resourceType, physicalId, delete, NOT_FOUND);
    }

    // ----------------------------------------------------------------- rollback

    @Override
    public boolean hasReplacementUpdate(StackResource resource) {
        return ReplacementCleanup.hasReplacement(resource);
    }

    @Override
    public String updateCleanupPhysicalId(StackResource resource) {
        return ReplacementCleanup.cleanupPhysicalId(resource);
    }

    @Override
    public UpdateCleanupResult completeUpdate(StackResource resource) {
        resource.getAttributes().remove(SNAPSHOT_ATTR);
        return ReplacementCleanup.complete(resource, this::delete);
    }

    @Override
    public void clearUpdate(StackResource resource) {
        resource.getAttributes().remove(SNAPSHOT_ATTR);
        ReplacementCleanup.clear(resource);
    }

    /** Keeps the snapshot of an in-place update whose own undo did not complete, for a ContinueUpdateRollback. */
    @Override
    public void mergeFailedUpdateResourceTracking(StackResource previous, StackResource attempted) {
        CfnRollback.carryFailedUndoSnapshot(previous, attempted, SNAPSHOT_ATTR);
    }

    /**
     * A replacement is undone through the cleanup record and an in-place update from the snapshot
     * taken before it. With neither on the resource the provision failed before it changed
     * anything, so there is nothing to undo.
     */
    @Override
    public boolean rollbackUpdate(StackResource resource) {
        if (ReplacementCleanup.rollback(resource, this::delete)) {
            return true;
        }
        restoreSnapshot(resource);
        return true;
    }

    /** Writes back what the snapshot holds, spending it only once the restore succeeded. */
    private void restoreSnapshot(StackResource resource) {
        JsonNode snapshot = CfnRollback.updateSnapshot(resource, SNAPSHOT_ATTR);
        if (snapshot == null) {
            return;
        }
        switch (resource.getResourceType()) {
            case TRUST_ANCHOR -> restoreTrustAnchor(snapshot);
            case PROFILE -> restoreProfile(snapshot);
            case CRL -> restoreCrl(snapshot);
            default -> throw new IllegalArgumentException("Unsupported Roles Anywhere resource type "
                    + resource.getResourceType());
        }
        resource.getAttributes().remove(SNAPSHOT_ATTR);
    }
}
