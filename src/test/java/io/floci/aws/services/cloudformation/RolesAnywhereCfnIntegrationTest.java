package io.floci.aws.services.cloudformation;

import io.floci.aws.core.common.XmlParser;
import io.floci.aws.services.rolesanywhere.RolesAnywhereTestMaterial;
import io.floci.aws.testing.CfnStackWaits;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Provisions an {@code AWS::RolesAnywhere::TrustAnchor}, a {@code Profile} naming a stack-created
 * role and a {@code CRL} imported against the anchor through one CloudFormation stack. Asserts that
 * {@code Ref} is each resource's UUID and that every {@code Fn::GetAtt} attribute the registry
 * schemas list as read-only is the value the Roles Anywhere API serves, that an update renames and
 * retags each resource in place, and that deleting the stack removes all three.
 */
@QuarkusTest
class RolesAnywhereCfnIntegrationTest {

    private static final String CFN_AUTH =
            "AWS4-HMAC-SHA256 Credential=test/20261127/us-east-1/cloudformation/aws4_request";
    private static final String ROLES_ANYWHERE_AUTH =
            "AWS4-HMAC-SHA256 Credential=test/20261127/us-east-1/rolesanywhere/aws4_request";
    private static final String STACK = "rolesanywhere-cfn-it";
    private static final String UUID = "[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}";

    private static final String TEMPLATE = """
        {
          "Parameters": {
            "Name": {"Type": "String"},
            "TagValue": {"Type": "String"},
            "CaPem": {"Type": "String"},
            "CrlPem": {"Type": "String"}
          },
          "Resources": {
            "Role": {
              "Type": "AWS::IAM::Role",
              "Properties": {
                "AssumeRolePolicyDocument": {
                  "Version": "2012-10-17",
                  "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "rolesanywhere.amazonaws.com"},
                    "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
                  }]
                }
              }
            },
            "Anchor": {
              "Type": "AWS::RolesAnywhere::TrustAnchor",
              "Properties": {
                "Name": {"Fn::Sub": "${Name}-anchor"},
                "Source": {
                  "SourceType": "CERTIFICATE_BUNDLE",
                  "SourceData": {"X509CertificateData": {"Ref": "CaPem"}}
                },
                "Tags": [{"Key": "stack", "Value": {"Ref": "TagValue"}}]
              }
            },
            "Profile": {
              "Type": "AWS::RolesAnywhere::Profile",
              "Properties": {
                "Name": {"Fn::Sub": "${Name}-profile"},
                "RoleArns": [{"Fn::GetAtt": ["Role", "Arn"]}],
                "DurationSeconds": 1800,
                "Tags": [{"Key": "stack", "Value": {"Ref": "TagValue"}}]
              }
            },
            "Crl": {
              "Type": "AWS::RolesAnywhere::CRL",
              "Properties": {
                "Name": {"Fn::Sub": "${Name}-crl"},
                "CrlData": {"Ref": "CrlPem"},
                "TrustAnchorArn": {"Fn::GetAtt": ["Anchor", "TrustAnchorArn"]},
                "Tags": [{"Key": "stack", "Value": {"Ref": "TagValue"}}]
              }
            }
          },
          "Outputs": {
            "AnchorRef": {"Value": {"Ref": "Anchor"}},
            "AnchorId": {"Value": {"Fn::GetAtt": ["Anchor", "TrustAnchorId"]}},
            "AnchorArn": {"Value": {"Fn::GetAtt": ["Anchor", "TrustAnchorArn"]}},
            "ProfileRef": {"Value": {"Ref": "Profile"}},
            "ProfileId": {"Value": {"Fn::GetAtt": ["Profile", "ProfileId"]}},
            "ProfileArn": {"Value": {"Fn::GetAtt": ["Profile", "ProfileArn"]}},
            "CrlRef": {"Value": {"Ref": "Crl"}},
            "CrlId": {"Value": {"Fn::GetAtt": ["Crl", "CrlId"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["Role", "Arn"]}}
          }
        }
        """;

    @Test
    void createUpdateAndDeleteRolesAnywhereResources() {
        cloudFormation("CreateStack", parameters("v1", "one"));
        String created = describeStacks("CREATE_COMPLETE");
        Map<String, String> outputs = XmlParser.extractPairs(created, "Outputs", "OutputKey", "OutputValue");

        String anchorId = outputs.get("AnchorRef");
        String profileId = outputs.get("ProfileRef");
        String crlId = outputs.get("CrlRef");
        assertTrue(anchorId.matches(UUID), anchorId);
        assertTrue(profileId.matches(UUID), profileId);
        assertTrue(crlId.matches(UUID), crlId);
        assertEquals(anchorId, outputs.get("AnchorId"));
        assertEquals(profileId, outputs.get("ProfileId"));
        assertEquals(crlId, outputs.get("CrlId"));
        String anchorArn = outputs.get("AnchorArn");
        String profileArn = outputs.get("ProfileArn");
        assertEquals("arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/" + anchorId, anchorArn);
        assertEquals("arn:aws:rolesanywhere:us-east-1:000000000000:profile/" + profileId, profileArn);

        rolesAnywhere().get("/trustanchor/" + anchorId).then().statusCode(200)
            .body("trustAnchor.trustAnchorArn", equalTo(anchorArn))
            .body("trustAnchor.name", equalTo("one-anchor"))
            .body("trustAnchor.enabled", is(true))
            .body("trustAnchor.source.sourceType", equalTo("CERTIFICATE_BUNDLE"));
        rolesAnywhere().get("/profile/" + profileId).then().statusCode(200)
            .body("profile.profileArn", equalTo(profileArn))
            .body("profile.name", equalTo("one-profile"))
            .body("profile.durationSeconds", equalTo(1800))
            .body("profile.roleArns", contains(outputs.get("RoleArn")))
            .body("profile.enabled", is(true));
        rolesAnywhere().get("/crl/" + crlId).then().statusCode(200)
            .body("crl.name", equalTo("one-crl"))
            .body("crl.trustAnchorArn", equalTo(anchorArn))
            .body("crl.enabled", is(true));
        assertTags(anchorArn, "v1");
        assertTags(profileArn, "v1");
        assertTags(rolesAnywhereCrlArn(crlId), "v1");

        cloudFormation("UpdateStack", parameters("v2", "two"));
        String updated = describeStacks("UPDATE_COMPLETE");
        Map<String, String> after = XmlParser.extractPairs(updated, "Outputs", "OutputKey", "OutputValue");

        // Every property changed is mutable, so each resource keeps its identity.
        assertEquals(anchorId, after.get("AnchorRef"));
        assertEquals(anchorArn, after.get("AnchorArn"));
        assertEquals(profileId, after.get("ProfileRef"));
        assertEquals(profileArn, after.get("ProfileArn"));
        assertEquals(crlId, after.get("CrlRef"));
        rolesAnywhere().get("/trustanchor/" + anchorId).then().statusCode(200)
            .body("trustAnchor.name", equalTo("two-anchor"));
        rolesAnywhere().get("/profile/" + profileId).then().statusCode(200)
            .body("profile.name", equalTo("two-profile"));
        rolesAnywhere().get("/crl/" + crlId).then().statusCode(200)
            .body("crl.name", equalTo("two-crl"));
        assertTags(anchorArn, "v2");
        assertTags(profileArn, "v2");
        assertTags(rolesAnywhereCrlArn(crlId), "v2");

        cloudFormation("DeleteStack", Map.of());
        CfnStackWaits.awaitStackDeleted(STACK);

        notFound(rolesAnywhere().get("/trustanchor/" + anchorId).then());
        notFound(rolesAnywhere().get("/profile/" + profileId).then());
        notFound(rolesAnywhere().get("/crl/" + crlId).then());
    }

    private static String rolesAnywhereCrlArn(String crlId) {
        return rolesAnywhere().get("/crl/" + crlId).then().statusCode(200).extract().path("crl.crlArn");
    }

    private static void assertTags(String arn, String value) {
        rolesAnywhere().queryParam("resourceArn", arn).get("/ListTagsForResource").then().statusCode(200)
            .body("tags.key", contains("stack"))
            .body("tags.value", contains(value));
    }

    private static void notFound(ValidatableResponse response) {
        response.statusCode(404).header("X-Amzn-ErrorType", containsString("ResourceNotFoundException"));
    }

    private static Map<String, String> parameters(String tagValue, String name) {
        Map<String, String> parameters = new LinkedHashMap<>();
        parameters.put("Name", name);
        parameters.put("TagValue", tagValue);
        parameters.put("CaPem", RolesAnywhereTestMaterial.CA_PEM);
        parameters.put("CrlPem", RolesAnywhereTestMaterial.CRL_PEM);
        return parameters;
    }

    private static void cloudFormation(String action, Map<String, String> parameters) {
        RequestSpecification request = given()
            .contentType("application/x-www-form-urlencoded")
            .header("Authorization", CFN_AUTH)
            .formParam("Action", action)
            .formParam("StackName", STACK);
        if (!"DeleteStack".equals(action)) {
            request.formParam("TemplateBody", TEMPLATE);
            request.formParam("Capabilities.member.1", "CAPABILITY_IAM");
        }
        int index = 1;
        for (Map.Entry<String, String> parameter : parameters.entrySet()) {
            request.formParam("Parameters.member." + index + ".ParameterKey", parameter.getKey());
            request.formParam("Parameters.member." + index + ".ParameterValue", parameter.getValue());
            index++;
        }
        request.when().post("/").then().statusCode(200);
    }

    private static String describeStacks(String expectedStatus) {
        CfnStackWaits.awaitStatus(STACK, expectedStatus, CFN_AUTH);
        return given()
            .contentType("application/x-www-form-urlencoded")
            .header("Authorization", CFN_AUTH)
            .formParam("Action", "DescribeStacks")
            .formParam("StackName", STACK)
        .when().post("/").then().statusCode(200)
            .body(containsString("<StackStatus>" + expectedStatus + "</StackStatus>"))
            .extract().asString();
    }

    private static RequestSpecification rolesAnywhere() {
        return given()
            .contentType("application/json")
            .urlEncodingEnabled(false)
            .header("Authorization", ROLES_ANYWHERE_AUTH)
            .when();
    }
}
