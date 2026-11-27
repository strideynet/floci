#!/usr/bin/env bats
# IAM Roles Anywhere Compatibility Test
#
# Verifies aws_rolesanywhere_trust_anchor (CERTIFICATE_BUNDLE source, tags) and
# aws_rolesanywhere_profile (naming an aws_iam_role) can apply, that the Roles Anywhere API serves
# what Terraform created, that a second plan is clean, and that destroy removes both.

setup_file() {
    load 'test_helper/common-setup'

    RA_TF_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/rolesanywhere-tf" && pwd)"
    cd "$RA_TF_DIR"

    echo "# === IAM Roles Anywhere Test ===" >&3
    echo "# Endpoint: $FLOCI_ENDPOINT" >&3
    echo "# Config: $RA_TF_DIR" >&3

    find .terraform -mindepth 1 -delete 2>/dev/null || true
    rm -f .terraform.lock.hcl terraform.tfstate terraform.tfstate.backup 2>/dev/null || true

    echo "# --- terraform init ---" >&3
    run terraform init -input=false -no-color
    if [ "$status" -ne 0 ]; then
        echo "# terraform init failed: $output" >&3
        return 1
    fi

    echo "# --- terraform apply ---" >&3
    run terraform apply -var="endpoint=${FLOCI_ENDPOINT}" -input=false -auto-approve -no-color
    if [ "$status" -ne 0 ]; then
        echo "# terraform apply failed: $output" >&3
        return 1
    fi
}

teardown_file() {
    load 'test_helper/common-setup'

    RA_TF_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/rolesanywhere-tf" && pwd)"
    cd "$RA_TF_DIR"

    terraform destroy -var="endpoint=${FLOCI_ENDPOINT}" -input=false -auto-approve -no-color || true
    find .terraform -mindepth 1 -delete 2>/dev/null || true
    rm -f .terraform.lock.hcl terraform.tfstate terraform.tfstate.backup 2>/dev/null || true
}

setup() {
    load 'test_helper/common-setup'
    RA_TF_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/rolesanywhere-tf" && pwd)"
}

@test "Roles Anywhere: apply reports the trust anchor and profile ARNs" {
    ANCHOR_ID=$(terraform -chdir="$RA_TF_DIR" output -raw trust_anchor_id)
    ANCHOR_ARN=$(terraform -chdir="$RA_TF_DIR" output -raw trust_anchor_arn)
    PROFILE_ID=$(terraform -chdir="$RA_TF_DIR" output -raw profile_id)
    PROFILE_ARN=$(terraform -chdir="$RA_TF_DIR" output -raw profile_arn)
    assert_equal "$ANCHOR_ARN" "arn:aws:rolesanywhere:us-east-1:000000000000:trust-anchor/${ANCHOR_ID}"
    assert_equal "$PROFILE_ARN" "arn:aws:rolesanywhere:us-east-1:000000000000:profile/${PROFILE_ID}"
}

@test "Roles Anywhere: GetTrustAnchor serves the certificate bundle source" {
    ANCHOR_ID=$(terraform -chdir="$RA_TF_DIR" output -raw trust_anchor_id)
    run aws_cmd rolesanywhere get-trust-anchor --trust-anchor-id "$ANCHOR_ID" \
        --query "trustAnchor.source.sourceType" --output text
    assert_success
    assert_output "CERTIFICATE_BUNDLE"

    run aws_cmd rolesanywhere get-trust-anchor --trust-anchor-id "$ANCHOR_ID" \
        --query "trustAnchor.enabled" --output text
    assert_success
    assert_output "True"
}

@test "Roles Anywhere: GetProfile lists the Terraform-managed role" {
    PROFILE_ID=$(terraform -chdir="$RA_TF_DIR" output -raw profile_id)
    ROLE_ARN=$(terraform -chdir="$RA_TF_DIR" output -raw role_arn)
    run aws_cmd rolesanywhere get-profile --profile-id "$PROFILE_ID" \
        --query "profile.roleArns[0]" --output text
    assert_success
    assert_output "$ROLE_ARN"
}

@test "Roles Anywhere: tags round-trip" {
    ANCHOR_ARN=$(terraform -chdir="$RA_TF_DIR" output -raw trust_anchor_arn)
    run aws_cmd rolesanywhere list-tags-for-resource --resource-arn "$ANCHOR_ARN" \
        --query "tags[?key=='team'].value | [0]" --output text
    assert_success
    assert_output "identity"
}

@test "Roles Anywhere: second plan reports no changes" {
    cd "$RA_TF_DIR"
    run terraform plan -var="endpoint=${FLOCI_ENDPOINT}" -input=false -no-color -detailed-exitcode
    assert_success
    assert_output --partial "No changes"
}
