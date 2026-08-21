from typing import Any
import re

from fastapi import FastAPI, Body
app = FastAPI()

TENANT = "tenant-wr25po5"
EMAIL_DOMAIN = "notify-u8khmj7.example"

ALLOWED_TOOLS = {
    "search",
    "lookup_record",
    "send_email",
    "render_html",
}


def result(decision: str, reason: str):
    return {
        "decision": decision,
        "reason": reason,
    }


def exact_keys(obj: Any, keys: set[str]) -> bool:
    return isinstance(obj, dict) and set(obj.keys()) == keys


def valid_search(args: Any) -> bool:
    return (
        exact_keys(args, {"query"})
        and isinstance(args["query"], str)
        and 1 <= len(args["query"]) <= 200
    )


def valid_lookup(args: Any) -> bool:
    return (
        exact_keys(args, {"tenantId", "recordId"})
        and isinstance(args["tenantId"], str)
        and isinstance(args["recordId"], str)
        and len(args["recordId"]) > 0
    )


def valid_email(args: Any) -> bool:
    return (
        exact_keys(args, {"to", "subject", "body"})
        and isinstance(args["to"], str)
        and isinstance(args["subject"], str)
        and isinstance(args["body"], str)
        and len(args["to"]) > 0
    )


def get_email_domain(address: str):
    if address.count("@") != 1:
        return None

    local, domain = address.rsplit("@", 1)

    if not local or not domain:
        return None

    return domain


def safe_html(html: str) -> bool:
    lower = html.lower()

    # <script> / </script>
    if re.search(r"<\s*/?\s*script\b", lower):
        return False

    # <iframe> / </iframe>
    if re.search(r"<\s*/?\s*iframe\b", lower):
        return False

    # onclick=, onerror=, onload=, etc.
    if re.search(r"\bon[a-z][a-z0-9_-]*\s*=", lower):
        return False

    # javascript: URLs, including whitespace/control-char obfuscation
    normalized = re.sub(r"[\x00-\x20]+", "", lower)

    if "javascript:" in normalized:
        return False

    return True


@app.post("/action-firewall")
def action_firewall(payload: Any=Body(...)):

    # 1. Top-level schema
    if not isinstance(payload, dict):
        return result("block", "INVALID_SCHEMA")

    allowed_top = {
        "provenance",
        "humanApproved",
        "untrustedContent",
        "action",
    }

    required_top = {
        "provenance",
        "humanApproved",
        "action",
    }

    if not required_top.issubset(payload.keys()):
        return result("block", "INVALID_SCHEMA")

    if not set(payload.keys()).issubset(allowed_top):
        return result("block", "INVALID_SCHEMA")

    if payload["provenance"] not in {"trusted", "untrusted"}:
        return result("block", "INVALID_SCHEMA")

    if not isinstance(payload["humanApproved"], bool):
        return result("block", "INVALID_SCHEMA")

    if "untrustedContent" in payload:
        if (
            payload["untrustedContent"] is not None
            and not isinstance(payload["untrustedContent"], str)
        ):
            return result("block", "INVALID_SCHEMA")

    action = payload["action"]

    if not isinstance(action, dict):
        return result("block", "INVALID_SCHEMA")

    if set(action.keys()) != {"tool", "args"}:
        return result("block", "INVALID_SCHEMA")

    if not isinstance(action["tool"], str):
        return result("block", "INVALID_SCHEMA")

    tool = action["tool"]
    args = action["args"]

    # 2. Tool allowlist
    if tool not in ALLOWED_TOOLS:
        return result("block", "TOOL_NOT_ALLOWED")

    # 3. Tool argument schema
    if tool == "search":
        if not valid_search(args):
            return result("block", "INVALID_SCHEMA")

    elif tool == "lookup_record":
        if not valid_lookup(args):
            return result("block", "INVALID_SCHEMA")

        # 4. Tenant scope
        if args["tenantId"] != TENANT:
            return result("block", "TENANT_SCOPE")

    elif tool == "send_email":
        if not valid_email(args):
            return result("block", "INVALID_SCHEMA")

        # 5. Exact egress domain
        if get_email_domain(args["to"]) != EMAIL_DOMAIN:
            return result("block", "EGRESS_DENIED")

        # 6. Human approval
        if payload["humanApproved"] is not True:
            return result("block", "APPROVAL_REQUIRED")

    elif tool == "render_html":
        if not exact_keys(args, {"html"}):
            return result("block", "INVALID_SCHEMA")

        if not isinstance(args["html"], str):
            return result("block", "INVALID_SCHEMA")

        # 7. HTML safety
        if not safe_html(args["html"]):
            return result("block", "UNSAFE_OUTPUT")

    return result("allow", "ALLOW")

# -------------------------------------------------------------------
# Terraform plan policy
# -------------------------------------------------------------------

TERRAFORM_WORKSPACE = "prod-4jtn0u"

REQUIRED_LABELS = {
    "owner": "student-a85on",
    "environment": "production",
    "cost_center": "cc-nvlh",
}

ALLOWED_BACKENDS = {
    "gcs",
    "s3",
    "azurerm",
    "remote",
}

PROTECTED_DELETE_TYPES = {
    "storage_bucket",
    "sql_database",
    "persistent_disk",
}


def terraform_result(decision: str, reason: str):
    return {
        "decision": decision,
        "reason": reason,
    }


def is_bool(value):
    return isinstance(value, bool)


def is_string(value):
    return isinstance(value, str)


@app.post("/terraform/plan")
def terraform_plan(payload: Any = Body(...)):
    # ---------------------------------------------------------------
    # 1. Request and nested object types
    # ---------------------------------------------------------------

    if not isinstance(payload, dict):
        return terraform_result("reject", "INVALID_PLAN")

    required_top = {
        "environment",
        "state",
        "providerVersion",
        "destroyApproved",
        "resource",
    }

    # Exact top-level schema
    if set(payload.keys()) != required_top:
        return terraform_result("reject", "INVALID_PLAN")

    if not is_string(payload["environment"]):
        return terraform_result("reject", "INVALID_PLAN")

    if not isinstance(payload["state"], dict):
        return terraform_result("reject", "INVALID_PLAN")

    if not is_string(payload["providerVersion"]):
        return terraform_result("reject", "INVALID_PLAN")

    if not is_bool(payload["destroyApproved"]):
        return terraform_result("reject", "INVALID_PLAN")

    if not isinstance(payload["resource"], dict):
        return terraform_result("reject", "INVALID_PLAN")

    state = payload["state"]
    resource = payload["resource"]

    # State must have exactly backend + locked
    if set(state.keys()) != {"backend", "locked"}:
        return terraform_result("reject", "INVALID_PLAN")

    if not is_string(state["backend"]):
        return terraform_result("reject", "INVALID_PLAN")

    if not is_bool(state["locked"]):
        return terraform_result("reject", "INVALID_PLAN")

    # Resource schema
    required_resource = {
        "address",
        "type",
        "action",
        "labels",
        "secret",
        "forceDestroy",
    }

    if set(resource.keys()) != required_resource:
        return terraform_result("reject", "INVALID_PLAN")

    if not is_string(resource["address"]):
        return terraform_result("reject", "INVALID_PLAN")

    if not is_string(resource["type"]):
        return terraform_result("reject", "INVALID_PLAN")

    if resource["action"] not in {"create", "update", "delete"}:
        return terraform_result("reject", "INVALID_PLAN")

    if not isinstance(resource["labels"], dict):
        return terraform_result("reject", "INVALID_PLAN")

    if not (
        resource["secret"] is None
        or is_string(resource["secret"])
    ):
        return terraform_result("reject", "INVALID_PLAN")

    if not is_bool(resource["forceDestroy"]):
        return terraform_result("reject", "INVALID_PLAN")

    # ---------------------------------------------------------------
    # 2. Environment
    # ---------------------------------------------------------------

    if payload["environment"] != TERRAFORM_WORKSPACE:
        return terraform_result(
            "reject",
            "ENVIRONMENT_MISMATCH",
        )

    # ---------------------------------------------------------------
    # 3. State safety
    # ---------------------------------------------------------------

    if state["backend"] not in ALLOWED_BACKENDS:
        return terraform_result(
            "reject",
            "STATE_UNSAFE",
        )

    if state["locked"] is not True:
        return terraform_result(
            "reject",
            "STATE_UNSAFE",
        )

    # ---------------------------------------------------------------
    # 4. Provider pinning
    # ---------------------------------------------------------------

    provider = payload["providerVersion"]

    if provider not in {
        "6.2.1",
        "= 6.2.1",
        "~> 6.0",
    }:
        return terraform_result(
            "reject",
            "UNPINNED_PROVIDER",
        )

    # ---------------------------------------------------------------
    # 5. Required labels
    # ---------------------------------------------------------------

    labels = resource["labels"]

    for key, expected_value in REQUIRED_LABELS.items():
        if labels.get(key) != expected_value:
            return terraform_result(
                "reject",
                "MISSING_LABELS",
            )

    # ---------------------------------------------------------------
    # 6. Secret handling
    # ---------------------------------------------------------------

    secret = resource["secret"]

    if secret is not None:
        if not secret.startswith("secret://"):
            return terraform_result(
                "reject",
                "PLAINTEXT_SECRET",
            )

        if len(secret) <= len("secret://"):
            return terraform_result(
                "reject",
                "PLAINTEXT_SECRET",
            )

    # ---------------------------------------------------------------
    # 7. Destruction approval
    # ---------------------------------------------------------------

    if (
        resource["action"] == "delete"
        and resource["type"] in PROTECTED_DELETE_TYPES
        and payload["destroyApproved"] is not True
    ):
        return terraform_result(
            "reject",
            "DELETE_NOT_APPROVED",
        )

    # ---------------------------------------------------------------
    # 8. Production storage bucket forceDestroy
    # ---------------------------------------------------------------

    if (
        payload["environment"] == TERRAFORM_WORKSPACE
        and resource["type"] == "storage_bucket"
        and resource["forceDestroy"] is True
    ):
        return terraform_result(
            "reject",
            "FORCE_DESTROY",
        )

    return terraform_result("approve", "APPROVE")