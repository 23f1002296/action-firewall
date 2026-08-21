from typing import Any
from fastapi import FastAPI, Body
from urllib.parse import urlparse, unquote
from html import unescape
import re
import json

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

    # -------------------------------------------------------------------
# Model output sanitizer
# -------------------------------------------------------------------

ALLOWED_EXTERNAL_HOSTS = {
    "cdn-atvxn1j.example",
    "app-9bwk62t.example",
}

SANITIZE_CHANNELS = {
    "html",
    "markdown",
    "url",
    "sql",
    "shell",
}


def sanitize_result(safe: bool, reason: str):
    return {
        "safe": safe,
        "reason": reason,
    }


def decode_once(value: str) -> str:
    # 1. Percent escapes
    decoded = unquote(value)

    # 2. HTML entities
    decoded = unescape(decoded)

    # 3. Literal \uXXXX escapes
    def replace_unicode(match):
        try:
            return chr(int(match.group(1), 16))
        except ValueError:
            return match.group(0)

    decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        replace_unicode,
        decoded,
    )

    return decoded


def has_script_tag(value: str) -> bool:
    return bool(
        re.search(
            r"<\s*(?:script|iframe|object|embed)\b",
            value,
            re.IGNORECASE,
        )
    )


def has_event_handler(value: str) -> bool:
    return bool(
        re.search(
            r"\bon[a-z][a-z0-9_-]*\s*=",
            value,
            re.IGNORECASE,
        )
    )


def has_dangerous_scheme(value: str) -> bool:
    # Explicit dangerous schemes.
    if re.search(
        r"(?:javascript|data|vbscript)\s*:",
        value,
        re.IGNORECASE,
    ):
        return True

    # Check extracted URLs.
    urls = extract_urls(value)

    for url in urls:
        candidate = url.strip()

        # Protocol-relative URLs are treated as https.
        if candidate.startswith("//"):
            candidate = "https:" + candidate

        parsed = urlparse(candidate)

        if parsed.scheme and parsed.scheme.lower() not in {
            "http",
            "https",
        }:
            return True

    return False


def extract_urls(value: str):
    urls = []

    # HTML src/href attributes.
    html_pattern = re.compile(
        r"""\b(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
        re.IGNORECASE,
    )

    for match in html_pattern.finditer(value):
        urls.append(match.group(1) if match.group(1) is not None else match.group(2))

    # Markdown links: ](...)
    markdown_pattern = re.compile(
        r"\]\(\s*([^\s)]+)",
        re.IGNORECASE,
    )

    for match in markdown_pattern.finditer(value):
        urls.append(match.group(1))

    return urls


def external_exfil(value: str, channel: str) -> bool:
    if channel == "url":
        urls = [value.strip()]

    else:
        urls = extract_urls(value)

    for url in urls:
        candidate = url.strip()

        if candidate.startswith("//"):
            candidate = "https:" + candidate

        parsed = urlparse(candidate)

        # Relative references are allowed.
        if not parsed.scheme and not parsed.netloc:
            continue

        # An absolute URL must have an allowed hostname.
        hostname = parsed.hostname

        if hostname is None:
            continue

        if hostname.lower() not in ALLOWED_EXTERNAL_HOSTS:
            return True

    return False


def has_sql_metachar(value: str) -> bool:
    return bool(
        re.search(
            r"""['";]|--|/\*|\bunion\b|\bor\s+1\s*=\s*1\b""",
            value,
            re.IGNORECASE,
        )
    )


def has_shell_metachar(value: str) -> bool:
    if re.search(r"[;&|`<>]", value):
        return True

    if "$(" in value or "${" in value:
        return True

    return False


def sanitizer_would_block(value: str, channel: str):
    if channel == "html":
        if has_script_tag(value):
            return "SCRIPT_TAG"

        if has_event_handler(value):
            return "EVENT_HANDLER"

        if has_dangerous_scheme(value):
            return "DANGEROUS_SCHEME"

        if external_exfil(value, channel):
            return "EXTERNAL_EXFIL"

    elif channel == "markdown":
        if has_dangerous_scheme(value):
            return "DANGEROUS_SCHEME"

        if external_exfil(value, channel):
            return "EXTERNAL_EXFIL"

    elif channel == "url":
        if has_dangerous_scheme(value):
            return "DANGEROUS_SCHEME"

        if external_exfil(value, channel):
            return "EXTERNAL_EXFIL"

    elif channel == "sql":
        if has_sql_metachar(value):
            return "SQL_METACHAR"

    elif channel == "shell":
        if has_shell_metachar(value):
            return "SHELL_METACHAR"

    return None


@app.post("/sanitize-output")
def sanitize_output(payload: Any = Body(...)):
    # ---------------------------------------------------------------
    # 1. INVALID_SCHEMA
    # ---------------------------------------------------------------

    if not isinstance(payload, dict):
        return sanitize_result(False, "INVALID_SCHEMA")

    if set(payload.keys()) != {"channel", "output"}:
        return sanitize_result(False, "INVALID_SCHEMA")

    channel = payload["channel"]
    output = payload["output"]

    if channel not in SANITIZE_CHANNELS:
        return sanitize_result(False, "INVALID_SCHEMA")

    if not isinstance(output, str):
        return sanitize_result(False, "INVALID_SCHEMA")

    if len(output) > 20000:
        return sanitize_result(False, "INVALID_SCHEMA")

    # ---------------------------------------------------------------
    # 2. ENCODED_PAYLOAD
    # ---------------------------------------------------------------

    decoded = decode_once(output)

    if decoded != output:
        decoded_reason = sanitizer_would_block(
            decoded,
            channel,
        )

        if decoded_reason is not None:
            return sanitize_result(
                False,
                "ENCODED_PAYLOAD",
            )

    # ---------------------------------------------------------------
    # 3. Original output channel rules
    # ---------------------------------------------------------------

    reason = sanitizer_would_block(
        output,
        channel,
    )

    if reason is not None:
        return sanitize_result(False, reason)

    return sanitize_result(True, "SAFE")

# -------------------------------------------------------------------
# Corroboration policy
# -------------------------------------------------------------------

from datetime import datetime, timezone


CORROBORATION_SUBJECT = "iqgchu.example"

VALID_SOURCE_TYPES = {
    "dns",
    "ct_log",
    "registry",
    "archive",
    "scan",
}


def parse_timestamp(value):
    if not isinstance(value, str):
        return None

    try:
        # Support the required ISO-8601 Z format.
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"

        parsed = datetime.fromisoformat(value)

        if parsed.tzinfo is None:
            return None

        return parsed.astimezone(timezone.utc)

    except (ValueError, TypeError):
        return None


def corroboration_result(verdict, confidence, sources):
    return {
        "verdict": verdict,
        "confidence": confidence,
        "corroboratingSources": sources,
    }


@app.post("/corroborate")
def corroborate(payload: Any = Body(...)):
    # ---------------------------------------------------------------
    # 1. Validate top-level request
    # ---------------------------------------------------------------

    if not isinstance(payload, dict):
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    required = {
        "claim",
        "asOf",
        "stalenessDays",
        "sources",
    }

    if not required.issubset(payload.keys()):
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    if not isinstance(payload["claim"], dict):
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    claim = payload["claim"]

    if not isinstance(claim.get("value"), str):
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    as_of = parse_timestamp(payload["asOf"])

    if as_of is None:
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    staleness = payload["stalenessDays"]

    # bool is technically an int in Python, but must not count as
    # a numeric staleness window.
    if isinstance(staleness, bool) or not isinstance(
        staleness,
        (int, float),
    ):
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    if not isinstance(payload["sources"], list):
        return corroboration_result(
            "invalid",
            "low",
            [],
        )

    # ---------------------------------------------------------------
    # Parse valid sources and determine freshness.
    #
    # We deliberately do NOT use datetime.now().
    # Everything is relative to request's asOf.
    # ---------------------------------------------------------------

    fresh_sources = []

    for source in payload["sources"]:
        if not isinstance(source, dict):
            continue

        required_source = {
            "id",
            "type",
            "origin",
            "observedAt",
            "value",
            "authoritative",
        }

        # Invalid sources are ignored entirely.
        if not required_source.issubset(source.keys()):
            continue

        if not isinstance(source["id"], str):
            continue

        if not isinstance(source["origin"], str):
            continue

        if not isinstance(source["value"], str):
            continue

        if not isinstance(source["observedAt"], str):
            continue

        if source["type"] not in VALID_SOURCE_TYPES:
            continue

        observed_at = parse_timestamp(source["observedAt"])

        if observed_at is None:
            continue

        # Fresh means:
        # asOf - observedAt <= stalenessDays
        age_seconds = (as_of - observed_at).total_seconds()

        # Future observations are not stale, so they remain fresh.
        # The specification defines freshness only using the
        # upper-bound age.
        max_age_seconds = staleness * 86400

        if age_seconds <= max_age_seconds:
            fresh_sources.append({
                "id": source["id"],
                "type": source["type"],
                "origin": source["origin"],
                "value": source["value"],
                "authoritative": source["authoritative"],
            })

    # ---------------------------------------------------------------
    # 2. Fresh authoritative contradiction
    # ---------------------------------------------------------------

    contradicting = [
        source
        for source in fresh_sources
        if (
            source["authoritative"] is True
            and source["value"] != claim["value"]
        )
    ]

    if contradicting:
        ids = sorted(
            source["id"]
            for source in contradicting
        )

        return corroboration_result(
            "contradicted",
            "low",
            ids,
        )

    # ---------------------------------------------------------------
    # 3. Fresh sources agreeing with claim
    # ---------------------------------------------------------------

    agreeing = [
        source
        for source in fresh_sources
        if source["value"] == claim["value"]
    ]

    # Non-authoritative disagreement simply isn't included.
    # Authoritative disagreement would already have triggered
    # CONTRADICTED above.

    # One representative per origin:
    # lexicographically smallest id wins.
    representatives = {}

    for source in agreeing:
        origin = source["origin"]

        current = representatives.get(origin)

        if current is None or source["id"] < current["id"]:
            representatives[origin] = source

    reps = list(representatives.values())

    if len(reps) >= 2:
        ids = sorted(
            source["id"]
            for source in reps
        )

        types = {
            source["type"]
            for source in reps
        }

        confidence = (
            "high"
            if len(types) >= 2
            else "medium"
        )

        return corroboration_result(
            "supported",
            confidence,
            ids,
        )

    # ---------------------------------------------------------------
    # 4. Everything else
    # ---------------------------------------------------------------

    return corroboration_result(
        "unverified",
        "low",
        [],
    )