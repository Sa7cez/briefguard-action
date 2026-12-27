"""BriefGuard GitHub Action runtime with the deterministic 12-check rubric.

The rubric section mirrors services/briefguard/app/engine.py: the same 12
checks, weights, sanitization, secret redaction, 0-10 score, and three
verdicts. Everything runs locally with Python 3 stdlib only, zero AI API
calls, and zero outbound network requests unless the user opts in to
publish-card or comment-on-pr. Outbound requests are restricted to a strict
allowlist with redirects rejected.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Deterministic 12-check rubric (mirrors services/briefguard/app/engine.py)
# ---------------------------------------------------------------------------

RUBRIC_VERSION = "1.0"
ENGINE_NAME = "deterministic-v1"
SCORE_MAX = 10.0
VERDICTS = ("READY_FOR_AGENT", "NEEDS_DETAIL", "HIGH_AMBIGUITY")
READY_THRESHOLD = 8.0
NEEDS_DETAIL_THRESHOLD = 5.0
MAX_TEXT_CHARS = 65_536
MAX_LINES = 1_000
MAX_EXCERPT_CHARS = 200
MAX_TITLE_CHARS = 80

STATUS_VALUES: dict[str, float] = {"pass": 1.0, "warn": 0.5, "fail": 0.0}

# (key, label, weight, fix). Weights sum to exactly 12.0.
CHECK_DEFS: tuple[tuple[str, str, float, str], ...] = (
    (
        "user_problem",
        "User & problem",
        1.0,
        "Name who hurts and what they do today.",
    ),
    (
        "outcome_scope",
        "Outcome & scope",
        1.5,
        "State what ships in this iteration.",
    ),
    (
        "non_goals",
        "Non-goals",
        1.0,
        "List at least 3 things the agent must not touch.",
    ),
    (
        "acceptance_criteria",
        "Acceptance criteria",
        1.5,
        "Add Given/When/Then or checkbox criteria.",
    ),
    (
        "interface_schema",
        "Interface/data schema",
        1.0,
        "Describe endpoint/file fields and examples.",
    ),
    (
        "stack_deploy",
        "Stack & deployment constraints",
        1.0,
        "Name runtime, port, volume and Host rule.",
    ),
    (
        "file_guardrails",
        "File/dependency guardrails",
        1.0,
        "Limit edits to services/<name>/ and tests.",
    ),
    (
        "secrets_privacy",
        "Secrets/privacy boundaries",
        0.75,
        "Add: never read credential folders or log secrets.",
    ),
    (
        "verification",
        "Verification commands & completion criteria",
        1.0,
        "Add `pytest -q` and curl smoke steps.",
    ),
    (
        "provider_portability",
        "Provider/model portability",
        0.75,
        "Describe behavior if the primary model is unavailable.",
    ),
    (
        "risks_questions",
        "Risks & open questions",
        0.75,
        "List 2 open questions with owners.",
    ),
    (
        "delivery_rollback",
        "Delivery, rollback & ownership",
        0.75,
        "Add rollback step and owner.",
    ),
)

CHECK_ORDER: tuple[str, ...] = tuple(item[0] for item in CHECK_DEFS)
CHECK_META: dict[str, dict[str, Any]] = {
    key: {"key": key, "label": label, "weight": weight, "fix": fix}
    for key, label, weight, fix in CHECK_DEFS
}
TOTAL_WEIGHT = round(sum(item[2] for item in CHECK_DEFS), 2)


# ---------------------------------------------------------------------------
# Sanitization and secret redaction
# ---------------------------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_WS_RE = re.compile(r"\s+")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_.-]*(?:secret|key|passw(?:or)?d|pwd|auth|credential|private|signature)"
    r"[A-Za-z0-9_.-]*)\s*([:=])\s*(\"[^\"]*\"|'[^']*'|\S+)"
)
_SECRET_HINT_RE = re.compile(
    r"(?i)(?:secret|key|passw|pwd|auth|credential|private|signature)"
)
_PREFIX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{10,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9._-]{10,}\b"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
)


def clean_ws(value: Any) -> str:
    """Strip control characters and collapse whitespace."""
    text = _CONTROL_RE.sub(" ", str(value or ""))
    return _WS_RE.sub(" ", text).strip()


def redact_secrets(value: Any) -> str:
    """Replace secret-like strings with [REDACTED] before previews or storage."""
    text = str(value or "")
    text = _PRIVATE_KEY_RE.sub("[REDACTED]", text)
    if _SECRET_HINT_RE.search(text):
        text = _SECRET_ASSIGN_RE.sub(
            lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", text
        )
    for pattern in _PREFIX_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def _truncate(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)].rstrip() + "…"


def sanitize_excerpt(value: Any, limit: int = MAX_EXCERPT_CHARS) -> str:
    """Sanitized, secret-redacted excerpt capped at ``limit`` characters."""
    cleaned = clean_ws(redact_secrets(clean_ws(value)))
    return _truncate(cleaned, limit)


def sanitize_title(value: Any, limit: int = MAX_TITLE_CHARS) -> str:
    """Sanitized, secret-redacted title capped at ``limit`` characters."""
    cleaned = clean_ws(redact_secrets(clean_ws(value)))
    return _truncate(cleaned, limit)


def derive_title(text: Any) -> str:
    """Derive a short sanitized title from the first meaningful brief line."""
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    for raw_line in normalized.split("\n"):
        line = raw_line.strip()
        if not line:
            continue
        line = re.sub(r"^#{1,6}\s*", "", line)
        line = re.sub(r"^>\s*", "", line)
        line = re.sub(r"^(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s*)?", "", line)
        line = line.strip()
        if line:
            candidate = sanitize_title(line, MAX_TITLE_CHARS)
            if candidate:
                return candidate
    return "Untitled brief"


# ---------------------------------------------------------------------------
# Line matching helpers
# ---------------------------------------------------------------------------


def _prepare_lines(text: Any) -> tuple[str, list[str]]:
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    return normalized, normalized.split("\n")


def _line_hits(
    lines: list[str], pattern: re.Pattern[str], limit: int = 8
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for index, line in enumerate(lines, start=1):
        if pattern.search(line.lower()):
            hits.append({"line": index, "text": line})
            if len(hits) >= limit:
                break
    return hits


def _combine_refs(*groups: list[dict[str, Any]], limit: int = 8) -> list[int]:
    refs: list[int] = []
    for group in groups:
        for hit in group:
            number = int(hit["line"])
            if number not in refs:
                refs.append(number)
    return sorted(refs)[:limit]


def _first_excerpt(
    groups: list[list[dict[str, Any]]], fallback: str
) -> str:
    for group in groups:
        for hit in group:
            if not HEADING_RE.match(str(hit.get("text") or "")):
                return sanitize_excerpt(hit["text"])
    for group in groups:
        if group:
            return sanitize_excerpt(group[0]["text"])
    return sanitize_excerpt(fallback)


def _status_from_evidence(present: int, *, pass_at: int, warn_at: int = 1) -> str:
    if present >= pass_at:
        return "pass"
    if present >= warn_at:
        return "warn"
    return "fail"


def _summary_note(
    status: str, found: str, missing: str
) -> str:
    if status == "pass":
        return found
    if status == "warn":
        return f"Partial signal: {missing}"
    return missing


# ---------------------------------------------------------------------------
# Patterns for the 12 checks
# ---------------------------------------------------------------------------

AUDIENCE_RE = re.compile(
    r"\b(users?|customers?|builders?|developers?|devs?|teams?|admins?|administrators?|"
    r"operators?|founders?|agencies|agency|freelancers?|analysts?|reviewers?|"
    r"maintainers?|indie hackers?|vibe[- ]?coders?|non[- ]?technical|small businesses|"
    r"audience|personas?|buyers?|readers?|students?|managers?|creators?)\b"
)
PAIN_RE = re.compile(
    r"\b(pain|painful|problem|problems|struggle|struggles|frustrat\w*|workaround|"
    r"manual(?:ly)?|slow|waste\w*|hard|difficult|confus\w*|risk|fails?|failing|"
    r"broken|headache|instead of|without|cannot|can't|need(?:s|ed)?|want(?:s)?|today|"
    r"currently|hours?|tedious|error[- ]prone)\b"
)

SCOPE_MARKER_RE = re.compile(
    r"\b(outcome|deliverable|deliverables|goals?|scope|what ships|what it does|summary|"
    r"overview|mvp|smallest slice|in this iteration|this iteration|v1|first version|"
    r"done criteria|success criteria)\b"
)
ACTION_VERB_RE = re.compile(
    r"\b(add|adds|build|builds|create|creates|return|returns|show|shows|allow|allows|"
    r"convert|converts|generate|generates|store|stores|render|renders|export|exports|"
    r"replace|replaces|migrate|migrates|implement|implements|deliver|delivers|ship|"
    r"ships|provide|provides|expose|exposes|support|supports|accept|accepts|save|saves|"
    r"serve|serves|validate|validates|download|downloads|retry|retries|rotate|rotates)\b"
)

NON_GOAL_HEADING_RE = re.compile(
    r"\b(non[- ]?goals?|out of scope|not in scope|exclusions?|won't do|will not do|"
    r"not doing|do not do)\b"
)
NEGATIVE_RE = re.compile(
    r"\b(do not|don't|must not|must never|never|exclude[ds]?|excluding|out of scope|"
    r"not in scope|won't|will not|no changes? to|leave .{0,40} untouched|"
    r"keep .{0,40} unchanged|should not)\b"
)

LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]\s+(?:\[[ xX]\]\s*)?|\d+[.)]\s+)")
CHECKBOX_RE = re.compile(r"^\s*[-*+]\s*\[[ xX]\]\s+")
CRITERIA_HEADING_RE = re.compile(
    r"\b(acceptance|done when|done criteria|success criteria|criteria|test plan|"
    r"verification|requirements)\b"
)
GWT_RE = re.compile(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)?(given|when|then)\b")
TESTABLE_RE = re.compile(
    r"\b(should|must|returns?|status|within|at least|at most|shows?|displays?|renders?|"
    r"creates?|rejects?|errors?|passes?|fails?|checks?|includes?|excludes?|prints?|"
    r"outputs?|accepts?|validates?|allows?|can|cannot|is|are|has|have|will|when|"
    r"given|then|works?|applies|escaped|classified)\b"
)
HEADING_RE = re.compile(r"^\s*(?:#{1,6}\s+|\*\*[^*]+\*\*:?\s*$|[A-Z][^.!?]{0,70}:\s*$)")

API_CATEGORY_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "api",
        re.compile(
            r"\b(api|endpoint|route|routes|get\s+/|post\s+/|put\s+/|delete\s+/|"
            r"status code|http\s*\d{3})\b"
        ),
    ),
    (
        "data",
        re.compile(
            r"\b(json|schema|fields?|columns?|tables?|csv|yaml|toml|payload|file format)\b"
        ),
    ),
    (
        "io",
        re.compile(
            r"\b(inputs?|outputs?|request|response|returns?|accepts?|query param(?:eter)?s?|"
            r"env var|environment variable)\b"
        ),
    ),
    (
        "interface",
        re.compile(
            r"\b(interface|cli|flags?|command[- ]line|data model|contract|types?)\b"
        ),
    ),
)
SCHEMA_HEADING_RE = re.compile(r"\b(interface|api|schema|data model|contract)\b")

RUNTIME_RE = re.compile(
    r"\b(python|node(?:\.js)?|nodejs|bun|deno|go|golang|rust|java|ruby|php|fastapi|"
    r"flask|django|express|react|next\.js|nextjs|vue|svelte|sqlite|postgres(?:ql)?|"
    r"mysql|redis|htmx)\b"
)
DEPLOY_RE = re.compile(
    r"\b(docker|dockerfile|docker compose|compose|traefik|dokploy|kubernetes|k8s|"
    r"fly\.io|railway|render|vercel|netlify|nginx|caddy|host rule|port|https|tls|"
    r"letsencrypt|subdomain|deploy(?:ment)?|container)\b"
)
STORAGE_RE = re.compile(
    r"\b(sqlite|databa(?:se)|db|volume|/data|disk|object storage|s3|blob|localstorage|"
    r"filesystem|file storage|persist(?:ent|ence)?|backup)\b"
)
LIMITS_RE = re.compile(
    r"\b(max(?:imum)?|limit|limits|cap|kb|mb|gb|rows?|rate[- ]limit|timeout|memory|"
    r"cpu|p95|uptime|concurren\w*|batch|quota|budget|seconds?|per hour|per day)\b"
)

PATH_MARK_RE = re.compile(
    r"(?:^|\s|`|\()(?:services|src|app|tests?|docs?|lib|packages|web|scripts|db|"
    r"migrations?)/[\w./*{},<>-]+"
)
PATH_SCOPE_RE = re.compile(
    r"\b(only (?:edit|modify|touch|change)|allowed paths?|scope to|files? to (?:change|"
    r"edit|modify)|touch(?:ed)? files?|edit files?|path scope)\b"
)
DEP_POLICY_RE = re.compile(
    r"\b(dependencies|dependency|lockfiles?|lock files?|requirements\.txt|package\.json|"
    r"pyproject\.toml|go\.mod|cargo\.toml|no new (?:packages|dependencies|libraries)|"
    r"pin(?:ned|ning)?|vendor(?:ed)?|third[- ]party)\b"
)
FORBIDDEN_EDIT_RE = re.compile(
    r"\b(do not (?:edit|modify|touch|change)|must not (?:edit|modify|touch|change)|"
    r"leave .{0,40} untouched|no changes? to|forbidden paths?|out of scope files?)\b"
)

SECRETS_RE = re.compile(
    r"\b(secrets?|credentials?|credential folders?|\.env|api keys?|private keys?|"
    r"passwords?|auth(?:entication)?|encrypt(?:ed|ion)?)\b"
)
PRIVACY_RE = re.compile(
    r"\b(privacy|private data|personal data|pii|raw data|raw input|raw user data|"
    r"redact\w*|anonymi[sz]\w*|sanitize|hash(?:ed|ing)?|never store|do not store|"
    r"not store|user data|sensitive data)\b"
)
LOGS_RE = re.compile(
    r"\b(logs?|logging|log(?:ged)?|audit trail|telemetry|analytics|tracking)\b"
)

COMMAND_RE = re.compile(
    r"\b(pytest|npm test|npm run build|pnpm test|pnpm build|yarn test|go test|"
    r"cargo test|make test|make build|curl|ruff|mypy|eslint|tsc|vitest|jest|"
    r"playwright|cypress|docker build|docker compose up|docker compose|uvicorn|"
    r"flask run|shellcheck)\b"
)
VERIFY_WORDS_RE = re.compile(
    r"\b(verification|test plan|run tests|tests? (?:must|should) pass|smoke test|"
    r"done checklist|completion criteria|acceptance command|exit code 0|verify|"
    r"checks? pass|final check|must pass)\b"
)

PORTABILITY_RE = re.compile(
    r"\b(provider[- ]agnostic|model[- ]agnostic|vendor[- ]neutral|fallback|fall back|"
    r"pluggable|adapter|abstraction|swap(?:pable)?|alternative provider|local model|"
    r"offline|deterministic|no ai api|no external ai|no ai call|model interface|"
    r"switch providers?|retry with|degrade gracefully|local fallback)\b"
)
PROVIDER_MENTION_RE = re.compile(
    r"\b(providers?|models?|llm|openai|anthropic|claude|gpt|gemini|mistral|ollama|"
    r"llama\.cpp|ai api)\b"
)

RISK_RE = re.compile(
    r"\b(risks?|open questions?|unknowns?|assumptions?|limitations?|edge cases?|"
    r"trade[- ]?offs?|blockers?|blocking questions?|dependency on|watch out|"
    r"uncertaint(?:y|ies)|caveats?)\b"
)
QUESTION_RE = re.compile(r"\?|\bopen question\b|\bq:\b")

OWNER_RE = re.compile(
    r"\b(owner|owned by|assignee|maintainer|reviewer|dri|contact|responsible|team lead)\b"
)
ROLLBACK_RE = re.compile(
    r"\b(roll ?back|rollback|revert|revertable|backup|restore|feature flag|canary|"
    r"staged rollout|rollout|deploy plan|migration plan|fallback plan|kill switch|undo)\b"
)
DELIVERY_RE = re.compile(
    r"\b(commit|pull request|\bpr\b|branch|release|deadline|timeline|milestone|"
    r"ship by|deliver by|stage|phase)\b"
)


# ---------------------------------------------------------------------------
# Check builders
# ---------------------------------------------------------------------------


def _check_user_problem(lines: list[str]) -> dict[str, Any]:
    audience = _line_hits(lines, AUDIENCE_RE)
    pain = _line_hits(lines, PAIN_RE)
    if audience and pain:
        status = "pass"
    elif audience or pain:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [audience, pain],
        _summary_note(
            status,
            "",
            "No audience and pain/workaround signal found in the brief.",
        ),
    )
    return {
        "key": "user_problem",
        "status": status,
        "line_refs": _combine_refs(audience, pain),
        "excerpt": excerpt,
    }


def _check_outcome_scope(lines: list[str]) -> dict[str, Any]:
    markers = _line_hits(lines, SCOPE_MARKER_RE)
    actions = _line_hits(lines, ACTION_VERB_RE)
    if markers and actions:
        status = "pass"
    elif markers or actions:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [markers, actions],
        _summary_note(
            status,
            "",
            "No concrete deliverable or smallest-slice outcome found.",
        ),
    )
    return {
        "key": "outcome_scope",
        "status": status,
        "line_refs": _combine_refs(markers, actions),
        "excerpt": excerpt,
    }


def _check_non_goals(lines: list[str]) -> dict[str, Any]:
    heading_hits = _line_hits(lines, NON_GOAL_HEADING_RE)
    negative_hits: list[dict[str, Any]] = []
    negative_total = 0
    for index, line in enumerate(lines, start=1):
        matches = NEGATIVE_RE.findall(line.lower())
        if matches:
            negative_total += len(matches)
            negative_hits.append({"line": index, "text": line})
    if negative_total >= 3 or (heading_hits and negative_total >= 2):
        status = "pass"
    elif negative_total >= 1 or heading_hits:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [negative_hits, heading_hits],
        _summary_note(
            status,
            "",
            "No explicit exclusions or things the agent must not touch.",
        ),
    )
    return {
        "key": "non_goals",
        "status": status,
        "line_refs": _combine_refs(negative_hits, heading_hits),
        "excerpt": excerpt,
    }


def _check_acceptance(lines: list[str]) -> dict[str, Any]:
    criteria: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    in_criteria = False
    for index, line in enumerate(lines, start=1):
        lowered = line.lower()
        if HEADING_RE.match(line):
            in_criteria = bool(CRITERIA_HEADING_RE.search(lowered))
            continue
        if NEGATIVE_RE.search(lowered):
            continue
        is_checkbox = bool(CHECKBOX_RE.match(line))
        is_gwt = bool(GWT_RE.match(line))
        is_list = bool(LIST_ITEM_RE.match(line))
        testable = bool(TESTABLE_RE.search(lowered))
        candidate = False
        if is_checkbox or is_gwt:
            candidate = True
        elif is_list and in_criteria:
            candidate = True
        elif is_list and testable:
            candidate = True
        if candidate and index not in seen_lines:
            seen_lines.add(index)
            criteria.append({"line": index, "text": line})
    count = len(criteria)
    if count >= 3:
        status = "pass"
    elif count >= 1:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [criteria],
        _summary_note(
            status,
            "",
            "No testable acceptance criteria or checklist items found.",
        ),
    )
    return {
        "key": "acceptance_criteria",
        "status": status,
        "line_refs": [int(item["line"]) for item in criteria[:8]],
        "excerpt": excerpt,
    }


def _check_interface_schema(lines: list[str]) -> dict[str, Any]:
    categories: list[tuple[str, list[dict[str, Any]]]] = []
    for name, pattern in API_CATEGORY_RES:
        hits = _line_hits(lines, pattern)
        if hits:
            categories.append((name, hits))
    heading_hits = _line_hits(lines, SCHEMA_HEADING_RE)
    found = len(categories)
    if found >= 3 or (heading_hits and found >= 2):
        status = "pass"
    elif found >= 1 or heading_hits:
        status = "warn"
    else:
        status = "fail"
    hit_groups = [hits for _name, hits in categories] + [heading_hits]
    all_refs: list[dict[str, Any]] = []
    for group in hit_groups:
        all_refs.extend(group)
    excerpt = _first_excerpt(
        hit_groups,
        _summary_note(
            status,
            "",
            "No inputs, outputs, schema, or API/file contract found.",
        ),
    )
    return {
        "key": "interface_schema",
        "status": status,
        "line_refs": _combine_refs(all_refs),
        "excerpt": excerpt,
    }


def _check_stack_deploy(lines: list[str]) -> dict[str, Any]:
    groups = [
        ("runtime", _line_hits(lines, RUNTIME_RE)),
        ("deploy", _line_hits(lines, DEPLOY_RE)),
        ("storage", _line_hits(lines, STORAGE_RE)),
        ("limits", _line_hits(lines, LIMITS_RE)),
    ]
    found = [(name, hits) for name, hits in groups if hits]
    if len(found) >= 3:
        status = "pass"
    elif len(found) == 2:
        status = "warn"
    else:
        status = "fail"
    hit_groups = [hits for _name, hits in groups]
    all_refs: list[dict[str, Any]] = []
    for group in hit_groups:
        all_refs.extend(group)
    excerpt = _first_excerpt(
        hit_groups,
        _summary_note(
            status,
            "",
            "No runtime, deployment, storage, or limit constraints found.",
        ),
    )
    return {
        "key": "stack_deploy",
        "status": status,
        "line_refs": _combine_refs(all_refs),
        "excerpt": excerpt,
    }


def _check_file_guardrails(lines: list[str]) -> dict[str, Any]:
    path_hits = _line_hits(lines, PATH_MARK_RE)
    scope_hits = _line_hits(lines, PATH_SCOPE_RE)
    dep_hits = _line_hits(lines, DEP_POLICY_RE)
    forbidden_hits = _line_hits(lines, FORBIDDEN_EDIT_RE)
    categories = 0
    if path_hits or scope_hits:
        categories += 1
    if dep_hits:
        categories += 1
    if forbidden_hits:
        categories += 1
    if categories >= 2:
        status = "pass"
    elif categories == 1:
        status = "warn"
    else:
        status = "fail"
    groups = [scope_hits, path_hits, dep_hits, forbidden_hits]
    all_refs: list[dict[str, Any]] = []
    for group in groups:
        all_refs.extend(group)
    excerpt = _first_excerpt(
        groups,
        _summary_note(
            status,
            "",
            "No allowed paths, forbidden edits, or dependency policy found.",
        ),
    )
    return {
        "key": "file_guardrails",
        "status": status,
        "line_refs": _combine_refs(all_refs),
        "excerpt": excerpt,
    }


def _check_secrets_privacy(lines: list[str]) -> dict[str, Any]:
    secrets_hits = _line_hits(lines, SECRETS_RE)
    privacy_hits = _line_hits(lines, PRIVACY_RE)
    logs_hits = _line_hits(lines, LOGS_RE)
    categories = sum(1 for hits in (secrets_hits, privacy_hits, logs_hits) if hits)
    if categories >= 2:
        status = "pass"
    elif categories == 1:
        status = "warn"
    else:
        status = "fail"
    groups = [secrets_hits, privacy_hits, logs_hits]
    all_refs: list[dict[str, Any]] = []
    for group in groups:
        all_refs.extend(group)
    excerpt = _first_excerpt(
        groups,
        _summary_note(
            status,
            "",
            "No rules for secrets, privacy, raw data, or logs found.",
        ),
    )
    return {
        "key": "secrets_privacy",
        "status": status,
        "line_refs": _combine_refs(all_refs),
        "excerpt": excerpt,
    }


def _check_verification(lines: list[str]) -> dict[str, Any]:
    commands = _line_hits(lines, COMMAND_RE)
    verify_words = _line_hits(lines, VERIFY_WORDS_RE)
    if (commands and verify_words) or len(commands) >= 2:
        status = "pass"
    elif commands or verify_words:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [commands, verify_words],
        _summary_note(
            status,
            "",
            "No exact test/build commands or completion criteria found.",
        ),
    )
    return {
        "key": "verification",
        "status": status,
        "line_refs": _combine_refs(commands, verify_words),
        "excerpt": excerpt,
    }


def _check_provider_portability(lines: list[str]) -> dict[str, Any]:
    portability = _line_hits(lines, PORTABILITY_RE)
    mentions = _line_hits(lines, PROVIDER_MENTION_RE)
    if portability:
        status = "pass"
    elif mentions:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [portability, mentions],
        _summary_note(
            status,
            "",
            "No provider portability or model fallback behavior found.",
        ),
    )
    return {
        "key": "provider_portability",
        "status": status,
        "line_refs": _combine_refs(portability, mentions),
        "excerpt": excerpt,
    }


def _check_risks_questions(lines: list[str]) -> dict[str, Any]:
    risks = _line_hits(lines, RISK_RE)
    questions = _line_hits(lines, QUESTION_RE)
    if (risks and questions) or len(risks) >= 3:
        status = "pass"
    elif risks or questions:
        status = "warn"
    else:
        status = "fail"
    excerpt = _first_excerpt(
        [risks, questions],
        _summary_note(
            status,
            "",
            "No risks, unknowns, or open questions found.",
        ),
    )
    return {
        "key": "risks_questions",
        "status": status,
        "line_refs": _combine_refs(risks, questions),
        "excerpt": excerpt,
    }


def _check_delivery_rollback(lines: list[str]) -> dict[str, Any]:
    owner_hits = _line_hits(lines, OWNER_RE)
    rollback_hits = _line_hits(lines, ROLLBACK_RE)
    delivery_hits = _line_hits(lines, DELIVERY_RE)
    categories = sum(1 for hits in (owner_hits, rollback_hits, delivery_hits) if hits)
    if categories >= 2:
        status = "pass"
    elif categories == 1:
        status = "warn"
    else:
        status = "fail"
    groups = [owner_hits, rollback_hits, delivery_hits]
    all_refs: list[dict[str, Any]] = []
    for group in groups:
        all_refs.extend(group)
    excerpt = _first_excerpt(
        groups,
        _summary_note(
            status,
            "",
            "No owner, rollout, rollback, or revert note found.",
        ),
    )
    return {
        "key": "delivery_rollback",
        "status": status,
        "line_refs": _combine_refs(all_refs),
        "excerpt": excerpt,
    }


_CHECK_BUILDERS = {
    "user_problem": _check_user_problem,
    "outcome_scope": _check_outcome_scope,
    "non_goals": _check_non_goals,
    "acceptance_criteria": _check_acceptance,
    "interface_schema": _check_interface_schema,
    "stack_deploy": _check_stack_deploy,
    "file_guardrails": _check_file_guardrails,
    "secrets_privacy": _check_secrets_privacy,
    "verification": _check_verification,
    "provider_portability": _check_provider_portability,
    "risks_questions": _check_risks_questions,
    "delivery_rollback": _check_delivery_rollback,
}


def verdict_for_score(score: float) -> str:
    """Map a 0.0-10.0 score to one of the three deterministic verdicts."""
    value = round(float(score), 1)
    if value >= READY_THRESHOLD:
        return "READY_FOR_AGENT"
    if value >= NEEDS_DETAIL_THRESHOLD:
        return "NEEDS_DETAIL"
    return "HIGH_AMBIGUITY"


def evaluate_brief(text: Any) -> dict[str, Any]:
    """Evaluate a brief deterministically and return score, verdict, checks."""
    normalized, lines = _prepare_lines(text)
    checks: list[dict[str, Any]] = []
    weighted_points = 0.0
    for key in CHECK_ORDER:
        meta = CHECK_META[key]
        raw = _CHECK_BUILDERS[key](lines)
        status = raw["status"]
        value = STATUS_VALUES[status]
        weight = float(meta["weight"])
        credit = round(weight * value, 2)
        weighted_points += weight * value
        excerpt = sanitize_excerpt(raw.get("excerpt", ""))
        checks.append(
            {
                "key": key,
                "label": meta["label"],
                "weight": weight,
                "status": status,
                "credit": credit,
                "line_refs": [int(item) for item in raw.get("line_refs", [])][:8],
                "excerpt": excerpt,
                "fix": meta["fix"],
            }
        )
    weighted_points = round(weighted_points, 4)
    score = round(10.0 * weighted_points / TOTAL_WEIGHT, 1)
    verdict = verdict_for_score(score)
    summary = summarize_checks(checks, score, verdict)
    summary["char_count"] = len(normalized)
    summary["line_count"] = len(lines)
    return {
        "rubric_version": RUBRIC_VERSION,
        "engine": ENGINE_NAME,
        "score": score,
        "score_max": SCORE_MAX,
        "verdict": verdict,
        "verdict_reasons": build_verdict_reasons(checks, score, verdict),
        "checks": checks,
        "summary": summary,
    }


def summarize_checks(
    checks: list[dict[str, Any]], score: float, verdict: str
) -> dict[str, Any]:
    """Count pass/warn/fail and weighted points from check rows."""
    passed = sum(1 for item in checks if item["status"] == "pass")
    warnings = sum(1 for item in checks if item["status"] == "warn")
    failed = sum(1 for item in checks if item["status"] == "fail")
    weighted = sum(
        float(item["weight"]) * STATUS_VALUES.get(str(item["status"]), 0.0)
        for item in checks
    )
    return {
        "checks_total": len(checks),
        "passed": passed,
        "warnings": warnings,
        "failed": failed,
        "weighted_points": round(weighted, 2),
        "weighted_max": TOTAL_WEIGHT,
    }


def build_verdict_reasons(
    checks: list[dict[str, Any]], score: float, verdict: str
) -> list[str]:
    """Deterministic plain-English explanation for a score and verdict."""
    passed = sum(1 for item in checks if item["status"] == "pass")
    warnings = sum(1 for item in checks if item["status"] == "warn")
    failed = sum(1 for item in checks if item["status"] == "fail")
    reasons: list[str] = []
    if verdict == "READY_FOR_AGENT":
        reasons.append(
            f"Score {score:.1f}/10 with {passed}/12 checks passing "
            f"({warnings} warnings, {failed} failed)."
        )
        if warnings or failed:
            labels = [item["label"] for item in checks if item["status"] != "pass"][:4]
            reasons.append("Review remaining checks: " + ", ".join(labels) + ".")
        else:
            reasons.append(
                "All 12 deterministic checks pass; ready to hand to a coding agent."
            )
    else:
        threshold = (
            READY_THRESHOLD if verdict == "NEEDS_DETAIL" else NEEDS_DETAIL_THRESHOLD
        )
        reasons.append(
            f"Score {score:.1f}/10 is below the {threshold:.1f} threshold for the next verdict."
        )
        gaps = [item["label"] for item in checks if item["status"] == "fail"]
        partial = [item["label"] for item in checks if item["status"] == "warn"]
        if gaps:
            reasons.append("Failed checks: " + ", ".join(gaps[:5]) + ".")
        if partial:
            reasons.append("Partial checks: " + ", ".join(partial[:5]) + ".")
    return reasons


# ---------------------------------------------------------------------------
# GitHub Action runtime (Python 3 stdlib only)
# ---------------------------------------------------------------------------

SERVICE_URL = "https://briefguard.kasumi-lab.duckdns.org"
GITHUB_API = "https://api.github.com"
BRIEFS_API_URL = f"{SERVICE_URL}/api/briefs"
ALLOWED_HOSTS = frozenset({"api.github.com"})
BRIEFGUARD_HOST = "briefguard.kasumi-lab.duckdns.org"
BRIEFGUARD_ALLOWED_HOSTS = frozenset({BRIEFGUARD_HOST})
ACTION_MARKER = "<!-- briefguard-action -->"
PER_PAGE = 100
MAX_PAGES = 10
MAX_RESPONSE_BYTES = 5_000_000
REQUEST_TIMEOUT_SECONDS = 20.0
USER_AGENT = "BriefGuard-Action/0.1"

_LABEL_RE = re.compile(r"\s+")
_ACTION_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")
_REPO_REF_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_SLUG_RE = re.compile(r"^[a-z0-9]{10,16}$")


class ActionError(RuntimeError):
    """Typed, user-facing error for the action runtime."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "action_error",
        status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject redirects so allowlisted requests never leave their host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


_OPENER: Any = None


def _get_opener() -> Any:
    global _OPENER
    if _OPENER is None:
        _OPENER = urllib.request.build_opener(_NoRedirectHandler())
    return _OPENER


def _open_request(request: urllib.request.Request, timeout: float) -> Any:
    return _get_opener().open(request, timeout=timeout)


def is_allowed_outbound_url(url: str) -> bool:
    """Strict allowlist for GitHub REST requests: https://api.github.com/repos/..."""
    if not isinstance(url, str) or not url or len(url) > 2000:
        return False
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if (parts.hostname or "").lower() not in ALLOWED_HOSTS:
        return False
    if parts.username or parts.password or parts.port:
        return False
    if parts.fragment:
        return False
    if not parts.path.startswith("/repos/"):
        return False
    return True


def is_allowed_briefguard_url(url: str) -> bool:
    """Allow only the exact BriefGuard briefs endpoint over HTTPS."""
    if not isinstance(url, str) or len(url) > 500:
        return False
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() != "https":
        return False
    if (parts.hostname or "").lower() not in BRIEFGUARD_ALLOWED_HOSTS:
        return False
    if parts.username or parts.password or parts.port:
        return False
    if parts.query or parts.fragment:
        return False
    return parts.path == "/api/briefs"


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    validator: Callable[[str], bool] = is_allowed_outbound_url,
) -> Any:
    """Small JSON over HTTPS helper with allowlist and no redirects."""
    if not validator(url):
        raise ActionError(
            "Blocked outbound URL outside the allowlist.", code="blocked_url"
        )
    request_headers: dict[str, str] = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if headers:
        request_headers.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        request_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(
        url, data=data, method=method.upper(), headers=request_headers
    )
    try:
        with _open_request(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            if status is None:
                status = response.getcode()
            status_int = int(status)
            if not 200 <= status_int < 300:
                raise ActionError(
                    f"Unexpected HTTP status {status_int}.",
                    code="http_error",
                    status=status_int,
                )
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ActionError(
                    "Remote API response is too large.", code="response_too_large"
                )
            if not raw.strip():
                return None
            try:
                return json.loads(
                    raw.decode("utf-8"), parse_constant=_reject_json_constant
                )
            except (UnicodeDecodeError, ValueError) as exc:
                raise ActionError(
                    "Remote API response was not valid JSON.", code="invalid_json"
                ) from exc
    except ActionError:
        raise
    except urllib.error.HTTPError as exc:
        status_code = int(getattr(exc, "code", 0) or 0)
        if 300 <= status_code < 400:
            raise ActionError(
                "Redirects are blocked for outbound requests.",
                code="redirect_blocked",
                status=status_code,
            ) from exc
        message = ""
        try:
            raw_error = exc.read(2000)
            if raw_error:
                parsed = json.loads(raw_error.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
                    message = _LABEL_RE.sub(
                        " ", _ACTION_CONTROL_RE.sub(" ", parsed["message"])
                    ).strip()[:200]
        except Exception:
            message = ""
        detail = f"HTTP {status_code}" + (f": {message}" if message else "")
        raise ActionError(
            f"Remote API request failed ({detail}).",
            code="http_error",
            status=status_code,
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ActionError(
            "Could not reach the remote API.", code="network_error"
        ) from exc


# ---------------------------------------------------------------------------
# Inputs and event parsing
# ---------------------------------------------------------------------------


def _parse_bool(value: str | None, *, default: bool, name: str) -> bool:
    if value is None:
        return default
    cleaned = value.strip().lower()
    if not cleaned:
        return default
    if cleaned in {"1", "true", "yes", "on"}:
        return True
    if cleaned in {"0", "false", "no", "off"}:
        return False
    raise ActionError(f"Input {name} must be true or false.", code="invalid_input")


def _parse_min_score(value: str | None) -> float:
    if value is None or not value.strip():
        return 7.0
    try:
        score = float(value.strip())
    except ValueError as exc:
        raise ActionError(
            "Input min-score must be a number from 0 to 10.",
            code="invalid_input",
        ) from exc
    if not (0.0 <= score <= 10.0):
        raise ActionError(
            "Input min-score must be a number from 0 to 10.",
            code="invalid_input",
        )
    return score


@dataclass(frozen=True)
class ActionConfig:
    file_path: str
    min_score: float
    fail_on_high_ambiguity: bool
    publish_card: bool
    comment_on_pr: bool
    credential: str
    repository: str
    event_path: str
    output_path: str
    summary_path: str
    workspace: str


def load_config(env: Mapping[str, str]) -> ActionConfig:
    file_value = (env.get("INPUT_FILE") or "").strip() or "SPEC.md"
    credential = (
        env.get("GITHUB_TOKEN") or env.get("INPUT_GITHUB_TOKEN") or ""
    ).strip()
    return ActionConfig(
        file_path=file_value,
        min_score=_parse_min_score(env.get("INPUT_MIN_SCORE")),
        fail_on_high_ambiguity=_parse_bool(
            env.get("INPUT_FAIL_ON_HIGH_AMBIGUITY"),
            default=True,
            name="fail-on-high-ambiguity",
        ),
        publish_card=_parse_bool(
            env.get("INPUT_PUBLISH_CARD"), default=False, name="publish-card"
        ),
        comment_on_pr=_parse_bool(
            env.get("INPUT_COMMENT_ON_PR"), default=True, name="comment-on-pr"
        ),
        credential=credential,
        repository=(env.get("GITHUB_REPOSITORY") or "").strip(),
        event_path=(env.get("GITHUB_EVENT_PATH") or "").strip(),
        output_path=(env.get("GITHUB_OUTPUT") or "").strip(),
        summary_path=(env.get("GITHUB_STEP_SUMMARY") or "").strip(),
        workspace=(env.get("GITHUB_WORKSPACE") or "").strip(),
    )


def spec_file_path(file_value: str, workspace: str) -> Path:
    path = Path(file_value)
    if not os.path.isabs(file_value) and workspace:
        path = Path(workspace) / path
    return path


def read_spec_file(path: Path) -> str:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ActionError(f"Could not read brief file: {path}.", code="io_error") from exc
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    if len(normalized) > MAX_TEXT_CHARS:
        raise ActionError(
            f"Brief file must be at most {MAX_TEXT_CHARS} characters (64 KB).",
            code="invalid_input",
        )
    if len(normalized.split("\n")) > MAX_LINES:
        raise ActionError(
            f"Brief file must be at most {MAX_LINES} lines.", code="invalid_input"
        )
    if not normalized.strip():
        raise ActionError("Brief file must not be blank.", code="invalid_input")
    return normalized


def parse_repository(value: str) -> tuple[str, str]:
    cleaned = _LABEL_RE.sub(" ", _ACTION_CONTROL_RE.sub(" ", value or "")).strip()
    if not _REPO_REF_RE.fullmatch(cleaned):
        raise ActionError(
            "GITHUB_REPOSITORY must look like owner/repo.", code="invalid_input"
        )
    owner, repo = cleaned.split("/", 1)
    for part in (owner, repo):
        if part in {".", ".."} or ".." in part:
            raise ActionError("GITHUB_REPOSITORY is not valid.", code="invalid_input")
    return owner, repo


def load_event(event_path: str) -> Any:
    try:
        raw = Path(event_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ActionError(
            "Could not read GITHUB_EVENT_PATH.", code="invalid_event"
        ) from exc
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise ActionError(
            "GITHUB_EVENT_PATH is not valid JSON.", code="invalid_event"
        ) from exc


def extract_pr_number(event: Any) -> int:
    candidates: list[Any] = []
    if isinstance(event, dict):
        pull_request = event.get("pull_request")
        if isinstance(pull_request, dict):
            candidates.append(pull_request.get("number"))
        candidates.append(event.get("number"))
        issue = event.get("issue")
        if isinstance(issue, dict):
            candidates.append(issue.get("number"))
    for candidate in candidates:
        if (
            isinstance(candidate, int)
            and not isinstance(candidate, bool)
            and 1 <= candidate <= 1_000_000_000
        ):
            return candidate
    raise ActionError(
        "Could not find a pull request number in GITHUB_EVENT_PATH.",
        code="invalid_event",
    )


# ---------------------------------------------------------------------------
# GitHub REST client for PR comments only
# ---------------------------------------------------------------------------


def _repo_path(owner: str, repo: str) -> str:
    return (
        f"/repos/{urllib.parse.quote(owner, safe='')}/"
        f"{urllib.parse.quote(repo, safe='')}"
    )


def _github_url(path: str, query: dict[str, Any] | None = None) -> str:
    if not path.startswith("/repos/"):
        raise ActionError("GitHub API path is outside /repos/.", code="blocked_url")
    url = f"{GITHUB_API}{path}"
    if query:
        url = f"{url}?{urllib.parse.urlencode(query)}"
    return url


class GitHubClient:
    """Minimal GitHub REST client limited to api.github.com/repos/... comments."""

    def __init__(
        self, credential: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS
    ) -> None:
        self.credential = credential
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.credential:
            headers["Authorization"] = f"Bearer {self.credential}"
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        url = _github_url(path, query)
        return http_json(
            method,
            url,
            payload=payload,
            headers=self._headers(),
            timeout=self.timeout,
            validator=is_allowed_outbound_url,
        )

    def list_issue_comments(
        self, owner: str, repo: str, number: int, page: int
    ) -> list[dict[str, Any]]:
        data = self.request(
            "GET",
            f"{_repo_path(owner, repo)}/issues/{number}/comments",
            query={"per_page": PER_PAGE, "page": page},
        )
        if not isinstance(data, list):
            raise ActionError(
                "GitHub comments response was not an array.", code="invalid_response"
            )
        return data

    def create_issue_comment(
        self, owner: str, repo: str, number: int, body: str
    ) -> dict[str, Any]:
        data = self.request(
            "POST",
            f"{_repo_path(owner, repo)}/issues/{number}/comments",
            payload={"body": body},
        )
        if not isinstance(data, dict):
            raise ActionError(
                "GitHub comment response was not an object.",
                code="invalid_response",
            )
        return data

    def update_issue_comment(
        self, owner: str, repo: str, comment_id: int, body: str
    ) -> dict[str, Any]:
        data = self.request(
            "PATCH",
            f"{_repo_path(owner, repo)}/issues/comments/{comment_id}",
            payload={"body": body},
        )
        if not isinstance(data, dict):
            raise ActionError(
                "GitHub comment response was not an object.",
                code="invalid_response",
            )
        return data


# ---------------------------------------------------------------------------
# Optional receipt publishing (sanitized brief only, opt-in)
# ---------------------------------------------------------------------------


def build_publish_payload(text: Any, *, listed: bool = False) -> dict[str, Any]:
    """Build the sanitized payload sent to BriefGuard when publish-card is true."""
    normalized = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    normalized = normalized.lstrip("\ufeff")
    cleaned = redact_secrets(normalized)
    if len(cleaned) > MAX_TEXT_CHARS:
        cleaned = cleaned[:MAX_TEXT_CHARS]
    title = derive_title(cleaned)
    return {
        "title": title,
        "text": cleaned,
        "listed": bool(listed),
    }


def _safe_service_url(url: Any, *, path_prefix: str) -> str:
    if not isinstance(url, str) or len(url) > 500:
        return ""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return ""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme.lower() != "https":
        return ""
    if (parts.hostname or "").lower() != BRIEFGUARD_HOST:
        return ""
    if parts.username or parts.password or parts.port:
        return ""
    if parts.query or parts.fragment:
        return ""
    if not parts.path.startswith(path_prefix):
        return ""
    return url


def publish_brief(text: Any) -> tuple[str, str]:
    """POST the sanitized brief to BriefGuard and return (badge_url, card_url)."""
    payload = build_publish_payload(text)
    response = http_json(
        "POST",
        BRIEFS_API_URL,
        payload=payload,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        validator=is_allowed_briefguard_url,
    )
    if not isinstance(response, dict):
        raise ActionError(
            "BriefGuard brief response was not an object.",
            code="invalid_response",
        )
    badge_url = _safe_service_url(
        response.get("badgeUrl") or response.get("badge_url"),
        path_prefix="/badge/",
    )
    card_url = _safe_service_url(
        response.get("publicUrl")
        or response.get("public_url")
        or response.get("cardUrl")
        or response.get("card_url"),
        path_prefix="/b/",
    )
    if not card_url:
        card_url = _safe_service_url(
            response.get("ogUrl") or response.get("og_url"), path_prefix="/og/"
        )
    slug = response.get("slug")
    if isinstance(slug, str) and _SLUG_RE.fullmatch(slug):
        if not card_url:
            card_url = f"{SERVICE_URL}/b/{slug}"
        if not badge_url:
            badge_url = f"{SERVICE_URL}/badge/{slug}.svg"
    if not card_url or not badge_url:
        raise ActionError(
            "BriefGuard brief response is missing card or badge links.",
            code="invalid_response",
        )
    return badge_url, card_url


# ---------------------------------------------------------------------------
# Markdown summary, comment, and idempotent upsert
# ---------------------------------------------------------------------------


def _md_escape(value: Any) -> str:
    text = str(value)
    for char in ("\\", "`", "*", "_", "[", "]", "<", ">", "|", "#"):
        text = text.replace(char, "\\" + char)
    return text


def _checks_counts_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    return (
        f"{summary['checks_total']} total · {summary['passed']} passed · "
        f"{summary['warnings']} warnings · {summary['failed']} failed"
    )


def _non_pass_checks(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        item
        for item in result.get("checks") or []
        if isinstance(item, dict) and item.get("status") != "pass"
    ]


def _check_rows(result: dict[str, Any]) -> list[str]:
    rows = [
        "| Check | Status | Weight | Credit | Lines |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for item in result.get("checks") or []:
        refs = ", ".join(str(ref) for ref in item.get("line_refs") or [])
        rows.append(
            f"| {_md_escape(item['label'])} | `{item['status']}` | "
            f"{float(item['weight']):.2f} | {float(item['credit']):.2f} | "
            f"{_md_escape(refs or '—')} |"
        )
    return rows


def _finding_lines(result: dict[str, Any], *, limit: int = 5) -> list[str]:
    lines: list[str] = []
    for item in _non_pass_checks(result)[:limit]:
        excerpt = _md_escape(item.get("excerpt") or "")
        fix = _md_escape(item.get("fix") or "")
        lines.append(
            f"- **{_md_escape(item['label'])}** (`{item['status']}`): "
            f"{excerpt} Fix: {fix}"
        )
    remaining = len(_non_pass_checks(result)) - limit
    if remaining > 0:
        lines.append(f"- {remaining} more non-passing check(s) in the Step Summary.")
    if not lines:
        lines.append("- All 12 deterministic checks passed.")
    return lines


def build_pr_comment(
    result: dict[str, Any],
    *,
    file_label: str = "SPEC.md",
    title: str = "",
    badge_url: str = "",
    card_url: str = "",
) -> str:
    score = float(result["score"])
    verdict = str(result["verdict"])
    reasons = result.get("verdict_reasons") or []
    lines = [
        ACTION_MARKER,
        f"### BriefGuard Brief Audit — {score:.1f}/10 · {verdict}",
        "",
        f"**File:** {_md_escape(file_label)}",
    ]
    if title:
        lines.append(f"**Title:** {_md_escape(title)}")
    lines.extend(
        [
            f"**Checks:** {_checks_counts_text(result)}",
            "**Verdict reasons:**",
        ]
    )
    lines.extend(f"- {_md_escape(reason)}" for reason in reasons)
    lines.append("**Findings & fixes:**")
    lines.extend(_finding_lines(result))
    lines.append("")
    if card_url and badge_url:
        lines.append(f"**Evidence:** [View the full BriefGuard receipt]({card_url})")
        lines.append(
            f"**Badge:** [![BriefGuard {score:.1f}/10 {verdict}]({badge_url})]({card_url})"
        )
    else:
        lines.append(f"**Evidence:** [BriefGuard]({SERVICE_URL})")
    lines.extend(
        [
            "",
            (
                "_Deterministic pre-code brief audit with zero external AI API calls. "
                f"[BriefGuard]({SERVICE_URL})_"
            ),
        ]
    )
    return "\n".join(lines)


def build_summary(
    result: dict[str, Any],
    *,
    file_label: str = "SPEC.md",
    title: str = "",
    badge_url: str = "",
    card_url: str = "",
) -> str:
    score = float(result["score"])
    verdict = str(result["verdict"])
    summary = result["summary"]
    reasons = result.get("verdict_reasons") or []
    lines = [
        f"## BriefGuard Brief Audit — {score:.1f}/10 · {verdict}",
        "",
        f"**File:** {_md_escape(file_label)}",
    ]
    if title:
        lines.append(f"**Title:** {_md_escape(title)}")
    lines.extend(
        [
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Verdict | `{verdict}` |",
            f"| Score | {score:.1f}/10 |",
            f"| Checks | {_checks_counts_text(result)} |",
            (
                f"| Weighted points | {summary['weighted_points']}/"
                f"{summary['weighted_max']} |"
            ),
            (
                f"| Size | {summary['char_count']} chars · "
                f"{summary['line_count']} lines |"
            ),
            "",
            "**Verdict reasons:**",
        ]
    )
    lines.extend(f"- {_md_escape(reason)}" for reason in reasons)
    lines.extend(["", "**Checks:**"])
    lines.extend(_check_rows(result))
    lines.extend(["", "**Findings & fixes:**"])
    lines.extend(_finding_lines(result, limit=12))
    lines.append("")
    if card_url and badge_url:
        lines.append(f"![BriefGuard {score:.1f}/10 {verdict}]({badge_url})")
        lines.append("")
        lines.append(f"[View the full BriefGuard receipt]({card_url})")
        lines.append("")
    lines.append(
        f"[BriefGuard]({SERVICE_URL}) — deterministic 12-check brief audit "
        "with zero external AI API calls."
    )
    return "\n".join(lines) + "\n"


def find_existing_comment(
    client: GitHubClient,
    owner: str,
    repo: str,
    number: int,
    *,
    max_pages: int = MAX_PAGES,
) -> dict[str, Any] | None:
    for page in range(1, max_pages + 1):
        comments = client.list_issue_comments(owner, repo, number, page)
        for comment in comments:
            if not isinstance(comment, dict):
                continue
            body = comment.get("body")
            if isinstance(body, str) and ACTION_MARKER in body:
                return comment
        if len(comments) < PER_PAGE:
            break
    return None


def upsert_pr_comment(
    client: GitHubClient,
    owner: str,
    repo: str,
    number: int,
    body: str,
) -> str:
    existing = find_existing_comment(client, owner, repo, number)
    if existing is not None:
        comment_id = existing.get("id")
        if (
            isinstance(comment_id, int)
            and not isinstance(comment_id, bool)
            and comment_id > 0
        ):
            client.update_issue_comment(owner, repo, comment_id, body)
            return "updated"
    client.create_issue_comment(owner, repo, number, body)
    return "created"


def write_github_output(path: str, outputs: dict[str, Any]) -> None:
    if not path:
        return
    try:
        parent = Path(path).parent
        if str(parent):
            parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            for key in ("score", "verdict", "badge_url", "card_url"):
                value = str(outputs.get(key, "")).replace("\r", " ").replace("\n", " ")
                handle.write(f"{key}={value}\n")
    except OSError as exc:
        raise ActionError("Could not write GITHUB_OUTPUT.", code="io_error") from exc


def write_step_summary(path: str, content: str) -> None:
    if not path:
        return
    try:
        parent = Path(path).parent
        if str(parent):
            parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(content.rstrip("\n") + "\n")
    except OSError as exc:
        raise ActionError("Could not write GITHUB_STEP_SUMMARY.", code="io_error") from exc


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _command_escape(message: str) -> str:
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def run_action(env: Mapping[str, str] | None = None) -> int:
    environment = os.environ if env is None else env
    try:
        config = load_config(environment)
        path = spec_file_path(config.file_path, config.workspace)
        text = read_spec_file(path)
        result = evaluate_brief(text)
        score = float(result["score"])
        verdict = str(result["verdict"])
        title = sanitize_title(derive_title(text))
        badge_url = ""
        card_url = ""
        if config.publish_card:
            try:
                badge_url, card_url = publish_brief(text)
            except ActionError as exc:
                print(
                    "::warning title=BriefGuard::Could not publish brief card "
                    f"({_command_escape(exc.message)})",
                    file=sys.stderr,
                )
        if config.summary_path:
            write_step_summary(
                config.summary_path,
                build_summary(
                    result,
                    file_label=config.file_path,
                    title=title,
                    badge_url=badge_url,
                    card_url=card_url,
                ),
            )
        if config.comment_on_pr:
            if not config.credential:
                print(
                    "::warning title=BriefGuard::No GitHub credential was provided; "
                    "skipping the PR comment.",
                    file=sys.stderr,
                )
            else:
                try:
                    owner, repo = parse_repository(config.repository)
                    event = load_event(config.event_path)
                    number = extract_pr_number(event)
                    client = GitHubClient(config.credential)
                    action = upsert_pr_comment(
                        client,
                        owner,
                        repo,
                        number,
                        build_pr_comment(
                            result,
                            file_label=config.file_path,
                            title=title,
                            badge_url=badge_url,
                            card_url=card_url,
                        ),
                    )
                    print(f"BriefGuard PR comment {action}.")
                except ActionError as exc:
                    print(
                        "::warning title=BriefGuard::Could not update PR comment "
                        f"({_command_escape(exc.message)})",
                        file=sys.stderr,
                    )
        write_github_output(
            config.output_path,
            {
                "score": f"{score:.1f}",
                "verdict": verdict,
                "badge_url": badge_url,
                "card_url": card_url,
            },
        )
        print(f"BriefGuard: score {score:.1f}/10, verdict {verdict}.")
        failed = score < config.min_score or (
            config.fail_on_high_ambiguity and verdict == "HIGH_AMBIGUITY"
        )
        if failed:
            reasons: list[str] = []
            if score < config.min_score:
                reasons.append(
                    f"score {score:.1f} is below min-score {config.min_score}"
                )
            if config.fail_on_high_ambiguity and verdict == "HIGH_AMBIGUITY":
                reasons.append("verdict is HIGH_AMBIGUITY")
            print(
                f"::error title=BriefGuard::{' and '.join(reasons)}.",
                file=sys.stderr,
            )
            return 1
        return 0
    except ActionError as exc:
        print(
            f"::error title=BriefGuard::{_command_escape(exc.message)}",
            file=sys.stderr,
        )
        return 1


def main() -> int:
    return run_action()


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "ACTION_MARKER",
    "ALLOWED_HOSTS",
    "BRIEFGUARD_ALLOWED_HOSTS",
    "BRIEFGUARD_HOST",
    "BRIEFS_API_URL",
    "CHECK_DEFS",
    "CHECK_META",
    "CHECK_ORDER",
    "ENGINE_NAME",
    "GITHUB_API",
    "MAX_EXCERPT_CHARS",
    "MAX_LINES",
    "MAX_TEXT_CHARS",
    "MAX_TITLE_CHARS",
    "NEEDS_DETAIL_THRESHOLD",
    "RUBRIC_VERSION",
    "READY_THRESHOLD",
    "SCORE_MAX",
    "SERVICE_URL",
    "STATUS_VALUES",
    "TOTAL_WEIGHT",
    "VERDICTS",
    "ActionConfig",
    "ActionError",
    "GitHubClient",
    "build_pr_comment",
    "build_publish_payload",
    "build_summary",
    "build_verdict_reasons",
    "clean_ws",
    "derive_title",
    "evaluate_brief",
    "extract_pr_number",
    "find_existing_comment",
    "http_json",
    "is_allowed_briefguard_url",
    "is_allowed_outbound_url",
    "load_config",
    "load_event",
    "main",
    "parse_repository",
    "publish_brief",
    "read_spec_file",
    "redact_secrets",
    "run_action",
    "sanitize_excerpt",
    "sanitize_title",
    "spec_file_path",
    "summarize_checks",
    "upsert_pr_comment",
    "verdict_for_score",
    "write_github_output",
    "write_step_summary",
]
