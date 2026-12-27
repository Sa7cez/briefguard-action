"""Offline tests for the BriefGuard GitHub Action package."""

from __future__ import annotations

import ast
import importlib
import importlib.util
import io
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest
import yaml

PACKAGE_ROOT = Path(__file__).parent.parent
REPO_ROOT = PACKAGE_ROOT.parent.parent
SCRIPT_PATH = PACKAGE_ROOT / "scripts" / "briefguard_action.py"
ACTION_YML = PACKAGE_ROOT / "action.yml"
README_PATH = PACKAGE_ROOT / "README.md"
LICENSE_PATH = PACKAGE_ROOT / "LICENSE"
SERVICE_APP_DIR = REPO_ROOT / "services" / "briefguard" / "app"
SERVICE_ENGINE_PATH = SERVICE_APP_DIR / "engine.py"
SERVICE_SAMPLES_PATH = SERVICE_APP_DIR / "samples.py"

SERVICE_URL = "https://briefguard.kasumi-lab.duckdns.org"
REPOSITORY = "acme/widgets"
PR_NUMBER = 7
COMMENTS_URL = (
    f"https://api.github.com/repos/{REPOSITORY}/issues/{PR_NUMBER}/comments"
    "?per_page=100&page=1"
)
COMMENT_CREATE_URL = (
    f"https://api.github.com/repos/{REPOSITORY}/issues/{PR_NUMBER}/comments"
)
COMMENT_UPDATE_URL = (
    f"https://api.github.com/repos/{REPOSITORY}/issues/comments/42"
)
BRIEFS_URL = f"{SERVICE_URL}/api/briefs"
SECRET_STRINGS = (
    "sk-demo-1234567890abcdef",
    "hunter2-demo",
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def bg() -> Any:
    return _load_module("briefguard_action_under_test", SCRIPT_PATH)


@pytest.fixture(scope="session")
def service_engine() -> Any:
    return _load_module("briefguard_service_engine", SERVICE_ENGINE_PATH)


@pytest.fixture(scope="session")
def service_samples() -> Any:
    return _load_module("briefguard_service_samples", SERVICE_SAMPLES_PATH)


@pytest.fixture(scope="session")
def service_schemas() -> Any:
    service_root = str(REPO_ROOT / "services" / "briefguard")
    if service_root not in sys.path:
        sys.path.insert(0, service_root)
    return importlib.import_module("app.schemas")


def _sample(service_samples: Any, sample_id: str) -> dict[str, Any]:
    for sample in service_samples.SAMPLES:
        if sample["id"] == sample_id:
            return sample
    raise AssertionError(f"missing sample {sample_id}")


def _brief_response(slug: str = "abc123yz7890") -> dict[str, Any]:
    return {
        "slug": slug,
        "publicUrl": f"{SERVICE_URL}/b/{slug}",
        "badgeUrl": f"{SERVICE_URL}/badge/{slug}.svg",
        "ogUrl": f"{SERVICE_URL}/og/{slug}.svg",
    }


class FakeResponse:
    def __init__(self, status: int, payload: Any) -> None:
        self.status = status
        if isinstance(payload, bytes):
            self._raw = payload
        else:
            self._raw = json.dumps(payload).encode("utf-8")

    def read(self, amount: int = -1) -> bytes:
        if amount is None or amount < 0:
            return self._raw
        return self._raw[:amount]

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        return False


class FakeGateway:
    def __init__(self, responder: Any) -> None:
        self.responder = responder
        self.requests: list[dict[str, Any]] = []

    def __call__(self, request: Any, timeout: float | None = None) -> FakeResponse:
        raw_body = request.data
        parsed_body: Any = None
        if raw_body:
            parsed_body = json.loads(raw_body.decode("utf-8"))
        record = {
            "method": request.get_method(),
            "url": request.full_url,
            "headers": {k.lower(): v for k, v in request.header_items()},
            "body": parsed_body,
            "timeout": timeout,
        }
        self.requests.append(record)
        result = self.responder(record)
        if isinstance(result, Exception):
            raise result
        if isinstance(result, FakeResponse):
            return result
        status, payload = result
        return FakeResponse(status, payload)


def _comment_responder(comments: list[dict[str, Any]] | None = None) -> Any:
    def responder(record: dict[str, Any]) -> Any:
        method = record["method"]
        url = record["url"]
        if method == "GET" and url == COMMENTS_URL:
            return 200, comments or []
        if method == "POST" and url == COMMENT_CREATE_URL:
            return 201, {"id": 555, "body": record["body"]["body"]}
        if method == "PATCH" and url.startswith(
            f"https://api.github.com/repos/{REPOSITORY}/issues/comments/"
        ):
            return 200, {
                "id": int(url.rsplit("/", 1)[1]),
                "body": record["body"]["body"],
            }
        raise AssertionError(f"Unexpected request: {method} {url}")

    return responder


def _env(
    tmp_path: Path,
    *,
    spec_text: str,
    event: dict[str, Any] | None = None,
    overrides: dict[str, str] | None = None,
    credential: str = "test-credential",
) -> tuple[dict[str, str], Path, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    spec_path = tmp_path / "SPEC.md"
    spec_path.write_text(spec_text, encoding="utf-8")
    if event is None:
        event = {"pull_request": {"number": PR_NUMBER}, "number": PR_NUMBER}
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event), encoding="utf-8")
    output_path = tmp_path / "github_output.txt"
    summary_path = tmp_path / "summary.md"
    env = {
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_EVENT_PATH": str(event_path),
        "GITHUB_TOKEN": credential,
        "GITHUB_OUTPUT": str(output_path),
        "GITHUB_STEP_SUMMARY": str(summary_path),
        "INPUT_FILE": str(spec_path),
        "INPUT_MIN_SCORE": "0",
        "INPUT_FAIL_ON_HIGH_AMBIGUITY": "false",
        "INPUT_PUBLISH_CARD": "false",
        "INPUT_COMMENT_ON_PR": "false",
    }
    if overrides:
        env.update(overrides)
    return env, output_path, summary_path


def _read_outputs(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        result[key] = value
    return result


# ---------------------------------------------------------------------------
# Packaging, manifest, and content policy
# ---------------------------------------------------------------------------


def test_action_manifest_is_composite_and_stdlib_only() -> None:
    data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    assert data["name"] == "BriefGuard Brief Audit"
    assert data["author"] == "Kasumi Lab"
    assert data["branding"]["icon"] == "shield"
    assert data["runs"]["using"] == "composite"
    inputs = data["inputs"]
    assert set(inputs) == {
        "file",
        "min-score",
        "fail-on-high-ambiguity",
        "publish-card",
        "comment-on-pr",
        "github-token",
    }
    for name in inputs:
        assert inputs[name]["required"] is False
    assert inputs["file"]["default"] == "SPEC.md"
    assert inputs["min-score"]["default"] == "7.0"
    assert inputs["fail-on-high-ambiguity"]["default"] == "true"
    assert inputs["publish-card"]["default"] == "false"
    assert inputs["comment-on-pr"]["default"] == "true"
    assert inputs["github-token"]["default"] == ""
    outputs = data["outputs"]
    assert set(outputs) == {"score", "verdict", "badge_url", "card_url"}
    for name, output in outputs.items():
        assert f"steps.briefguard.outputs.{name}" in output["value"]
    assert len(data["runs"]["steps"]) == 1
    step = data["runs"]["steps"][0]
    assert step["id"] == "briefguard"
    assert step["shell"] == "bash"
    assert "python3" in step["run"]
    assert "scripts/briefguard_action.py" in step["run"]
    assert "pip" not in step["run"].lower()
    env = step["env"]
    assert "GITHUB_TOKEN" in env
    assert "INPUT_FILE" in env
    assert "INPUT_MIN_SCORE" in env
    assert "INPUT_FAIL_ON_HIGH_AMBIGUITY" in env
    assert "INPUT_PUBLISH_CARD" in env
    assert "INPUT_COMMENT_ON_PR" in env


def test_script_uses_python_stdlib_only_and_enforces_allowlist() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    allowed_imports = set(sys.stdlib_module_names) | {"__future__"}
    assert imported <= allowed_imports, f"non-stdlib imports: {imported - allowed_imports}"
    assert "urllib.request" in source
    assert "urllib.parse" in source
    assert 'ALLOWED_HOSTS = frozenset({"api.github.com"})' in source
    assert 'GITHUB_API = "https://api.github.com"' in source
    assert "is_allowed_outbound_url" in source
    assert "is_allowed_briefguard_url" in source
    assert "redirect_request" in source
    assert 'ACTION_MARKER = "<!-- briefguard-action -->"' in source
    assert "https://briefguard.kasumi-lab.duckdns.org" in source
    assert "/api/briefs" in source
    for module_name in (
        "fastapi",
        "httpx",
        "requests",
        "pydantic",
        "aiohttp",
        "yaml",
    ):
        assert f"import {module_name}" not in source
        assert f"from {module_name}" not in source


def test_no_prohibited_terms_in_package_artifacts() -> None:
    forbidden = [
        "x" + "402",
        "cry" + "pto",
        "wal" + "let",
        "us" + "dc",
        "block" + "chain",
        "on" + "chain",
        "on-" + "chain",
        "pay" + "to",
        "pay-" + "to",
        "de" + "fi",
        "n" + "ft",
        "hyper" + "liquid",
        "0" + "x",
        "trad" + "ing",
        "coin" + "ba" + "se",
        "ba" + "se",
        "s" + "ol",
        "so" + "lana",
        "web" + "3",
    ]
    credential_word = "tok" + "en"
    credential_contexts = ("github-" + credential_word, "github_" + credential_word)
    excluded = {"__pycache__", ".pytest_cache"}
    files = [
        path
        for path in PACKAGE_ROOT.rglob("*")
        if path.is_file() and not any(part in excluded for part in path.parts)
    ]
    assert files
    for path in files:
        content = path.read_text(encoding="utf-8", errors="replace").lower()
        for term in forbidden:
            assert term not in content, (
                f"prohibited term {term!r} found in {path.relative_to(PACKAGE_ROOT)}"
            )
        for line in content.splitlines():
            if credential_word in line:
                assert any(context in line for context in credential_contexts), (
                    f"unexpected {credential_word!r} context in "
                    f"{path.relative_to(PACKAGE_ROOT)}"
                )


def test_readme_license_and_marketplace_assets() -> None:
    readme = README_PATH.read_text(encoding="utf-8")
    assert SERVICE_URL in readme
    assert "Sa7cez/briefguard-action@v1" in readme
    assert "pull_request" in readme
    assert "github-token" in readme
    assert "file" in readme
    assert "min-score" in readme
    assert "fail-on-high-ambiguity" in readme
    assert "publish-card" in readme
    assert "comment-on-pr" in readme
    for output in ("score", "verdict", "badge_url", "card_url"):
        assert output in readme
    assert "<!-- briefguard-action -->" in readme
    assert "sample pr comment" in readme.lower()
    assert "privacy guarantee" in readme.lower()
    assert "api.github.com" in readme
    assert "MIT" in readme
    assert (SERVICE_URL + "/api/briefs") in readme
    assert "READY_FOR_AGENT" in readme
    assert "NEEDS_DETAIL" in readme
    assert "HIGH_AMBIGUITY" in readme
    license_text = LICENSE_PATH.read_text(encoding="utf-8")
    assert license_text.startswith("MIT License")
    assert "Copyright (c) 2026 Kasumi Lab" in license_text


# ---------------------------------------------------------------------------
# Rubric parity against the BriefGuard service engine
# ---------------------------------------------------------------------------


def test_rubric_constants_match_service(bg: Any, service_engine: Any) -> None:
    assert bg.RUBRIC_VERSION == service_engine.RUBRIC_VERSION
    assert bg.ENGINE_NAME == service_engine.ENGINE_NAME
    assert bg.SCORE_MAX == service_engine.SCORE_MAX
    assert bg.VERDICTS == service_engine.VERDICTS
    assert bg.READY_THRESHOLD == service_engine.READY_THRESHOLD
    assert bg.NEEDS_DETAIL_THRESHOLD == service_engine.NEEDS_DETAIL_THRESHOLD
    assert bg.MAX_TEXT_CHARS == service_engine.MAX_TEXT_CHARS
    assert bg.MAX_LINES == service_engine.MAX_LINES
    assert bg.MAX_EXCERPT_CHARS == service_engine.MAX_EXCERPT_CHARS
    assert bg.MAX_TITLE_CHARS == service_engine.MAX_TITLE_CHARS
    assert bg.STATUS_VALUES == service_engine.STATUS_VALUES
    assert bg.CHECK_DEFS == service_engine.CHECK_DEFS
    assert bg.CHECK_ORDER == service_engine.CHECK_ORDER
    assert bg.CHECK_META == service_engine.CHECK_META
    assert bg.TOTAL_WEIGHT == service_engine.TOTAL_WEIGHT
    assert len(bg.CHECK_ORDER) == 12


def test_rubric_parity_across_all_five_presets(
    bg: Any, service_engine: Any, service_samples: Any
) -> None:
    assert len(service_samples.SAMPLES) == 5
    for sample in service_samples.SAMPLES:
        expected = service_engine.evaluate_brief(sample["text"])
        actual = bg.evaluate_brief(sample["text"])
        assert actual["score"] == expected["score"], sample["id"]
        assert actual["verdict"] == expected["verdict"], sample["id"]
        assert len(actual["checks"]) == len(expected["checks"]) == 12
        for got, want in zip(actual["checks"], expected["checks"]):
            assert got["key"] == want["key"], sample["id"]
            assert got["status"] == want["status"], sample["id"]
            assert got["weight"] == want["weight"], sample["id"]
            assert got["credit"] == want["credit"], sample["id"]
            assert got["line_refs"] == want["line_refs"], sample["id"]
            assert got["excerpt"] == want["excerpt"], sample["id"]
            assert got["label"] == want["label"], sample["id"]
            assert got["fix"] == want["fix"], sample["id"]
        assert actual == expected, sample["id"]
    ready = _sample(service_samples, "ready-api")
    assert bg.evaluate_brief(ready["text"])["verdict"] == "READY_FOR_AGENT"
    vague = _sample(service_samples, "vague-one-liner")
    assert bg.evaluate_brief(vague["text"])["verdict"] == "HIGH_AMBIGUITY"


def test_redaction_and_excerpt_limits(
    bg: Any, service_engine: Any, service_samples: Any
) -> None:
    secret = _sample(service_samples, "secret-laden")
    result = bg.evaluate_brief(secret["text"])
    assert result == service_engine.evaluate_brief(secret["text"])
    serialized = json.dumps(result)
    for raw in SECRET_STRINGS:
        assert raw not in serialized
    assert "[REDACTED]" in serialized
    for check in result["checks"]:
        assert len(check["excerpt"]) <= bg.MAX_EXCERPT_CHARS
    assert bg.MAX_EXCERPT_CHARS == 200
    long_excerpt = bg.sanitize_excerpt("abc-" * 150)
    assert len(long_excerpt) == 200
    assert long_excerpt.endswith("…")
    assert len(bg.sanitize_title("b-" * 100)) == 80


def test_verdict_thresholds(bg: Any) -> None:
    assert bg.verdict_for_score(10.0) == "READY_FOR_AGENT"
    assert bg.verdict_for_score(8.0) == "READY_FOR_AGENT"
    assert bg.verdict_for_score(7.9) == "NEEDS_DETAIL"
    assert bg.verdict_for_score(5.0) == "NEEDS_DETAIL"
    assert bg.verdict_for_score(4.9) == "HIGH_AMBIGUITY"
    assert bg.verdict_for_score(0.0) == "HIGH_AMBIGUITY"


# ---------------------------------------------------------------------------
# URL allowlist, configuration, and file handling
# ---------------------------------------------------------------------------


def test_url_allowlists_and_no_redirect_handler(bg: Any) -> None:
    assert bg.is_allowed_outbound_url(COMMENTS_URL)
    assert bg.is_allowed_outbound_url(COMMENT_CREATE_URL)
    assert bg.is_allowed_outbound_url(COMMENT_UPDATE_URL)
    for blocked in (
        "http://api.github.com/repos/acme/widgets/issues/7/comments",
        "https://evil.example/repos/acme/widgets/issues/7/comments",
        "https://api.github.com.evil.example/repos/acme/widgets/issues/7/comments",
        "https://user@api.github.com/repos/acme/widgets/issues/7/comments",
        "https://api.github.com:444/repos/acme/widgets/issues/7/comments",
        "https://api.github.com/user",
        f"{COMMENTS_URL}#frag",
        "file:///etc/passwd",
        BRIEFS_URL,
    ):
        assert not bg.is_allowed_outbound_url(blocked), blocked
    assert bg.is_allowed_briefguard_url(BRIEFS_URL)
    for blocked in (
        "http://briefguard.kasumi-lab.duckdns.org/api/briefs",
        "https://evil.example/api/briefs",
        "https://briefguard.kasumi-lab.duckdns.org/api/briefs/extra",
        "https://briefguard.kasumi-lab.duckdns.org/api/briefs?x=1",
        "https://briefguard.kasumi-lab.duckdns.org/new",
        "https://user@briefguard.kasumi-lab.duckdns.org/api/briefs",
        "https://briefguard.kasumi-lab.duckdns.org:444/api/briefs",
        COMMENTS_URL,
    ):
        assert not bg.is_allowed_briefguard_url(blocked), blocked
    handler = bg._NoRedirectHandler()
    assert (
        handler.redirect_request(
            None, None, 302, "Found", {}, "https://evil.example"
        )
        is None
    )


def test_http_json_blocks_disallowed_urls_and_redirects(
    bg: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network call should not happen")

    monkeypatch.setattr(bg, "_open_request", fail_if_called)
    with pytest.raises(bg.ActionError) as excinfo:
        bg.http_json("GET", "https://evil.example/repos/a/b/issues/1/comments")
    assert excinfo.value.code == "blocked_url"

    redirect = urllib.error.HTTPError(
        COMMENTS_URL,
        302,
        "Found",
        {"Location": "https://evil.example/"},
        io.BytesIO(b""),
    )
    monkeypatch.setattr(
        bg, "_open_request", lambda *_a, **_k: (_ for _ in ()).throw(redirect)
    )
    with pytest.raises(bg.ActionError) as excinfo:
        bg.http_json("GET", COMMENTS_URL)
    assert excinfo.value.code == "redirect_blocked"
    assert excinfo.value.status == 302

    error_body = io.BytesIO(b'{"message":"Bad credentials"}')
    unauthorized = urllib.error.HTTPError(
        COMMENTS_URL,
        401,
        "Unauthorized",
        {"Content-Type": "application/json"},
        error_body,
    )
    monkeypatch.setattr(
        bg, "_open_request", lambda *_a, **_k: (_ for _ in ()).throw(unauthorized)
    )
    with pytest.raises(bg.ActionError) as excinfo:
        bg.http_json("GET", COMMENTS_URL)
    assert excinfo.value.code == "http_error"
    assert excinfo.value.status == 401
    assert "Bad credentials" in excinfo.value.message


def test_config_parsing_defaults_and_bad_inputs(bg: Any, tmp_path: Path) -> None:
    config = bg.load_config({})
    assert config.file_path == "SPEC.md"
    assert config.min_score == 7.0
    assert config.fail_on_high_ambiguity is True
    assert config.publish_card is False
    assert config.comment_on_pr is True
    assert config.credential == ""
    assert config.output_path == ""
    assert config.summary_path == ""
    assert config.workspace == ""

    env_full = {
        "INPUT_FILE": "docs/brief.md",
        "INPUT_MIN_SCORE": "8.5",
        "INPUT_FAIL_ON_HIGH_AMBIGUITY": "false",
        "INPUT_PUBLISH_CARD": "yes",
        "INPUT_COMMENT_ON_PR": "off",
        "GITHUB_TOKEN": "credential-value",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_EVENT_PATH": str(tmp_path / "event.json"),
        "GITHUB_OUTPUT": str(tmp_path / "out.txt"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "GITHUB_WORKSPACE": "/work",
    }
    config_full = bg.load_config(env_full)
    assert config_full.file_path == "docs/brief.md"
    assert config_full.min_score == 8.5
    assert config_full.fail_on_high_ambiguity is False
    assert config_full.publish_card is True
    assert config_full.comment_on_pr is False
    assert config_full.credential == "credential-value"
    assert config_full.output_path.endswith("out.txt")
    assert config_full.summary_path.endswith("summary.md")
    assert config_full.workspace == "/work"

    for bad_env in (
        {"INPUT_MIN_SCORE": "11"},
        {"INPUT_MIN_SCORE": "-1"},
        {"INPUT_MIN_SCORE": "high"},
        {"INPUT_MIN_SCORE": "nan"},
        {"INPUT_FAIL_ON_HIGH_AMBIGUITY": "maybe"},
        {"INPUT_PUBLISH_CARD": "sometimes"},
        {"INPUT_COMMENT_ON_PR": "maybe"},
    ):
        with pytest.raises(bg.ActionError):
            bg.load_config(bad_env)

    assert bg.parse_repository("acme/widgets") == ("acme", "widgets")
    for bad_repo in ("not-a-repo", "owner/../repo", "owner/..", "./repo", "a/b/c"):
        with pytest.raises(bg.ActionError):
            bg.parse_repository(bad_repo)
    assert bg.extract_pr_number({"pull_request": {"number": 5}, "number": 5}) == 5
    assert bg.extract_pr_number({"number": 9}) == 9
    assert bg.extract_pr_number({"issue": {"number": 14, "pull_request": {}}}) == 14
    with pytest.raises(bg.ActionError):
        bg.extract_pr_number({"ref": "refs/heads/main"})

    assert bg.spec_file_path("SPEC.md", "/work") == Path("/work") / "SPEC.md"
    full_path = str(tmp_path / "abs.md")
    assert bg.spec_file_path(full_path, "/work") == Path(full_path)
    assert bg.spec_file_path("SPEC.md", "") == Path("SPEC.md")


def test_read_spec_file_limits_and_errors(bg: Any, tmp_path: Path) -> None:
    valid_path = tmp_path / "valid.md"
    valid_path.write_text("\ufeffHello\r\nWorld\r\n", encoding="utf-8")
    assert bg.read_spec_file(valid_path) == "Hello\nWorld\n"

    with pytest.raises(bg.ActionError) as excinfo:
        bg.read_spec_file(tmp_path / "missing.md")
    assert excinfo.value.code == "io_error"

    blank_path = tmp_path / "blank.md"
    blank_path.write_text("  \n\n", encoding="utf-8")
    with pytest.raises(bg.ActionError) as excinfo:
        bg.read_spec_file(blank_path)
    assert excinfo.value.code == "invalid_input"

    too_long = tmp_path / "long.md"
    too_long.write_text("a" * (bg.MAX_TEXT_CHARS + 1), encoding="utf-8")
    with pytest.raises(bg.ActionError) as excinfo:
        bg.read_spec_file(too_long)
    assert excinfo.value.code == "invalid_input"

    too_many_lines = tmp_path / "many.md"
    too_many_lines.write_text(
        "\n".join(["line"] * (bg.MAX_LINES + 1)), encoding="utf-8"
    )
    with pytest.raises(bg.ActionError) as excinfo:
        bg.read_spec_file(too_many_lines)
    assert excinfo.value.code == "invalid_input"


# ---------------------------------------------------------------------------
# Publish payload and opt-in receipt card
# ---------------------------------------------------------------------------


def test_publish_payload_is_sanitized(
    bg: Any, service_samples: Any, service_schemas: Any
) -> None:
    ready = _sample(service_samples, "ready-api")
    payload = bg.build_publish_payload(ready["text"])
    assert set(payload) == {"title", "text", "listed"}
    assert "mode" not in payload
    assert payload["title"] == bg.derive_title(ready["text"])
    assert payload["text"] == bg.redact_secrets(ready["text"])
    assert payload["listed"] is False
    validated = service_schemas.BriefCreate.model_validate(payload)
    assert validated.title == payload["title"]
    assert validated.text == payload["text"]
    assert validated.listed is False

    secret = _sample(service_samples, "secret-laden")
    secret_payload = bg.build_publish_payload(secret["text"])
    assert set(secret_payload) == {"title", "text", "listed"}
    assert "mode" not in secret_payload
    serialized = json.dumps(secret_payload)
    for raw in SECRET_STRINGS:
        assert raw not in serialized
    assert "[REDACTED]" in secret_payload["text"]
    assert len(secret_payload["title"]) <= bg.MAX_TITLE_CHARS
    service_schemas.BriefCreate.model_validate(secret_payload)

    long_text = "abc-\n" * (bg.MAX_TEXT_CHARS // 5 + 10)
    long_payload = bg.build_publish_payload(long_text)
    assert len(long_payload["text"]) == bg.MAX_TEXT_CHARS


def test_publish_brief_parses_service_response_and_rejects_bad_links(
    bg: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gateway = FakeGateway(lambda record: (201, _brief_response()))
    monkeypatch.setattr(bg, "_open_request", gateway)
    badge, card = bg.publish_brief("Build a habit tracker.")
    assert badge == f"{SERVICE_URL}/badge/abc123yz7890.svg"
    assert card == f"{SERVICE_URL}/b/abc123yz7890"
    publish = gateway.requests[0]
    assert publish["method"] == "POST"
    assert publish["url"] == BRIEFS_URL
    assert "authorization" not in publish["headers"]
    assert set(publish["body"]) == {"title", "text", "listed"}
    assert "mode" not in publish["body"]
    assert publish["body"]["listed"] is False

    fallback = FakeGateway(lambda record: (201, {"slug": "abc123yz7890"}))
    monkeypatch.setattr(bg, "_open_request", fallback)
    badge2, card2 = bg.publish_brief("Build a habit tracker.")
    assert badge2 == f"{SERVICE_URL}/badge/abc123yz7890.svg"
    assert card2 == f"{SERVICE_URL}/b/abc123yz7890"

    bad_links = FakeGateway(
        lambda record: (
            201,
            {
                "badgeUrl": "https://evil.example/badge/abc123yz7890.svg",
                "publicUrl": "https://evil.example/b/abc123yz7890",
            },
        )
    )
    monkeypatch.setattr(bg, "_open_request", bad_links)
    with pytest.raises(bg.ActionError) as excinfo:
        bg.publish_brief("Build a habit tracker.")
    assert excinfo.value.code == "invalid_response"


# ---------------------------------------------------------------------------
# End-to-end mocked HTTP flows
# ---------------------------------------------------------------------------


def test_run_action_success_writes_outputs_summary_and_comment(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: Any,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")
    expected = bg.evaluate_brief(ready["text"])
    env, output_path, summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        overrides={
            "INPUT_COMMENT_ON_PR": "true",
            "INPUT_MIN_SCORE": "7.0",
            "INPUT_FAIL_ON_HIGH_AMBIGUITY": "true",
        },
    )
    gateway = FakeGateway(_comment_responder())
    monkeypatch.setattr(bg, "_open_request", gateway)

    exit_code = bg.run_action(env)
    assert exit_code == 0
    outputs = _read_outputs(output_path)
    assert outputs == {
        "score": f"{expected['score']:.1f}",
        "verdict": "READY_FOR_AGENT",
        "badge_url": "",
        "card_url": "",
    }
    summary = summary_path.read_text(encoding="utf-8")
    assert f"{expected['score']:.1f}/10" in summary
    assert "READY_FOR_AGENT" in summary
    assert SERVICE_URL in summary
    assert bg.derive_title(ready["text"]) in summary
    assert "12 total · 12 passed · 0 warnings · 0 failed" in summary
    assert "| Check | Status | Weight | Credit | Lines |" in summary

    methods_urls = [(r["method"], r["url"]) for r in gateway.requests]
    assert methods_urls == [
        ("GET", COMMENTS_URL),
        ("POST", COMMENT_CREATE_URL),
    ]
    for request in gateway.requests:
        assert request["url"].startswith("https://api.github.com/repos/")
        assert request["headers"]["authorization"] == "Bearer test-credential"
        assert request["headers"]["x-github-api-version"] == "2022-11-28"
        assert request["headers"]["user-agent"].startswith("BriefGuard-Action/")
    comment_body = gateway.requests[-1]["body"]["body"]
    assert comment_body.startswith("<!-- briefguard-action -->")
    assert f"{expected['score']:.1f}/10" in comment_body
    assert "READY_FOR_AGENT" in comment_body
    assert SERVICE_URL in comment_body
    assert "All 12 deterministic checks passed." in comment_body
    assert "test-credential" not in comment_body
    captured = capsys.readouterr()
    assert "test-credential" not in captured.out
    assert "test-credential" not in captured.err


def test_run_action_updates_existing_marker_comment_in_place(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")
    env, output_path, _summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        overrides={"INPUT_COMMENT_ON_PR": "true"},
    )
    existing = [
        {"id": 10, "body": "unrelated discussion"},
        {"id": 42, "body": "<!-- briefguard-action -->\nold score"},
    ]
    gateway = FakeGateway(_comment_responder(existing))
    monkeypatch.setattr(bg, "_open_request", gateway)

    assert bg.run_action(env) == 0
    methods_urls = [(r["method"], r["url"]) for r in gateway.requests]
    assert ("PATCH", COMMENT_UPDATE_URL) in methods_urls
    assert ("POST", COMMENT_CREATE_URL) not in methods_urls
    update = next(r for r in gateway.requests if r["method"] == "PATCH")
    assert update["body"]["body"].startswith("<!-- briefguard-action -->")
    assert _read_outputs(output_path)["verdict"] == "READY_FOR_AGENT"


def test_run_action_finds_marker_comment_on_later_page(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")
    env, _output_path, _summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        overrides={"INPUT_COMMENT_ON_PR": "true"},
    )
    page_one = [{"id": index, "body": "chatter"} for index in range(1, 101)]
    comments_url_two = (
        f"https://api.github.com/repos/{REPOSITORY}/issues/{PR_NUMBER}/comments"
        "?per_page=100&page=2"
    )

    def responder(record: dict[str, Any]) -> Any:
        method = record["method"]
        url = record["url"]
        if method == "GET" and url == COMMENTS_URL:
            return 200, page_one
        if method == "GET" and url == comments_url_two:
            return 200, [{"id": 77, "body": "<!-- briefguard-action -->\nold"}]
        if method == "PATCH" and url.endswith("/issues/comments/77"):
            return 200, {"id": 77, "body": record["body"]["body"]}
        raise AssertionError(f"Unexpected request: {method} {url}")

    gateway = FakeGateway(responder)
    monkeypatch.setattr(bg, "_open_request", gateway)
    assert bg.run_action(env) == 0
    assert any(
        r["method"] == "PATCH" and r["url"].endswith("/issues/comments/77")
        for r in gateway.requests
    )
    assert not any(r["method"] == "POST" for r in gateway.requests)


def test_run_action_no_outbound_network_by_default(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")

    def fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network call should not happen")

    monkeypatch.setattr(bg, "_open_request", fail_if_called)
    env, output_path, summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        overrides={
            "INPUT_MIN_SCORE": "7.0",
            "INPUT_FAIL_ON_HIGH_AMBIGUITY": "true",
            "INPUT_PUBLISH_CARD": "false",
            "INPUT_COMMENT_ON_PR": "false",
        },
    )
    assert bg.run_action(env) == 0
    outputs = _read_outputs(output_path)
    assert outputs["score"] == "10.0"
    assert outputs["verdict"] == "READY_FOR_AGENT"
    assert "READY_FOR_AGENT" in summary_path.read_text(encoding="utf-8")


def test_run_action_comment_skipped_without_credential(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: Any,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")

    def fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network call should not happen")

    monkeypatch.setattr(bg, "_open_request", fail_if_called)
    env, output_path, _summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        credential="",
        overrides={"INPUT_COMMENT_ON_PR": "true", "INPUT_MIN_SCORE": "0"},
    )
    assert bg.run_action(env) == 0
    assert _read_outputs(output_path)["verdict"] == "READY_FOR_AGENT"
    captured = capsys.readouterr()
    assert "::warning" in captured.err
    assert "No GitHub credential" in captured.err


def test_run_action_comment_disabled_and_publish_card_enabled(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")
    env, output_path, summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        overrides={
            "INPUT_COMMENT_ON_PR": "false",
            "INPUT_PUBLISH_CARD": "true",
            "INPUT_MIN_SCORE": "0",
        },
    )

    def responder(record: dict[str, Any]) -> Any:
        method = record["method"]
        url = record["url"]
        if method == "POST" and url == BRIEFS_URL:
            return 201, _brief_response()
        raise AssertionError(f"Unexpected request: {method} {url}")

    gateway = FakeGateway(responder)
    monkeypatch.setattr(bg, "_open_request", gateway)

    assert bg.run_action(env) == 0
    outputs = _read_outputs(output_path)
    assert outputs["score"] == "10.0"
    assert outputs["verdict"] == "READY_FOR_AGENT"
    assert outputs["badge_url"] == f"{SERVICE_URL}/badge/abc123yz7890.svg"
    assert outputs["card_url"] == f"{SERVICE_URL}/b/abc123yz7890"
    summary = summary_path.read_text(encoding="utf-8")
    assert outputs["badge_url"] in summary
    assert outputs["card_url"] in summary
    assert SERVICE_URL in summary

    assert [r["method"] for r in gateway.requests] == ["POST"]
    publish = gateway.requests[0]
    assert publish["url"] == BRIEFS_URL
    assert "authorization" not in publish["headers"]
    assert "test-credential" not in json.dumps(publish)
    body = publish["body"]
    assert set(body) == {"title", "text", "listed"}
    assert "mode" not in body
    assert body["title"] == bg.derive_title(ready["text"])
    assert body["text"] == bg.redact_secrets(ready["text"])
    assert body["listed"] is False


def test_run_action_publish_and_comment_redact_secrets(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    service_samples: Any,
) -> None:
    secret = _sample(service_samples, "secret-laden")
    env, output_path, summary_path = _env(
        tmp_path,
        spec_text=secret["text"],
        overrides={
            "INPUT_COMMENT_ON_PR": "true",
            "INPUT_PUBLISH_CARD": "true",
            "INPUT_MIN_SCORE": "0",
        },
    )

    def responder(record: dict[str, Any]) -> Any:
        method = record["method"]
        url = record["url"]
        if method == "POST" and url == BRIEFS_URL:
            return 201, _brief_response()
        return _comment_responder()(record)

    gateway = FakeGateway(responder)
    monkeypatch.setattr(bg, "_open_request", gateway)

    assert bg.run_action(env) == 0
    outputs = _read_outputs(output_path)
    assert outputs["verdict"] == "NEEDS_DETAIL"
    all_requests = json.dumps(gateway.requests)
    summary = summary_path.read_text(encoding="utf-8")
    for raw in SECRET_STRINGS:
        assert raw not in all_requests
        assert raw not in summary
    publish = next(r for r in gateway.requests if r["url"] == BRIEFS_URL)
    assert publish["body"]["text"] == bg.redact_secrets(secret["text"])
    assert "[REDACTED]" in publish["body"]["text"]
    comment_body = next(
        r for r in gateway.requests if r["method"] == "POST"
        and r["url"] == COMMENT_CREATE_URL
    )["body"]["body"]
    assert "NEEDS_DETAIL" in comment_body
    for raw in SECRET_STRINGS:
        assert raw not in comment_body


def test_run_action_publish_failure_warns_and_keeps_result(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: Any,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")
    env, output_path, summary_path = _env(
        tmp_path,
        spec_text=ready["text"],
        overrides={"INPUT_PUBLISH_CARD": "true", "INPUT_MIN_SCORE": "0"},
    )

    def responder(record: dict[str, Any]) -> Any:
        method = record["method"]
        url = record["url"]
        if method == "POST" and url == BRIEFS_URL:
            return 503, {"error": "unavailable", "message": "Try later"}
        raise AssertionError(f"Unexpected request: {method} {url}")

    gateway = FakeGateway(responder)
    monkeypatch.setattr(bg, "_open_request", gateway)
    assert bg.run_action(env) == 0
    outputs = _read_outputs(output_path)
    assert outputs["score"] == "10.0"
    assert outputs["badge_url"] == ""
    assert outputs["card_url"] == ""
    assert SERVICE_URL in summary_path.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert "::warning" in captured.err
    assert "Could not publish brief card" in captured.err


def test_run_action_min_score_gate_fails_after_writing_reports(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: Any,
    service_samples: Any,
) -> None:
    sample = next(
        item
        for item in service_samples.SAMPLES
        if bg.evaluate_brief(item["text"])["verdict"] == "NEEDS_DETAIL"
    )
    expected = bg.evaluate_brief(sample["text"])
    env, output_path, summary_path = _env(
        tmp_path,
        spec_text=sample["text"],
        overrides={
            "INPUT_COMMENT_ON_PR": "true",
            "INPUT_MIN_SCORE": "9.9",
            "INPUT_FAIL_ON_HIGH_AMBIGUITY": "false",
        },
    )
    gateway = FakeGateway(_comment_responder())
    monkeypatch.setattr(bg, "_open_request", gateway)

    assert bg.run_action(env) == 1
    outputs = _read_outputs(output_path)
    assert outputs["score"] == f"{expected['score']:.1f}"
    assert outputs["verdict"] == "NEEDS_DETAIL"
    assert f"{expected['score']:.1f}/10" in summary_path.read_text(encoding="utf-8")
    assert any(r["method"] == "POST" for r in gateway.requests)
    captured = capsys.readouterr()
    assert "::error" in captured.err
    assert "below min-score 9.9" in captured.err


def test_run_action_threshold_equality_passes(
    bg: Any, tmp_path: Path, service_samples: Any
) -> None:
    sample = next(
        item
        for item in service_samples.SAMPLES
        if bg.evaluate_brief(item["text"])["verdict"] == "NEEDS_DETAIL"
    )
    score_text = f"{bg.evaluate_brief(sample['text'])['score']:.1f}"
    env, output_path, _summary_path = _env(
        tmp_path,
        spec_text=sample["text"],
        overrides={
            "INPUT_MIN_SCORE": score_text,
            "INPUT_FAIL_ON_HIGH_AMBIGUITY": "false",
        },
    )
    assert bg.run_action(env) == 0
    outputs = _read_outputs(output_path)
    assert outputs["score"] == score_text
    assert outputs["verdict"] == "NEEDS_DETAIL"


def test_run_action_fail_on_high_ambiguity_flag(
    bg: Any,
    tmp_path: Path,
    capsys: Any,
    service_samples: Any,
) -> None:
    vague = _sample(service_samples, "vague-one-liner")
    expected = bg.evaluate_brief(vague["text"])
    assert expected["verdict"] == "HIGH_AMBIGUITY"

    env_fail, output_fail, summary_fail = _env(
        tmp_path / "fail",
        spec_text=vague["text"],
        overrides={
            "INPUT_MIN_SCORE": "0",
            "INPUT_FAIL_ON_HIGH_AMBIGUITY": "true",
        },
    )
    assert bg.run_action(env_fail) == 1
    outputs_fail = _read_outputs(output_fail)
    assert outputs_fail["verdict"] == "HIGH_AMBIGUITY"
    assert outputs_fail["score"] == f"{expected['score']:.1f}"
    assert "HIGH_AMBIGUITY" in summary_fail.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    assert "::error" in captured.err
    assert "verdict is HIGH_AMBIGUITY" in captured.err

    env_pass, output_pass, _summary_pass = _env(
        tmp_path / "pass",
        spec_text=vague["text"],
        overrides={
            "INPUT_MIN_SCORE": "0",
            "INPUT_FAIL_ON_HIGH_AMBIGUITY": "false",
        },
    )
    assert bg.run_action(env_pass) == 0
    outputs_pass = _read_outputs(output_pass)
    assert outputs_pass["verdict"] == "HIGH_AMBIGUITY"
    assert outputs_pass["score"] == f"{expected['score']:.1f}"


def test_run_action_invalid_spec_file_and_invalid_event(
    bg: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: Any,
    service_samples: Any,
) -> None:
    ready = _sample(service_samples, "ready-api")
    env_missing, output_missing, _summary_missing = _env(
        tmp_path / "missing",
        spec_text=ready["text"],
        overrides={"INPUT_FILE": str(tmp_path / "missing" / "absent.md")},
    )
    assert bg.run_action(env_missing) == 1
    assert not output_missing.exists()
    captured = capsys.readouterr()
    assert "::error" in captured.err
    assert "Could not read brief file" in captured.err

    def fail_if_called(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network call should not happen")

    monkeypatch.setattr(bg, "_open_request", fail_if_called)
    env_event, output_event, _summary_event = _env(
        tmp_path / "invalid-event",
        spec_text=ready["text"],
        event={"ref": "refs/heads/main"},
        overrides={"INPUT_COMMENT_ON_PR": "true", "INPUT_MIN_SCORE": "0"},
    )
    assert bg.run_action(env_event) == 0
    assert _read_outputs(output_event)["verdict"] == "READY_FOR_AGENT"
    captured = capsys.readouterr()
    assert "::warning" in captured.err
    assert "Could not update PR comment" in captured.err
    assert "pull request number" in captured.err
