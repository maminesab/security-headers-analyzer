"""The deployment files fit the application (no Docker needed; test_docker.py runs them)."""

import re
import subprocess
import sys
from pathlib import Path

import yaml

from security_headers_analyzer import __version__
from security_headers_analyzer.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
KNOWN = {f"SHA_{name.upper()}" for name in Settings.model_fields}


class Loader(yaml.SafeLoader):
    """Knows Compose's own !reset tag."""


Loader.add_constructor("!reset", lambda loader, node: [])


def compose(name):
    return yaml.load((ROOT / name).read_text("utf-8"), Loader)  # noqa: S506  (a SafeLoader)


def test_containers_only_get_settings_that_exist():
    for name in ("compose.yaml", "compose.tls.yaml"):
        for service in ("migrate", "web", "worker"):
            settings = compose(name)["services"].get(service, {}).get("environment", {})
            assert {re.sub("_FILE$", "", key) for key in settings} <= KNOWN, (name, service)


def test_env_example_and_compose_name_the_same_variables():
    text = "".join((ROOT / f).read_text("utf-8") for f in ("compose.yaml", "compose.tls.yaml"))
    used = set(re.findall(r"\$\{(SHA_\w+)", text))
    documented = set(re.findall(r"^#?(SHA_\w+)=", (ROOT / ".env.example").read_text("utf-8"), re.M))
    assert documented <= used, f"has no effect: {documented - used}"
    guide = (ROOT / "docs" / "DEPLOYMENT.md").read_text("utf-8")
    missing = {v for v in used - documented if v not in guide}
    assert not missing, f"not documented: {missing}"


def test_env_example_has_no_secret_and_secrets_stay_out_of_git_and_the_image():
    assert "PASSWORD" not in (ROOT / ".env.example").read_text("utf-8")
    ignored = (ROOT / ".gitignore").read_text("utf-8").split()
    assert {".env", "secrets/"} <= set(ignored)
    assert (ROOT / ".dockerignore").read_text("utf-8").splitlines()[1] == "*"  # allow-list


def test_scripts_for_containers_have_unix_line_endings():
    for path in [*(ROOT / "deploy").glob("*.sh"), ROOT / "Dockerfile"]:
        assert b"\r" not in path.read_bytes(), path


def test_every_dependency_in_the_image_is_pinned_by_hash():
    for name in ("requirements.lock", "build-requirements.lock"):
        blocks = re.split(r"\n(?=[a-z])", (ROOT / name).read_text("utf-8"))
        assert all("--hash=sha256:" in b for b in blocks if "==" in b), name


def test_ci_actions_are_pinned_to_commits():
    files = [*(ROOT / ".github/workflows").glob("*.yml"), ROOT / "examples/github-scan.yml"]
    used = [a for f in files for a in re.findall(r"uses:\s*(?!\./)(\S+)", f.read_text("utf-8"))]
    assert used and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action) for action in used), used


def test_release_notes_come_from_the_changelog_of_the_tagged_version():
    script = [sys.executable, str(ROOT / "scripts" / "release_notes.py")]
    good = subprocess.run([*script, f"v{__version__}"], capture_output=True, text=True, check=False)
    assert good.returncode == 0 and "### Added" in good.stdout and "\n## " not in good.stdout
    wrong = subprocess.run([*script, "v99.0.0"], capture_output=True, text=True, check=False)
    assert wrong.returncode != 0 and "does not match" in wrong.stderr
