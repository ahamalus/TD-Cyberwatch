"""Phase 10: deployment scripts. Every script parses; update.sh is exercised end to end against a throwaway origin and
checkout with a stub ``docker`` (update, nothing to do, rollback and return, refusal to roll back across a migration,
refusal with local edits, stop when the backup fails)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = sorted((ROOT / "deploy" / "scripts").glob("*.sh"))
UPDATE = ROOT / "deploy" / "scripts" / "update.sh"


def test_every_deploy_script_parses():
    assert SCRIPTS
    for script in SCRIPTS:
        r = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert r.returncode == 0, f"{script.name}: {r.stderr}"


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def server(tmp_path, monkeypatch):
    for k, v in (("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@example.com"), ("GIT_COMMITTER_NAME", "t"),
                 ("GIT_COMMITTER_EMAIL", "t@example.com")):
        monkeypatch.setenv(k, v)  # identity for the throwaway repositories, this test only
    env = dict(os.environ)
    origin, work, app = tmp_path / "origin.git", tmp_path / "dev", tmp_path / "app"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True, capture_output=True)
    (work / "backend" / "alembic" / "versions").mkdir(parents=True)
    (work / "backend" / "alembic" / "versions" / "0001_initial.py").write_text("revision = '0001'\n")
    (work / "docker-compose.yml").write_text("services: {}\n")
    _git(work, "checkout", "-q", "-b", "main")
    _git(work, "add", "-A")
    _git(work, "commit", "-q", "-m", "initial")
    _git(work, "push", "-q", "origin", "main")
    subprocess.run(["git", "clone", "-q", str(origin), str(app)], check=True, capture_output=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "docker.log"
    (bin_dir / "docker").write_text(f'#!/usr/bin/env bash\necho "CW_GIT_COMMIT=$CW_GIT_COMMIT $*" >> {log}\n')
    (bin_dir / "docker").chmod(0o755)
    backups = tmp_path / "backups.log"
    (bin_dir / "fake-backup").write_text(f"#!/usr/bin/env bash\necho backup >> {backups}\n")
    (bin_dir / "fake-backup").chmod(0o755)
    run_env = {**env, "PATH": f"{bin_dir}:{env['PATH']}", "APP_DIR": str(app), "RUN_AS": "", "CW_UPDATE_NO_ROOT": "1",
               "HEALTHCHECK": "true", "BACKUP": str(bin_dir / "fake-backup"),
               "COMPOSE_OVERRIDE": "docker compose -f docker-compose.yml"}

    def run(*args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(UPDATE), *args], env={**run_env, **extra}, capture_output=True, text=True)

    def push(msg: str, files: dict[str, str]) -> str:
        for rel, content in files.items():
            (work / rel).write_text(content)
        _git(work, "add", "-A")
        _git(work, "commit", "-q", "-m", msg)
        _git(work, "push", "-q", "origin", "main")
        return _git(work, "rev-parse", "HEAD")

    return {"run": run, "push": push, "app": app, "log": log, "backups": backups}


def _history(app: Path) -> list[list[str]]:
    return [line.split("\t") for line in (app / ".deploy-history").read_text().splitlines()]


def test_update_rollback_and_return(server):
    s, app = server, server["app"]
    first = _git(app, "rev-parse", "HEAD")
    second = s["push"]("feature", {"feature.txt": "new\n"})

    r = s["run"]("--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "No database migrations in this update." in r.stdout and "feature" in r.stdout
    assert _git(app, "rev-parse", "HEAD") == second
    assert f"CW_GIT_COMMIT={second[:7]} compose -f docker-compose.yml up -d --build" in s["log"].read_text()
    assert s["backups"].read_text().count("backup") == 1, "backup before the update"
    assert _history(app)[-1][1:] == ["update", second, "main", first]

    r = s["run"]("--yes")
    assert r.returncode == 0 and "Already up to date" in r.stdout

    r = s["run"]("--rollback", "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _git(app, "rev-parse", "HEAD") == first and "Rolled back" in r.stdout
    assert _history(app)[-1][1:] == ["rollback", first, "main", second]
    assert s["run"]("--rollback", "--yes").returncode == 1, "nothing further to roll back"

    r = s["run"]("--yes")  # back to the branch
    assert r.returncode == 0, r.stdout + r.stderr
    assert _git(app, "rev-parse", "HEAD") == second and _git(app, "symbolic-ref", "--short", "HEAD") == "main"


def test_rollback_refused_across_a_migration(server):
    s, app = server, server["app"]
    s["push"]("schema", {"backend/alembic/versions/0002_more.py": "revision = '0002'\n"})
    r = s["run"]("--yes")
    assert r.returncode == 0 and "backend/alembic/versions/0002_more.py" in r.stdout
    before = _git(app, "rev-parse", "HEAD")
    r = s["run"]("--rollback", "--yes")
    assert r.returncode == 1 and "changed the database schema" in r.stderr and "restore.sh" in r.stderr
    assert _git(app, "rev-parse", "HEAD") == before


def test_update_refuses_local_edits_and_stops_when_the_backup_fails(server):
    s, app = server, server["app"]
    start = _git(app, "rev-parse", "HEAD")
    s["push"]("change", {"feature.txt": "x\n"})
    (app / "docker-compose.yml").write_text("edited on the server\n")
    r = s["run"]("--yes")
    assert r.returncode == 1 and "local changes" in r.stderr
    _git(app, "checkout", "--", "docker-compose.yml")
    r = s["run"]("--yes", BACKUP="false")
    assert r.returncode == 1 and "backup failed; nothing was changed" in r.stderr
    assert _git(app, "rev-parse", "HEAD") == start and not s["log"].exists()


# ---------------------------------------------------------------- health output for releases


def test_health_reports_release_schema_and_security_platform(monkeypatch):
    from app.cli import _security_platform_health
    from app.core.config import get_settings
    from app.db.session import platform_session
    from app.services.health import release_info, system_health

    monkeypatch.setattr(get_settings(), "git_commit", "d1610f7")
    monkeypatch.setattr(get_settings(), "wordfence_api_key", "")
    monkeypatch.setattr(get_settings(), "vuln_intel_enabled", True)
    with platform_session() as db:
        rel = release_info(db)
        assert rel["commit"] == "d1610f7" and rel["schema"] == rel["code_schema"] and rel["schema_current"]
        lines = {name: (ok, detail) for ok, name, detail in _security_platform_health(system_health(db))}
    assert lines["release"] == (True, f"commit d1610f7, database schema {rel['schema']}")
    assert lines["vuln refresh"][0] is None and "not run yet" in lines["vuln refresh"][1], "a warning, not a failure"
    assert lines["vulnerability data"][0] is None and "never as safe" in lines["vulnerability data"][1]
    assert lines["telegram"] == (None, "not configured (optional)")


def test_schema_behind_the_code_is_a_failure(monkeypatch):
    from app.cli import _security_platform_health
    from app.db.session import platform_session
    from app.services import health

    with platform_session() as db:
        h = health.system_health(db)
    h["release"] = {"commit": "abc", "schema": "0017", "code_schema": "0018", "schema_current": False}
    ok, _, detail = next(x for x in _security_platform_health(h) if x[1] == "release")
    assert ok is False and "run migrate" in detail


@pytest.mark.skipif(os.geteuid() != 0 or not Path("/usr/bin/sudo").exists(), reason="needs root and sudo")
def test_update_runs_as_root_on_a_checkout_owned_by_the_app_account(tmp_path, monkeypatch):
    """Production: root runs update.sh on /opt/cyberwatch owned by the `cyberwatch` account. git refuses to work in
    a repository owned by another user ("dubious ownership"), so every git call must run as that account."""
    import shutil
    import tempfile

    for k, v in (("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@example.com"), ("GIT_COMMITTER_NAME", "t"),
                 ("GIT_COMMITTER_EMAIL", "t@example.com")):
        monkeypatch.setenv(k, v)
    base = Path(tempfile.mkdtemp(prefix="cw-update-owner-"))
    try:
        base.chmod(0o755)
        origin, work, app, bin_dir = base / "origin.git", base / "dev", base / "app", base / "bin"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(origin)], check=True)
        subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True, capture_output=True)
        (work / "docker-compose.yml").write_text("services: {}\n")
        _git(work, "checkout", "-q", "-b", "main")
        _git(work, "add", "-A")
        _git(work, "commit", "-q", "-m", "initial")
        _git(work, "push", "-q", "origin", "main")
        subprocess.run(["git", "clone", "-q", str(origin), str(app)], check=True, capture_output=True)
        (work / "feature.txt").write_text("new\n")
        _git(work, "add", "-A")
        _git(work, "commit", "-q", "-m", "feature")
        _git(work, "push", "-q", "origin", "main")
        bin_dir.mkdir()
        (bin_dir / "docker").write_text("#!/usr/bin/env bash\nexit 0\n")
        (bin_dir / "docker").chmod(0o755)
        for p in (origin, app):  # the app checkout (and its origin) belong to another account, as in production
            subprocess.run(["chown", "-R", "nobody:nogroup", str(p)], check=True)
        subprocess.run(["chmod", "-R", "a+rX", str(base)], check=True)
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "APP_DIR": str(app), "RUN_AS": "nobody",
               "HEALTHCHECK": "true", "BACKUP": "true",
               # sudo resets PATH, so name the stand-in docker by its full path
               "COMPOSE_OVERRIDE": f"{bin_dir / 'docker'} compose -f docker-compose.yml"}
        r = subprocess.run(["bash", str(UPDATE), "--yes"], env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "not a git checkout" not in r.stderr and "Deployed" in r.stdout
        assert (app / "feature.txt").exists()
    finally:
        shutil.rmtree(base, ignore_errors=True)
