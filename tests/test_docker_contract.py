"""
PatchRadar — Docker persistence contract (G5)

docker-compose mounted the named volume at /root/.patchradar, but the image
runs as the unprivileged `patchradar` user, so the app wrote to
/home/patchradar/.patchradar instead. The volume stayed empty and the whole
watchlist plus CVE history was lost on every container recreation — silently,
because the database was still created inside the container's own filesystem.

These are static contract tests: they pin the three places that have to agree
(Dockerfile VOLUME, compose mount target, and the DB_PATH the app derives from
the container user's home) without needing a Docker daemon.
"""
import re
from pathlib import Path

import yaml

# DEFAULT_DB_PATH, not DB_PATH: the suite redirects the live value at a
# temporary directory, and this contract is about the production location.
from patchradar.db.database import DEFAULT_DB_PATH

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
COMPOSE = REPO_ROOT / "docker-compose.yml"

DATA_DIR_NAME = ".patchradar"


def container_user() -> str:
    """The user the image finally runs as."""
    users = re.findall(r"^\s*USER\s+(\S+)", DOCKERFILE.read_text(encoding="utf-8"), re.MULTILINE)
    assert users, "Dockerfile declares no USER — the image would run as root"
    return users[-1]


def dockerfile_volumes() -> list[str]:
    """Paths declared by the Dockerfile VOLUME instruction."""
    content = DOCKERFILE.read_text(encoding="utf-8")
    match = re.search(r"^\s*VOLUME\s+(.+)$", content, re.MULTILINE)
    assert match, "Dockerfile declares no VOLUME"
    return re.findall(r'"([^"]+)"', match.group(1)) or [match.group(1).strip()]


def compose_mount_targets(service: str = "patchradar") -> list[str]:
    """Container-side targets of the compose volume mounts."""
    content = COMPOSE.read_text(encoding="utf-8")
    # entries look like `- <source>:<target>` under a `volumes:` key
    targets = re.findall(r"^\s*-\s+[\w./-]+:(/\S+)\s*$", content, re.MULTILINE)
    assert targets, "no volume mount found in docker-compose.yml"
    return targets


# ─── the three declarations must agree ───────────────────────────────────────

def test_compose_mounts_where_the_dockerfile_declares_the_volume():
    volumes = dockerfile_volumes()
    targets = compose_mount_targets()
    assert set(targets) <= set(volumes), (
        f"compose mounts {targets} but the image declares its data volume at "
        f"{volumes} — the mount would be a separate, unused directory"
    )


def test_volume_lives_in_the_container_users_home():
    """DB_PATH is Path.home()/'.patchradar', so the volume must match that."""
    user = container_user()
    expected = f"/home/{user}/{DATA_DIR_NAME}"
    assert expected in dockerfile_volumes(), (
        f"image runs as {user!r} (home /home/{user}) but declares its volume "
        f"elsewhere; the app writes to {expected}"
    )


def test_compose_does_not_mount_under_root_home():
    """Regression guard for the exact defect: a /root path with a non-root USER."""
    targets = compose_mount_targets()
    user = container_user()
    if user != "root":
        offending = [t for t in targets if t.startswith("/root/")]
        assert not offending, (
            f"compose mounts {offending} while the image runs as {user!r}; "
            "data written by the app would never reach the volume"
        )


def test_data_dir_name_matches_the_application():
    """If DB_PATH's directory is ever renamed, the Docker mounts must follow."""
    assert DEFAULT_DB_PATH.parent.name == DATA_DIR_NAME
    for volume in dockerfile_volumes():
        assert volume.endswith(f"/{DATA_DIR_NAME}"), (
            f"volume {volume!r} does not end in /{DATA_DIR_NAME}, "
            f"but the app stores its database in {DEFAULT_DB_PATH.parent}"
        )


def test_compose_declares_a_named_volume_for_persistence():
    content = COMPOSE.read_text(encoding="utf-8")
    assert re.search(r"^volumes:", content, re.MULTILINE), (
        "no top-level volumes: block — data would not survive `docker compose down`"
    )


# ─── who can reach the published port ────────────────────────────────────────

def test_compose_does_not_publish_an_unauthenticated_api_on_every_interface():
    """`"8000:8000"` publishes on every interface of the host, the container
    listens on 0.0.0.0, and without PATCHRADAR_API_KEY the scan and watchlist
    writes are open to anyone on the network. Expected: a loopback bind, or the
    key required in the environment."""
    import yaml

    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    service = compose["services"]["patchradar"]
    ports = [str(p) for p in service.get("ports", [])]
    env = service.get("environment") or {}
    env_text = str(env) + str(service.get("env_file", ""))
    loopback_only = all(p.startswith("127.0.0.1:") for p in ports)
    assert loopback_only or "PATCHRADAR_API_KEY" in env_text


# ─── building the image from the source being tested ─────────────────────────


BUILD_CHECK = REPO_ROOT / ".github" / "workflows" / "docker-build-check.yml"
PUBLISH_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "docker.yml"
SMOKE = REPO_ROOT / "tests" / "docker" / "smoke.py"


def test_the_dockerfile_can_build_from_the_working_tree():
    """Otherwise a build check only ever checks a release that already shipped.

    The Dockerfile installed `patchradar==${PATCHRADAR_VERSION}` from PyPI and
    nothing else, with 2026.8.33 as the default — an August release, against a
    package at 2026.9.6. An image built from that says nothing about the code
    about to be published, which is the one question a pre-publish check exists
    to answer.
    """
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert "PATCHRADAR_SOURCE" in dockerfile
    assert "local)" in dockerfile and "pypi)" in dockerfile


def test_a_plain_build_uses_the_working_tree():
    """The safe default: `docker build .` tests what is in front of you."""
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert re.search(r"ARG\s+PATCHRADAR_SOURCE=local", dockerfile)


def test_publishing_names_its_source_rather_than_inheriting_it():
    """docker.yml pushes to Docker Hub including :latest. It must not depend on a
    default that something else can change — even now that it names the same branch
    the default happens to be, because what the default is is not its business.

    It used to name `pypi`, which meant the image installed the version publish.yml
    was still uploading. That race was lost by a fixed sleep, then narrowed by
    polling, then lost again by fifteen seconds on apkradar — the poll runs on the
    runner and the multi-platform build resolves the index again. Building from the
    tag's own source ends it.
    """
    published = PUBLISH_WORKFLOW.read_text(encoding="utf-8")

    assert "PATCHRADAR_SOURCE=local" in published
    assert "PATCHRADAR_SOURCE=pypi" not in published


def test_every_published_image_is_built_without_cache():
    """The Dockerfile runs `apt-get upgrade`, and a cached copy of that layer keeps
    Debian's patches out of the image. docker.yml read the layer cache of earlier
    builds (`cache-from: type=gha`). mailradar's workflow did the same, and its
    release image of 2026-12-07 shipped openssl 3.5.9-1~deb13u1 three days after
    DSA-6682-1 had published 3.5.10-1~deb13u1 (maksimtech/mailradar#218).
    """
    doc = yaml.safe_load(PUBLISH_WORKFLOW.read_text(encoding="utf-8"))
    steps = [step for job in doc["jobs"].values() for step in job.get("steps", [])]
    pushes = [
        step for step in steps
        if str(step.get("uses", "")).startswith("docker/build-push-action@")
        and step.get("with", {}).get("push") is True
    ]
    assert pushes, "no step pushes an image"
    for step in pushes:
        with_ = step["with"]
        assert with_.get("no-cache") is True, step.get("name")
        assert "cache-from" not in with_, step.get("name")
        assert with_.get("pull") is True, step.get("name")


def test_no_dependency_is_ever_built_from_source():
    """A guarantee that moving the release off the index would otherwise have lost.

    The `pypi` branch always passed `--only-binary :all:`, so nothing was ever
    compiled while building this image. The release now takes the `local` branch, and
    the image is built for linux/amd64 and linux/arm64: a dependency with no aarch64
    wheel would be compiled under QEMU emulation, which for a release means tens of
    minutes or an out-of-memory, and it would arrive as a surprise the first time
    some dependency drops a wheel.

    So the local branch builds this package's own wheel — it has to, it is a source
    tree — and then installs that wheel under the same restriction, which leaves the
    dependencies subject to it.
    """
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    installs = [line for line in dockerfile.splitlines() if "pip install" in line]
    assert installs, "nothing installs anything"
    for line in installs:
        if "/app/" in line or "patchradar==" in line:
            assert "--only-binary :all:" in line, line

    assert "pip wheel --no-deps" in dockerfile, (
        "the local branch has a source tree to build before it can install a wheel"
    )


def test_a_pypi_build_has_to_say_which_version():
    """The stale default is the trap: `ARG PATCHRADAR_VERSION=2026.8.33` meant a
    build with no arguments published August's code under today's tag."""
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    assert not re.search(r"ARG\s+PATCHRADAR_VERSION=\S", dockerfile), (
        "a default version here republishes an old release by accident"
    )


def test_the_build_check_builds_without_pushing():
    """The whole point: docker.yml cannot serve as a pre-publish check because
    running it publishes."""
    workflow = BUILD_CHECK.read_text(encoding="utf-8")

    assert "push: false" in workflow
    assert "PATCHRADAR_SOURCE=local" in workflow


def test_the_build_check_runs_the_smoke_test():
    workflow = BUILD_CHECK.read_text(encoding="utf-8")

    assert "tests/docker/smoke.py" in workflow
    assert SMOKE.is_file()


def test_the_smoke_test_checks_what_only_the_container_can_break():
    """A non-root user and a database under its home. The image creates
    /home/patchradar/.patchradar and chowns it; if that ever stops being true the
    application starts and then cannot write, which no unit test would catch."""
    smoke = SMOKE.read_text(encoding="utf-8")

    assert "init_db" in smoke or "patchradar.db" in smoke
    assert "version" in smoke


# --- The image installs uv.lock ----------------------------------------------
# uv is in the build for one command, `uv export`, and comes from its own image,
# pinned to a release and its digest; Renovate moves both, after the 14 days.
UV_MOUNT = re.compile(
    r"--mount=from=ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64},source=/uv,target=(\S+)"
)


def _dockerfile_runs() -> list[str]:
    """Every RUN of the Dockerfile as one string, continuation lines joined."""
    joined: list[str] = []
    current: list[str] | None = None
    for raw in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if current is None:
            if not line.startswith("RUN "):
                continue
            current = [line[len("RUN "):].rstrip("\\").strip()]
        else:
            current.append(line.rstrip("\\").strip())
        if not line.endswith("\\"):
            joined.append(" ".join(current))
            current = None
    return joined


def _install_run() -> str:
    """The RUN that installs patchradar and what it depends on."""
    (run,) = [run for run in _dockerfile_runs() if "pip install" in run and "/app/" in run]
    return run


def test_the_dependencies_are_the_lock_s_with_their_hashes():
    """The image took whatever the ranges in pyproject.toml allowed on the day it was
    built, not what uv.lock holds under the 14-day rule. The image published for
    2026.50, measured on 2026-12-08, had 13 of its 24 dependencies at another version
    than uv.lock, among them starlette 1.10.0 for 1.7.0 and uvicorn 0.56.0 for 0.54.0.
    Now the dependencies are uv.lock's, exported at build time with their hashes, and
    pip refuses anything else; patchradar itself goes in without its dependencies, and
    `pip check` says the two agree. The same change as maksimtech/apkradar#178."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    copies = [line for line in text.splitlines() if line.startswith("COPY ") and "/app/" in line]
    assert any("uv.lock" in line.split() for line in copies), copies

    run = _install_run()
    export = re.search(r"uv export ([^&]*)", run)
    assert export, "nothing exports uv.lock"
    for flag in ("--frozen", "--no-dev", "--no-emit-project"):
        assert flag in export.group(1), flag
    requirements = re.search(r"-o (\S+)", export.group(1))
    assert requirements, "the export goes to no file"

    installs = re.findall(r"pip install ([^;&|]*)", run)
    from_lock = [i for i in installs if f"-r {requirements.group(1)}" in i]
    assert len(from_lock) == 1, installs
    assert "--require-hashes" in from_lock[0] and "--only-binary :all:" in from_lock[0]
    assert run.index(from_lock[0]) > export.start(), "installed before it is exported"
    for install in installs:
        if install is not from_lock[0]:
            assert "--no-deps" in install, f"pip resolves patchradar's dependencies again: {install}"
    assert re.search(r"\bpip check\b", run), "nothing checks that the lock satisfies patchradar"


def test_uv_comes_pinned_and_does_not_stay():
    """A bind mount from uv's image, pinned to a release and its digest: the binary
    runs during that one RUN and is not in any layer. A `COPY --from` or a
    `pip install uv` would leave it in the image for the scanners and for nobody."""
    run = _install_run()
    assert UV_MOUNT.search(run), "uv is not mounted from a pinned image"
    assert run.startswith("--mount="), "the mount belongs to the RUN that exports"
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert not re.search(r"COPY\s+--from=\S*uv", text)
    assert not re.search(r"pip install[^\n]*\buv\b", text)
