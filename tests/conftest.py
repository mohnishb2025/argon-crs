import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _node_ready() -> bool:
    return shutil.which("node") is not None and (REPO_ROOT / "tools" / "reach" / "node_modules").is_dir()


def _docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def pytest_collection_modifyitems(config, items):
    node_ok = _node_ready()
    docker_ok = None
    for item in items:
        if "node" in item.keywords and not node_ok:
            item.add_marker(pytest.mark.skip(reason="tools/reach/node_modules missing; run npm install there"))
        if "docker" in item.keywords:
            if docker_ok is None:
                docker_ok = _docker_ready()
            if not docker_ok:
                item.add_marker(pytest.mark.skip(reason="Docker daemon not available"))


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT
