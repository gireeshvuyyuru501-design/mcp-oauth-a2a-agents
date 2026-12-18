import logging
import sys
import warnings
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
warnings.filterwarnings("ignore")
for noisy in ("httpx", "httpx2", "a2a", "mcp", "uvicorn"):
    logging.getLogger(noisy).setLevel(logging.ERROR)


@pytest.fixture(scope="module")
def mesh(tmp_path_factory):
    from agentmesh.stack import running_mesh

    with running_mesh(tmp_path_factory.mktemp("audit")) as running:
        yield running
