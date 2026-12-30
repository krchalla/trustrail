import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trustrail import demo, generate, store  # noqa: E402


@pytest.fixture(scope="session")
def env(tmp_path_factory):
    root = tmp_path_factory.mktemp("trustrail")
    db, data = str(root / "template.db"), str(root / "data")
    demo.init_demo(db, data, seed=42)
    return {"db": db, "data": data, "ds": generate.generate(42), "root": root}


@pytest.fixture()
def conn(env, tmp_path):
    path = tmp_path / "work.db"
    shutil.copy(env["db"], path)
    c = store.connect(str(path))
    yield c
    c.close()


@pytest.fixture()
def scenario(env):
    return {s.key: s for s in env["ds"].scenarios}
