from __future__ import annotations

from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10, installed by the test extra.
    import tomli as tomllib


ROOT = Path(__file__).parents[1]


def test_packaging_uses_pep639_and_includes_license_file() -> None:
    with (ROOT / "pyproject.toml").open("rb") as pyproject_file:
        config = tomllib.load(pyproject_file)

    build_requires = config["build-system"]["requires"]
    project = config["project"]

    assert any(requirement.startswith("setuptools>=77") for requirement in build_requires)
    assert project["license"] == "LicenseRef-Proprietary"
    assert project["license-files"] == ["LICENSE"]
    assert project["requires-python"] == ">=3.10"
    assert (ROOT / "LICENSE").is_file()


def test_qt_dependency_does_not_automatically_move_past_windows_10_support() -> None:
    # Qt documents 6.12 as the last version supporting Windows 10.
    # This ceiling is not evidence that Nubl has been tested on Windows 10.
    with (ROOT / "pyproject.toml").open("rb") as pyproject_file:
        config = tomllib.load(pyproject_file)
    assert "PySide6>=6.6,<6.13" in config["project"]["dependencies"]
