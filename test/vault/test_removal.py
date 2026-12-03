"""The refusals that would hurt if wrong, the filesystem root, its direct
children and the user's home, are tested through check_removable alone,
which deletes nothing. Deletion itself is tested under tmp_path."""

from pathlib import Path

import pytest

from vault.removal import check_removable, remove_file, remove_tree


@pytest.fixture
def boundary(tmp_path: Path) -> Path:
    inside = tmp_path / "inside"
    (inside / "deep" / "deeper").mkdir(parents=True)
    (inside / "deep" / "deeper" / "file.txt").write_text("x")
    (inside / "file.txt").write_text("y")
    return inside


def test_a_tree_below_the_boundary_is_removed(boundary: Path) -> None:
    remove_tree(boundary / "deep", boundary)
    assert sorted(boundary.iterdir()) == [boundary / "file.txt"]


def test_a_file_below_the_boundary_is_removed(boundary: Path) -> None:
    remove_file(boundary / "deep" / "deeper" / "file.txt", boundary)
    assert list((boundary / "deep" / "deeper").iterdir()) == []
    remove_file(boundary / "file.txt", boundary)
    assert sorted(boundary.iterdir()) == [boundary / "deep"]


def test_the_boundary_itself_is_refused(boundary: Path) -> None:
    with pytest.raises(RuntimeError, match="not below"):
        remove_tree(boundary, boundary)
    assert (boundary / "file.txt").is_file()


def test_a_path_outside_the_boundary_is_refused(
    tmp_path: Path, boundary: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("z")
    with pytest.raises(RuntimeError, match="not below"):
        remove_tree(outside, boundary)
    with pytest.raises(RuntimeError, match="not below"):
        remove_file(outside / "file.txt", boundary)
    with pytest.raises(RuntimeError, match="not below"):
        remove_tree(boundary / "deep" / ".." / ".." / "outside", boundary)
    assert (outside / "file.txt").is_file()


def test_a_symbolic_link_out_of_the_boundary_is_refused(
    tmp_path: Path, boundary: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file.txt").write_text("z")
    (boundary / "link").symlink_to(outside)
    with pytest.raises(RuntimeError, match="not below"):
        remove_tree(boundary / "link", boundary)
    with pytest.raises(RuntimeError, match="not below"):
        remove_file(boundary / "link" / "file.txt", boundary)
    assert (outside / "file.txt").is_file()


def test_a_missing_path_is_an_error(boundary: Path) -> None:
    with pytest.raises(FileNotFoundError):
        remove_tree(boundary / "nothing", boundary)
    with pytest.raises(FileNotFoundError):
        remove_file(boundary / "file.txt", boundary / "nothing")


def test_check_returns_the_resolved_path(boundary: Path) -> None:
    link = boundary / "link"
    link.symlink_to(boundary / "deep")
    assert check_removable(link, boundary) == (boundary / "deep").resolve()
    assert (
        check_removable(boundary / "deep" / ".." / "file.txt", boundary.parent)
        == (boundary / "file.txt").resolve()
    )


@pytest.mark.parametrize("path", [Path("/"), Path("/usr")])
def test_the_root_and_its_direct_children_are_refused(path: Path) -> None:
    with pytest.raises(RuntimeError, match="top-level"):
        check_removable(path, Path("/"))


def test_the_user_home_is_refused() -> None:
    with pytest.raises(RuntimeError, match="top-level|the user's home"):
        check_removable(Path.home(), Path("/"))
