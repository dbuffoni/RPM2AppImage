import pytest

from rpm2appimage.rpmver import EVR, rpmvercmp


@pytest.mark.parametrize("a,b,exp", [
    ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0", "1.0", 1),
    ("6.12.6.2258", "6.9.2.1563", 1), ("6.10.1.1661", "6.9.2.1563", 1),
    ("6.11.12.1953", "6.11.6.1833", 1), ("1.0~rc1", "1.0", -1), ("1.0^git1", "1.0", 1),
    ("1.0^git1", "1.0.1", -1), ("1.0a", "1.0", 1), ("1.01", "1.1", 0), ("1.0", "1.0.0", -1),
    ("a", "1", -1), ("1.0~rc1", "1.0~rc2", -1), ("10", "9", 1),
])
def test_rpmvercmp(a, b, exp):
    assert rpmvercmp(a, b) == exp
    assert rpmvercmp(b, a) == -exp


def test_evr_epoch_wins():
    assert EVR(1, "1.0", "1") > EVR(0, "99", "1")
    assert max([EVR(0, "6.9.2.1563", "1"), EVR(0, "6.12.6.2258", "1"), EVR(0, "6.10.1.1661", "1")]).version == "6.12.6.2258"
