from lockvet.version import compare_versions


def test_numeric_segments_compare_as_numbers():
    assert compare_versions("1.2.3", "1.2.10") == -1
    assert compare_versions("1.10.0", "1.9.9") == 1
    assert compare_versions("2.0", "10.0") == -1


def test_padding_and_prefixes():
    assert compare_versions("1.0", "1.0.0") == 0
    assert compare_versions("v1.2.3", "1.2.3") == 0
    assert compare_versions("v0.3.6", "0.3.7") == -1


def test_prerelease_sorts_before_release():
    assert compare_versions("1.0.0-rc1", "1.0.0") == -1
    assert compare_versions("1.0.0-rc1", "1.0.0-rc2") == -1
    assert compare_versions("1.0.0-beta1", "1.0.0-rc1") == -1
    assert compare_versions("1.0rc1", "1.0") == -1
    assert compare_versions("1.0b2", "1.0b10") == -1


def test_build_metadata_is_ignored():
    assert compare_versions("1.2.3+build5", "1.2.3") == 0
