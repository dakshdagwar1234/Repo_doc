import pytest

from app.github import has_branch_in_url, parse_repo_url


def test_parse_repo_url_valid():
    assert parse_repo_url("https://github.com/pallets/click") == ("pallets", "click")


def test_parse_repo_url_trailing_slash_and_git():
    assert parse_repo_url("https://github.com/pallets/click/") == ("pallets", "click")
    assert parse_repo_url("https://github.com/pallets/click.git") == ("pallets", "click")


def test_parse_repo_url_branch_tree_urls():
    assert parse_repo_url("https://github.com/pallets/click/tree/main") == (
        "pallets",
        "click",
    )
    assert parse_repo_url("https://github.com/pallets/click/tree/feature/auth/src") == (
        "pallets",
        "click",
    )
    assert has_branch_in_url("https://github.com/pallets/click/tree/main") is True
    assert has_branch_in_url("https://github.com/pallets/click") is False


def test_parse_repo_url_invalid():
    invalid_urls = [
        "",
        "http://github.com/pallets/click",
        "https://gitlab.com/pallets/click",
        "https://evil.com/pallets/click",
        "https://github.com/pallets",
        "https://github.com/pallets/click/issues",
        "https://github.com/pallets/click/tree",
        "https://github.com/pallets/click?tab=readme",
        "not-a-url",
    ]
    for bad_url in invalid_urls:
        with pytest.raises(ValueError, match="Please enter a valid GitHub repo URL"):
            parse_repo_url(bad_url)
