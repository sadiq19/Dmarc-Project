import pytest

from dmarc_scanner.domain import normalize_domain


@pytest.mark.parametrize("domain", ["", "localhost", "bad_domain.com", "-bad.example", "example..com"])
def test_invalid_domains_are_rejected(domain):
    with pytest.raises(ValueError):
        normalize_domain(domain)


def test_domain_is_normalized():
    assert normalize_domain(" Example.COM. ") == "example.com"
