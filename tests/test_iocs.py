from intel2sigma.extract.iocs import extract_iocs
from intel2sigma.ingest.normalize import chunk, refang
from intel2sigma.models import IOCType, Verdict


def by_type(iocs, kind):
    return {i.value for i in iocs if i.type == kind}


def test_refang():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("1.2.3[.]4 and a(.)b[dot]c") == "1.2.3.4 and a.b.c"


def test_extracts_and_filters():
    text = (
        "C2 at evil-c2[.]net and 45.77.10.9, internal host 192.168.1.5, DNS 8.8.8.8. "
        "Dropped payload.zip and C:\\Temp\\run.exe via cmd.exe. Version 10.0.19041.1. "
        "See https://www.microsoft.com/security/blog for details. "
        "Stage two: hxxp://evil-c2[.]net/gate.php "
        "SHA256 3f1a9c0d5e7b2a4486d0c1e9f7a3b5d2c4e6f8a0b1c3d5e7f9a1b3c5d7e9f0a2 "
        "MD5 9e107d9d372bb6826bd81d3542a419d6 contact admin@corp.example"
    )
    iocs = extract_iocs(text)
    assert by_type(iocs, IOCType.IPV4) == {"45.77.10.9"}
    assert by_type(iocs, IOCType.DOMAIN) == {"evil-c2.net", "www.microsoft.com"}
    assert "http://evil-c2.net/gate.php" in by_type(iocs, IOCType.URL)
    assert len(by_type(iocs, IOCType.SHA256)) == 1
    assert len(by_type(iocs, IOCType.MD5)) == 1
    assert not by_type(iocs, IOCType.SHA1)

    c2 = next(i for i in iocs if i.value == "evil-c2.net")
    assert c2.defanged and c2.verdict == Verdict.UNKNOWN
    ms = next(i for i in iocs if i.value == "www.microsoft.com")
    assert ms.verdict == Verdict.BENIGN


def test_publisher_domain_is_benign():
    iocs = extract_iocs("Read more at https://blog.vendor.io/post", "https://blog.vendor.io/x")
    assert all(i.verdict == Verdict.BENIGN for i in iocs)


def test_chunking_keeps_everything():
    text = "\n\n".join(f"paragraph {n} " + "x" * 300 for n in range(40))
    parts = chunk(text, 2000)
    assert len(parts) > 1 and all(len(p) <= 2000 for p in parts)
    assert "\n\n".join(parts) == text


def test_technology_names_are_not_domains():
    text = ("A flaw in Microsoft's ASP.NET framework and VB.NET code, served with Node.js. "
            "Real C2: update-check.net and evil[.]io")
    assert by_type(extract_iocs(text), IOCType.DOMAIN) == {"update-check.net", "evil.io"}
