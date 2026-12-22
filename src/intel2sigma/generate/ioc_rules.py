"""Stage 3a: template-based Sigma rules for atomic IOCs (no AI involved).

One rule per indicator type, with all values of that type in a single list.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from ..config import Config
from ..models import IOC, Document, IOCType, Verdict
from ..rulefmt import short_title


def build_ioc_rules(iocs: list[IOC], doc: Document, cfg: Config) -> list[dict[str, Any]]:
    wanted = {Verdict.MALICIOUS} | ({Verdict.UNKNOWN} if cfg.include_unknown_iocs else set())
    picked = [i for i in iocs if i.verdict in wanted]
    name = short_title(doc)
    rules: list[dict[str, Any]] = []

    hashes = [i for i in picked if i.type in (IOCType.SHA256, IOCType.SHA1, IOCType.MD5)]
    if hashes:
        values = sorted(f"{i.type.value.upper()}={i.value.upper()}" for i in hashes)
        rules.append(
            {
                "title": f"File Hash IOCs - {name}",
                "description": (
                    f"Detects execution of files whose hashes are listed as malicious in the "
                    f"report '{name}'. Requires process creation logging with hashes "
                    f"(for example Sysmon Event ID 1)."
                ),
                "tags": ["attack.execution", "detection.emerging-threats"],
                "logsource": {"category": "process_creation", "product": "windows"},
                "detection": {
                    "selection": {"Hashes|contains": values},
                    "condition": "selection",
                },
                "falsepositives": ["Unlikely"],
                "level": "high",
            }
        )

    ips = sorted(i.value for i in picked if i.type == IOCType.IPV4)
    if ips:
        rules.append(
            {
                "title": f"Network Connection To IP IOCs - {name}",
                "description": (
                    f"Detects outbound network connections to IP addresses listed as malicious "
                    f"in the report '{name}'."
                ),
                "tags": ["attack.command-and-control", "detection.emerging-threats"],
                "logsource": {"category": "network_connection", "product": "windows"},
                "detection": {
                    "selection": {"Initiated": "true", "DestinationIp": ips},
                    "condition": "selection",
                },
                "falsepositives": [
                    "IP addresses are reassigned over time; review the age of the report",
                ],
                "level": "medium",
            }
        )

    domains = sorted(i.value for i in picked if i.type == IOCType.DOMAIN)
    if domains:
        rules.append(
            {
                "title": f"DNS Query For Domain IOCs - {name}",
                "description": (
                    f"Detects DNS queries for domains (and their subdomains) listed as "
                    f"malicious in the report '{name}'."
                ),
                "tags": ["attack.command-and-control", "attack.t1071.004", "detection.emerging-threats"],
                "logsource": {"category": "dns_query", "product": "windows"},
                "detection": {
                    "selection_exact": {"QueryName": domains},
                    "selection_subdomain": {"QueryName|endswith": [f".{d}" for d in domains]},
                    "condition": "1 of selection_*",
                },
                "falsepositives": ["Domains that have been sinkholed or re-registered"],
                "level": "high",
            }
        )

    urls = sorted({_strip_scheme(i.value) for i in picked if i.type == IOCType.URL})
    if urls:
        rules.append(
            {
                "title": f"Proxy Request To URL IOCs - {name}",
                "description": (
                    f"Detects web requests to URLs listed as malicious in the report '{name}'."
                ),
                "tags": ["attack.command-and-control", "attack.t1071.001", "detection.emerging-threats"],
                "logsource": {"category": "proxy"},
                "detection": {
                    "selection": {"c-uri|contains": urls},
                    "condition": "selection",
                },
                "falsepositives": ["Unlikely"],
                "level": "high",
            }
        )
    return rules


def _strip_scheme(url: str) -> str:
    parsed = urlparse(url)
    rest = parsed.netloc + parsed.path
    if parsed.query:
        rest += "?" + parsed.query
    return rest.rstrip("/") or parsed.netloc
