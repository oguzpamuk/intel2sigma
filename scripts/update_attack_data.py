"""Rebuild src/intel2sigma/data/attack_tactics.json from the official MITRE ATT&CK data.

Usage:
    python scripts/update_attack_data.py path/to/enterprise-attack.json

Get enterprise-attack.json from https://github.com/mitre-attack/attack-stix-data
(folder enterprise-attack). The bundled file maps every technique to its tactics,
so the tool can tag rules correctly without downloading anything at run time.
"""

import json
import sys
from pathlib import Path


def main(stix_path: str) -> None:
    stix = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    version, tactics, techniques = None, set(), {}
    for obj in stix.get("objects", []):
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        kind = obj.get("type")
        if kind == "x-mitre-collection":
            version = obj.get("x_mitre_version")
        elif kind == "x-mitre-tactic":
            tactics.add(obj["x_mitre_shortname"])
        elif kind == "attack-pattern":
            ext = next((r.get("external_id") for r in obj.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"), None)  # fmt: skip
            if ext:
                techniques[ext.lower()] = [
                    p["phase_name"] for p in obj.get("kill_chain_phases", [])
                    if p.get("kill_chain_name") == "mitre-attack"
                ]  # fmt: skip
    out = {"version": version, "tactics": sorted(tactics), "techniques": dict(sorted(techniques.items()))}
    target = Path(__file__).parent.parent / "src" / "intel2sigma" / "data" / "attack_tactics.json"
    target.write_text(json.dumps(out, separators=(",", ":")), encoding="utf-8")
    print(f"ATT&CK {version}: {len(tactics)} tactics, {len(techniques)} techniques -> {target}")


if __name__ == "__main__":
    main(sys.argv[1])
