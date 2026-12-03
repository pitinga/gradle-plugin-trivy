"""Check Gradle DSL documentation against the committed source contract."""
import json
import re
from pathlib import Path
root = Path(__file__).resolve().parents[1]
source = (root / "src/main/groovy/io/github/pitinga/trivy/TrivyExtension.groovy").read_text()
native = json.loads((root / "src/main/resources/io/github/pitinga/trivy/contract.json").read_text())["flags"]
properties = dict(re.findall(r"^\s+(?:String|boolean|Object|List<String>|Map<String, Object>)\s+(\w+)\s*=\s*(.+)$", source, re.M))
assert {f["name"] for f in native} == set(re.findall(r"^\s+Object\s+(\w+)\s*$", source, re.M)), "Native property drift"
for name in ["README.md", "docs/CONFIGURATION.md"]:
    doc = (root / name).read_text(encoding="utf-8")
    rows = re.findall(r"^\| (\w+) \| --([\w-]+) \| (\w+) \| unset \|$", doc, re.M)
    assert len(rows) == len(native) and set(rows) == {(f["name"], f["flag"], f["type"]) for f in native}, name + ": native property documentation drift"
    defaults = dict(re.findall(r"^\| (\w+) \| [^|]+ \| \x60([^\x60]+)\x60 \|", doc, re.M))
    assert defaults == {k: v.strip("'") if v != "''" else "''" for k,v in properties.items()}, name + ": plugin defaults drift"
print("Gradle DSL documentation check passed")
