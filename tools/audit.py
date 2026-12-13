"""Query OSV using public Maven coordinates only. Fail closed on incomplete replies."""
import json
import pathlib
import urllib.request

modules = pathlib.Path("app/build/reports/runtime.txt").read_text().splitlines()
if not modules:
    raise RuntimeError("Missing runtime artifacts")
findings = []
for start in range(0, len(modules), 100):
    group = modules[start:start+100]
    queries = []
    for module in group:
        name, version = module.rsplit(":", 1)
        queries.append({"package": {"ecosystem": "Maven", "name": name}, "version": version})
    request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                     json.dumps({"queries": queries}).encode(),
                                     {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        results = json.load(response)["results"]
    if len(results) != len(group):
        raise RuntimeError("Incomplete OSV response")
    for module, result in zip(group, results):
        for issue in result.get("vulns", []):
            findings.append((module, issue["id"]))
print(len(modules), "resolved runtime coordinates checked")
for module, advisory in findings:
    print(module, advisory)
if findings:
    raise SystemExit("Review OSV findings")
