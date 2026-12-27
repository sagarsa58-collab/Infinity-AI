"""Classify public-dependency advisory matches and potential credentials without printing secrets."""
import argparse
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import re

def load(p): return json.loads(Path(p).read_text())

def safe_id(x):
    if isinstance(x,str) and re.fullmatch(r"[a-zA-Z0-9@/_.:+-]{1,180}",x): return x
    raise ValueError("Unexpected identifier")

def classify_osv(report, manifest):
    runtime=set(manifest["dependencies"])
    dev=set(manifest["devDependencies"])
    counts={"runtime_name_matches":set(),"development_name_matches":set(),"other_name_matches":set()}
    groups={}
    for source in report["results"]:
        for row in source.get("packages",[]):
            advisories={safe_id(v["id"]) for v in row.get("vulnerabilities",[])}
            if not advisories: continue
            p=row["package"]
            name=safe_id(p["name"]);version=safe_id(p["version"])
            category="runtime_name_matches" if name in runtime else "development_name_matches" if name in dev else "other_name_matches"
            counts[category].update(advisories)
            if category != "other_name_matches":
                groups.setdefault((category,name,version),set()).update(advisories)
    return {"distinct_advisories_by_name_match":{k:len(v) for k,v in counts.items()},
            "direct_name_candidates":[{"scope":k[0],"package":k[1],"version":k[2],"advisories":len(v)} for k,v in sorted(groups.items())],
            "note":"Name match does not establish direct resolution, runtime reachability or exploitability."}

def classify_secret_report(report):
    if not isinstance(report,list): raise ValueError("Expected secret findings list")
    counts=Counter()
    for row in report:
        rule=safe_id(row.get("RuleID"))
        # Do not emit filenames, line numbers, commits, fingerprints, match or secret.
        file=PurePosixPath(str(row.get("File","")).replace("\\","/"))
        words={x.lower() for x in file.parts}
        if words & {"test","tests","__tests__","fixtures","__fixtures__","e2e","testdata"} or file.name.endswith((".test.ts",".test.tsx",".test.js","_test.py")):
            category="test_or_fixture_context_unverified"
        elif words & {".github","scripts","android","ios"}:
            category="build_or_native_context_unverified"
        elif "src" in words:
            category="app_source_context_unverified"
        else:
            category="other_context_unverified"
        counts[(category,rule)]+=1
    return {"total_potential_findings":len(report),"classes":[{"context":c,"rule":r,"count":n} for (c,r),n in sorted(counts.items())],
            "all_findings_require_private_validation":True}
def main():
    p=argparse.ArgumentParser();p.add_argument("mode",choices=["osv","secrets"]);p.add_argument("report");p.add_argument("manifest",nargs="?")
    a=p.parse_args()
    out=classify_osv(load(a.report),load(a.manifest)) if a.mode=="osv" else classify_secret_report(load(a.report))
    print(json.dumps(out,ensure_ascii=True,sort_keys=True))
if __name__=="__main__":main()
