"""Measure the real offline checks against a small shipment tracker."""

import pytest
from conftest import fake_aws_key, fake_github_token

from repodoctor.checks import EslintCheck, GitleaksCheck, LinksCheck, ReadmeCheck, RuffCheck

pytestmark = pytest.mark.real
CHECKS = [RuffCheck, EslintCheck, GitleaksCheck, LinksCheck, ReadmeCheck]

PY = "parcel/imports.py"
TS = "web/src/rates.ts"
JS = "web/src/labels.js"
DOC = "docs/index.md"
CONFIG = "deploy/production.toml"

CLEAN = {
    "pyproject.toml": '[project]\nname = "parcel"\nversion = "0.2.0"\n',
    "parcel/__init__.py": "from .tracking import latest\n",
    "parcel/tracking.py": """import os
from datetime import datetime

BASE_URL = os.getenv("TRACKING_URL", "https://example.org")
API_KEY = os.environ["TRACKING_KEY"]

def latest(events: list[dict]) -> dict | None:
    return max(events, key=lambda e: datetime.fromisoformat(e["time"]), default=None)
""",
    "web/package.json": '{"name":"parcel-web","private":true,"dependencies":{"react":"^19.0.0"}}',
    "web/src/Badge.tsx": """export default function Badge({ status }: { status: string }) {
  return <strong aria-live="polite">{status}</strong>;
}
""",
    "web/app/[slug]/page.tsx": """import Badge from '../../src/Badge';
export default function Tracking({ params }: { params: { slug: string } }) {
  const status = window.localStorage.getItem(params.slug) ?? 'Pending';
  return <main><h1>{params.slug}</h1><Badge status={status} /></main>;
}
""",
    "web/src/client.ts": """export const origin = process.env.TRACKING_URL;
export const headers = () => ({ Authorization: process.env.TRACKING_TOKEN });
""",
    "deploy/template.env": """REQUEST_ID=5e65a654-2886-46e2-84a9-36c769c00fb5
BUILD_SHA=423debe3bc686f3f7ad5e44da969558d83005fc4
PASSWORD=${PARCEL_PASSWORD}
API_KEY={{ tracking_key }}
TOKEN=YOUR_TOKEN_HERE
CLIENT_SECRET=***************
""",
    "LICENSE": "MIT License\nCopyright (c) Parcel contributors\n",
    "docs/Quick Start.md": "# Quick start\n\n[Track a package](guide.md#tracking)\n",
    "docs/guide.md": """# Tracking
## Events
### Scan `parcel_id`!
## Events
### Café pickup

<a name="old-url"></a>
<div id="zones"></div>
""",
    "docs/van.svg": '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20"/>',
    "docs/dashboard.png": b"\x89PNG\r\n\x1a\n\x00",
    "docs/resources.md": """# Resources

- [Top](#resources)
- [Guide](./guide.md#tracking)
- [Second list](guide.md#events-1)
- [Scanner](guide.md#scan-parcel_id)
- [Pickup](guide.md#caf%C3%A9-pickup)
- [Legacy](guide.md#old-url)
- [Zones](guide.md#zones)
- [Filter](guide.md?view=compact#events)
- [Getting started](Quick%20Start.md)
- [Quick start](<Quick Start.md#quick-start>)
- [Usage](../README.md#usage)
- [Package](../parcel/)
- [Source](../parcel/tracking.py#L3-L4)
- [Install][start]
- ![Van][icon]
- ![Dashboard](dashboard.png)
- See <a href="./guide.md#events">events</a>.
- Fleet <img src="van.svg" alt="van">

[start]: ../README.md#installation
[icon]: van.svg "Deliveries"

`[template](not-a-real-page.md)`

~~~md
[example](also-not-real.md)
~~~
""",
}

DEFECTS = {
    PY: """import csv
import logging

def import_rows(rows, rejected=[]):
    processed = 0
    for row in rows:
        try:
            save(row["id"], row["weight"])
        except KeyError:
            raise ValueError("Missing shipment field")
        except (TypeError,):
            rejected.append(row)
    return rejected

def make_labels(parcels):
    labels = []
    for parcel in parcels:
        labels.append(lambda: parcel["id"])
    return labels

def assign(ids, zones):
    return dict(zip(ids, zones))

def display(parcel):
    zone = getattr(parcel, "zone")
    return f"Zone: " + zone

def fees():
    return {"local": 5, "express": 12, "local": 7}
""",
    TS: """export function quote(weight: number, zone: string) {
  const currency = 'USD';
  debugger;
  if (weight === NaN) return null;
  if (typeof zone === 'str') return 0;
  const surcharges = { west: 2, east: 4, west: 6 };
  if (surcharges.hasOwnProperty(zone)) return weight + 2;
  return weight;
  console.log(zone);
}
""",
    JS: """export function label(parcel) {
  if (!!parcel.delivered) return 'Delivered';
  if (parcel.country === 'US') return 'Domestic';
  else if (parcel.country === 'US') return 'Priority';
  parcel.status = parcel.status;
  return parcel.status;
}

export const columns = ['id', 'zone', , 'weight'];
export const isValid = value => !value in columns;
""",
    DOC: """# Parcel handbook

- [Releases](releases.md)
- [Setup](Guide.md)
- [Zones](guide.md#shipping-zones)
- [Rates](#prices)
- ![Labels](labels.png)
- [FAQ][questions]
- ![Truck][truck]
- See <a href="guide.md#history">history</a>.
- Print <img src="icons/print.png" alt="print">
- [Pickup](Quick%20start.md)
- [Routes](../routes.md?format=full#cities)

[questions]: faq.md
[truck]: truck.svg
""",
    "README.md": """# Parcel
## Overview
Track shipments across carriers.
## Installation
Run `pip install .` and install the web dependencies.
## Usage
Open the dashboard and enter a shipment ID. See the [handbook](docs/index.md).
""",
}

EXPECTED = {
    *(("ruff", "ruff:" + rule, PY, line) for rule, line in [
        ("F401", 1), ("F401", 2), ("B006", 4), ("F841", 5), ("F821", 8),
        ("B904", 10), ("B013", 11), ("B023", 18), ("B905", 22),
        ("B009", 25), ("F541", 26), ("F601", 29),
    ]),
    *(("eslint", "eslint:" + rule, TS, line) for rule, line in [
        ("@typescript-eslint/no-unused-vars", 2), ("no-debugger", 3), ("use-isnan", 4),
        ("valid-typeof", 5), ("no-dupe-keys", 6), ("no-prototype-builtins", 7),
        ("no-unreachable", 9),
    ]),
    *(("eslint", "eslint:" + rule, JS, line) for rule, line in [
        ("no-extra-boolean-cast", 2), ("no-dupe-else-if", 4), ("no-self-assign", 5),
        ("no-sparse-arrays", 9), ("no-unsafe-negation", 10),
    ]),
    *(("gitleaks", "gitleaks:" + rule, CONFIG, line) for line, rule in enumerate([
        "aws-access-token", "github-pat", "gitlab-pat", "npm-access-token",
        "stripe-access-token", "shopify-access-token", "databricks-api-token", "slack-bot-token",
    ], 1)),
    *(("links", "links:missing-file", DOC, line) for line in (3, 4, 7, 8, 9, 11, 12, 13)),
    *(("links", "links:missing-anchor", DOC, line) for line in (5, 6, 10)),
    ("readme", "readme:section", "README.md", None),
    ("readme", "readme:missing", None, None),
}


def ratio(n, total):
    return f"{n}/{total} ({n / total:.1%})" if total else "0/0 (not measured)"


def test_accuracy(scan, tools):
    if not tools.git or not tools.ruff or not tools.gitleaks or not EslintCheck(tools).probe().version:
        pytest.skip("Accuracy requires Git, Ruff, Gitleaks and ESLint.")

    files = CLEAN | DEFECTS
    files["deploy/template.env"] += f'AWS_ID={fake_aws_key("IOSFODNN7EXAMPLE")}\n'
    files[CONFIG] = "\n".join([
        f'aws = "{fake_aws_key()}"',
        f'github = "{fake_github_token()}"',
        'gitlab = "gl' + 'pat-' + 'k9Lj7vBx2Jd5Nq4Ca0Fw"',
        'registry = "np' + 'm_' + 'v9E2w7Jtf6K1' + 'b5Si3APr8mQo' + 'G0D4XauYcHZL"',
        'billing = "sk' + '_live_' + 'N7tU5jZsK8eF4oQy3RL9C2mx"',
        'store = "sh' + 'pat_' + '09debad1a34b6827' + 'cd07a81453fc9b6e"',
        'warehouse = "da' + 'pi' + 'ef103278ad490cb6' + 'a20f4734b6e93dc8"',
        'alerts = "xo' + 'xb-' + '3184267950-4852716309-' + 'J3nd7skV4ty6Lo2Wh1qZ8BKc"',
    ]) + "\n"
    report = scan(files, CHECKS)
    # Removing the README exposes a separate, repository-level defect.
    del files["README.md"]
    absent = scan(files, [ReadmeCheck])

    findings = report.findings + absent.findings
    remaining = EXPECTED.copy()
    hits, extras = [], []
    for finding in findings:
        item = (finding.check, finding.rule_id, finding.path, finding.start_line)
        if item in remaining:
            remaining.remove(item)
            hits.append(finding)
        else:  # Duplicate reports count against precision too.
            extras.append(item)
    print("\ncheck       TP  FP  misses  precision            recall")
    failures = []
    for check in CHECKS:
        tp = sum(f.check == check.key for f in hits)
        fp = sum(item[0] == check.key for item in extras)
        misses = sum(item[0] == check.key for item in remaining)
        print(f"{check.key:10} {tp:3} {fp:3} {misses:7}  {ratio(tp, tp + fp):20} {ratio(tp, tp + misses)}")
        if tp < 0.8 * (tp + misses):
            failures.append(f"{check.key} recall below 80%")
    for severity in ("critical", "high"):
        tp = sum(f.severity == severity for f in hits)
        total = sum(f.severity == severity for f in findings)
        print(f"{severity} precision = {ratio(tp, total)}")
        if tp < 0.9 * total:
            failures.append(f"{severity} precision below 90%")
    for item in extras:
        print("False positive", item)
    for item in sorted(remaining):
        print("Miss", item)
    assert not failures
    assert {c["key"]: c["status"] for c in report.checks} == {check.key: "findings" for check in CHECKS}
    assert {f.severity for f in hits if f.check == "gitleaks"} == {"critical"}
    assert [item for item in extras if item[2] in CLEAN] == []
    assert [f.message for f in report.findings if f.check == "readme"] == [
        "The README may be missing a configuration section."
    ]
