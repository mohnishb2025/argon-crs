# argon-crs report: acme-checkout-service

5 installed packages checked against OSV.dev. 2 vulnerable direct dependencies, 0 vulnerable transitive dependencies.
Policy: `rule`, test-run budget 3 per dependency.
Tests before any change: ok.
Candidate fixes were tested in the Docker sandbox.

| Package | Version | Advisories | Max severity | Reachability | Kept action |
| --- | --- | --- | --- | --- | --- |
| js-yaml | 3.13.0 | 6 | HIGH | vulnerable_call | bump_min_same_major |
| lodash | 4.17.15 | 5 | HIGH | not_imported | remove_unused |

## Decisions

### js-yaml@3.13.0 (prod dependency)

Advisories:
- [GHSA-2883-xcg3-v3hh](https://osv.dev/vulnerability/GHSA-2883-xcg3-v3hh) (CVE-2026-84375) HIGH: js-yaml: maxTotalMergeKeys does not limit CPU use for empty merge sources
- [GHSA-52cp-r559-cp3m](https://osv.dev/vulnerability/GHSA-52cp-r559-cp3m) (CVE-2026-59869) HIGH: js-yaml: YAML merge-key chains can force quadratic CPU consumption
- [GHSA-5p4m-2wfm-xmqj](https://osv.dev/vulnerability/GHSA-5p4m-2wfm-xmqj) HIGH: JS-YAML: Quadratic CPU consumption in !!omap resolution (3.x and 4.x) — CVE-2026-59870 fix not backported
- [GHSA-8j8c-7jfh-h6hx](https://osv.dev/vulnerability/GHSA-8j8c-7jfh-h6hx) HIGH: Code Injection in js-yaml
- [GHSA-h67p-54hq-rp68](https://osv.dev/vulnerability/GHSA-h67p-54hq-rp68) (CVE-2026-53550) MODERATE: JS-YAML: Quadratic-complexity DoS in merge key handling via repeated aliases
- [GHSA-mh29-5h37-fv8m](https://osv.dev/vulnerability/GHSA-mh29-5h37-fv8m) (CVE-2025-64718) MODERATE: js-yaml has prototype pollution in merge (<<)

Reachability: vulnerable_call (checkout.js:5 load)
- imported at `checkout.js:1` (require `js-yaml`)
- vulnerable function `load` used at `checkout.js:5` (call)

Policy order: bump_min_same_major, bump_latest

| Try | Action | Change | Result | Seconds |
| --- | --- | --- | --- | --- |
| 1 | bump_min_same_major | 3.13.0 -> 3.15.2 (minor) | ok | 12.7 |

Outcome: kept `bump_min_same_major`. Advisories gone after the combined run.

### lodash@4.17.15 (prod dependency)

Advisories:
- [GHSA-29mw-wpgm-hmr9](https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9) (CVE-2020-28500) MODERATE: Regular Expression Denial of Service (ReDoS) in lodash
- [GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm) (CVE-2021-23337) HIGH: Command Injection in lodash
- [GHSA-p6mc-m468-83gw](https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw) (CVE-2020-8203) HIGH: Prototype Pollution in lodash
- [GHSA-r5fr-rjxr-66jc](https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc) (CVE-2026-4800) HIGH: lodash vulnerable to Code Injection via `_.template` imports key names
- [GHSA-xxjr-mmjv-4gpg](https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg) (CVE-2025-13465) MODERATE: Lodash has Prototype Pollution Vulnerability in `_.unset`, `_.omit`, and `_.pullAt` functions

Reachability: not_imported

Policy order: remove_unused, suppress, bump_min_same_major

| Try | Action | Change | Result | Seconds |
| --- | --- | --- | --- | --- |
| 1 | remove_unused | remove from package.json | ok | 6.2 |

Outcome: kept `remove_unused`. Advisories gone after the combined run.

## Combined verification

Status: **ok** (install exit 0, test exit 0, 2 lockfile packages changed, 6.8 s)

```text
> acme-checkout-service@1.0.0 test
> node test.js

Running ACME Checkout Unit Tests...
✅ Test 1 Passed: Valid YAML order calculation
✅ Test 2 Passed: Rejects invalid configuration
🎉 ALL UNIT TESTS PASSED!
```

Decisions were made by code (policy `rule`), not by a language model.
