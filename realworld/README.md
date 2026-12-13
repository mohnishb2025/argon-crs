# Real-world check: which repositories, and why

The synthetic corpus (`corpus/`) is generated, so it can only show that the policy learns what
the generator put in. This folder holds the check on real open-source projects: the policy
trained on the synthetic corpus picks a fix for each vulnerable direct dependency, and every
candidate fix is measured by running the project's own tests in the sandbox. Results are in
[docs/realworld.md](../docs/realworld.md).

No code from these projects is stored in this repository. Only names, pinned commits and
measured outcomes are. The clones (`realworld/repos/`) and the selection logs
(`realworld/private/`) are git-ignored.

## How the repositories were chosen (2026-12-10)

Selection is mechanical, so it can be repeated (`src/argon_crs/realworld.py`).

| Step | Kept | Dropped, and why |
| --- | --- | --- |
| GitHub code search: root `package.json` naming one of the 32 packages in the synthetic corpus | 675 | |
| Technical screen: not a fork, JavaScript or TypeScript, at most 30 MB, has `package-lock.json` and a test script, no npm workspaces, no browser, database or native dependencies | 92 | 583: no lockfile 273, too large 127, other language 74, no test script 67, native or downloading dependency 17, no dependencies 15, npm workspaces 5, tests need a browser or service 5 |
| License: only permissive licenses (MIT, ISC, BSD-2/3-Clause, Apache-2.0, 0BSD, Unlicense, CC0-1.0) | 58 (MIT 45, Apache-2.0 12, BSD-3-Clause 1) | 34: license not stated or not recognised 27, GPL family 5, MPL-2.0 1, UPL-1.0 1 |
| AI opt-out: repository topics (`no-ai`, `do-not-train`, ...), README, LICENSE and an `ai.txt` file checked for any request not to use the code with AI or machine learning | 58 | 0 found |
| Has a vulnerable direct dependency at the pinned commit (same OSV data as the corpus) | 47 | 11 |
| Unchanged project passes its own `npm test` in the sandbox (no network) | 15 | 15 tests failed, 9 timed out, 7 install failed, 1 network error |

A repository was skipped whenever its license was missing or unclear, even if it might be
permissive. The license and opt-out checks were done on the repository's own files on GitHub
at selection time. All 15 repositories used are under MIT or Apache-2.0. Both licenses allow
running and testing the code; nothing here redistributes it.

While measuring fixes, 2 of the 15 failed their unchanged run again (one flaky test, one
timeout) and were excluded, and one had no fix to try. Results use 12 repositories.

## Repositories

Listed alphabetically. In the published results they appear only as `rw-01` to `rw-15`, in a
shuffled order, so that no project is singled out for its vulnerable dependencies.

| Repository | Commit | License |
| --- | --- | --- |
| [alm-tools/alm](https://github.com/alm-tools/alm) | `ce625372718c` | MIT |
| [awslabs/amazon-kinesis-client-nodejs](https://github.com/awslabs/amazon-kinesis-client-nodejs) | `c19a5b99fdbd` | Apache-2.0 |
| [google/aside](https://github.com/google/aside) | `dae8a9f5d3dc` | Apache-2.0 |
| [iAmmarTahir/KnowledgeGraphGPT](https://github.com/iAmmarTahir/KnowledgeGraphGPT) | `bb8e54d250dd` | MIT |
| [kevinohara80/dmc](https://github.com/kevinohara80/dmc) | `3de1a3547fad` | MIT |
| [LeanKit-Labs/tag-release](https://github.com/LeanKit-Labs/tag-release) | `729f62f31c00` | MIT |
| [leoforfree/cz-customizable](https://github.com/leoforfree/cz-customizable) | `5666d8d9f41e` | MIT |
| [oas-tools/oas-tools](https://github.com/oas-tools/oas-tools) | `622df71deeb7` | Apache-2.0 |
| [reactdeploy/aws-sam-webpack-plugin](https://github.com/reactdeploy/aws-sam-webpack-plugin) | `7ed988c0e26b` | MIT |
| [sfccdevops/sfcc-cli](https://github.com/sfccdevops/sfcc-cli) | `f142ec4bf340` | MIT |
| [sonatype-nexus-community/auditjs](https://github.com/sonatype-nexus-community/auditjs) | `483b902a0e37` | Apache-2.0 |
| [TalAter/gotham_imperial_hotel](https://github.com/TalAter/gotham_imperial_hotel) | `1a94baf4541f` | MIT |
| [vesln/hippie](https://github.com/vesln/hippie) | `53012ae11357` | MIT |
| [volenslavchev/ts-macros](https://github.com/volenslavchev/ts-macros) | `bbd8be103590` | MIT |
| [xialvjun/ts-sql-plugin](https://github.com/xialvjun/ts-sql-plugin) | `42d0b91fa55f` | MIT |

Thanks to the authors of these projects. Nothing was reported to or changed in any of them.

## Files

- `results/realworld/outcomes.jsonl`: every measured run, with repository names replaced by ids and test output removed.
- `results/realworld/repos.json`: per id, what its `npm test` checks (`tests`, `lint` or `none`) and whether it was used.
- `results/realworld/eval.json`, `docs/realworld.md`: the evaluation (`argon eval-real`).
- `data/snapshots/realworld-2026-12-10/`: the OSV, npm registry, CISA KEV and peer-dependency (`peers.json`, added 2026-12-12) data used, so the run can be repeated.

## Limits

- 12 repositories and 44 decisions is small. The confidence intervals in the report are wide.
- In 3 of the 12, `npm test` only runs a linter or prints a message. A "pass" there means the
  fix installs, not that the project still works. The `realworld_tests` split leaves them out.
- Even where real tests run, they may not exercise the upgraded package.
- There is no ground truth for whether the vulnerable code is reached in these projects, so
  suppressing a finding scores 0 and its safety is not measured.
