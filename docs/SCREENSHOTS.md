# Screenshots to capture (save into `docs/screenshots/`)

| File name | What to run | What must be visible |
| --- | --- | --- |
| `01-tests-passing.png` | `python -m pytest -v` | the full list of tests with `passed` on the last line |
| `02-demo-agent-flows.png` | `python -m agentmesh.demo` | scenarios 1-4: read works, write refused, out-of-scope not delegated |
| `03-demo-token-checks.png` | same run, scroll down | scenarios 5-9: 401 without token, wrong audience, expired, wrong service, invalid_scope |
| `04-demo-audit-chains.png` | same run, bottom | the three `chain intact: True` lines |
| `05-ci-green.png` | GitHub, Actions tab, after the first push | a green check on the `ci` workflow |

Only take a screenshot of what actually ran. If a scenario shows FAIL, fix the cause first and do not crop it out.
