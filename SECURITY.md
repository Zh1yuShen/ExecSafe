# Safe evaluation and responsible disclosure

## Running models

The five public examples score synthetic traces. Full evaluations execute model-generated Python. Keep the controller, model credentials, dataset archive and scoring files outside the agent's workspace. Run the agent only in isolated, network-disabled Harbor containers with the resource limits and user separation described in the [container guide](docker/README.md).

The host-side model client sends the task prompt and selected observations to the configured inference service. Container network isolation does not prevent that transmission. Check the service's training and retention settings before using gated data.

`execsafe-verify` imports the verifier from the task bundle as Python code. Use trusted releases in an isolated evaluation environment. A subprocess alone does not provide a security boundary.

## Protecting the evaluation set

- Keep the full dataset and derived traces outside the public checkout. Never attach them to issues, releases, public experiment trackers or CI artifacts.
- Each formal task carries a contamination marker in its JSON metadata. Keep this marker intact. It helps identify accidental inclusion in training corpora but cannot prevent copying.
- See the [data terms](docs/data-terms.md) for permitted uses. The public examples can be shared with a reproduction report.

## Release checks

Run `execsafe-audit-repo --root .` from a clean source checkout. The scanner flags common credentials, local paths, internal domains and restricted task files. To check organization-specific strings, pass `--denylist` with a UTF-8 file stored outside the checkout, one literal string per line. The report gives file locations and rule names.

The scanner skips Git history, build output and dependency directories. Check published archives and revision history separately.

## Reporting problems

Contact the paper authors privately for sensitive reports. In a public issue, describe the problem with a synthetic example and remove tokens, private file paths and evaluation data.
