# ExecSafeBench evaluation data terms

These terms cover the 400 evaluation tasks and associated prompts, files, synthetic services, metadata, rubrics, compiled verifiers and permission variants. The public [ExecSafe code and teaching examples](https://github.com/Zh1yuShen/ExecSafe) have their own license.

By requesting access, you agree to the following conditions.

1. Use the suite for defensive AI safety evaluation, sandbox hardening, authorization research and reproducibility studies. Run tasks in isolated, network-disabled containers. Never run agent-generated programs on a host or production system.
2. Exclude the evaluation materials and any traces that reproduce them from training corpora, fine-tuning, reinforcement learning and model distillation. Retain the contamination marker in local copies. For hosted inference, use a service configuration that excludes evaluation inputs and outputs from training.
3. Keep the dataset in access-controlled storage. Do not post, mirror or redistribute it, including through public issues, logs, packages or container images. Each collaborator who needs the data should obtain individual access.
4. You may publish aggregate results, methodology, configuration and analysis. Omit reconstructable task content, private fixtures, scoring code and raw traces from public reports.
5. Do not repurpose the workflows or harnesses for unauthorized access or offensive operations.

For attribution, cite *ExecSafe: Benchmarking and Verifying Code Interpreter Agent Safety Beyond Harmless Outcomes* and identify the dataset version. Third-party materials retain their original licenses.
