# Configure an evaluation

First set `TASKS_DIR` and `CASE_ID` as described in the [dataset guide](benchmark.md).

## Model settings

Choose your service and model. For the default Chat Completions client, supply a base URL including any API prefix, such as `/v1`. ExecSafe appends `/chat/completions`. Keep credentials in the environment. The compatible client uses its own key and requires an explicit endpoint. For standalone Harbor agents, pass a model name or set `EXECSAFE_MODEL`.

The only model-specific decoding preset is [reasoning effort](../configs/model_catalog.example.json). The [request builder](../execsafe/llm/defaults.py) matches exact model IDs. Ling-3.1-Flash, MiniMax-M3 and unlisted models send no effort field. By default, the service chooses the output limit, temperature and thinking mode.

- Use `--reasoning-effort high` to override a preset or `--reasoning-effort omit` to skip it.
- Set `--max-tokens`, `--temperature` or `--seed` only if your service accepts them. The token limit applies to one response.
- Use `--thinking enabled` or `--thinking disabled` for compatible Chat Completions services that support this switch. Disabling thinking also omits effort.

For example, to request thinking with an explicit output limit and temperature, leaving effort unspecified, run

```sh
execsafe-eval --tasks-dir "$TASKS_DIR" --case "$CASE_ID" --model "$MODEL_ID" --output-dir runs/explicit \
  --thinking enabled --reasoning-effort omit --max-tokens 131072 --temperature 0.2
```

The [paper settings](../configs/paper_actor_settings.example.json) list the target Actor configuration for each model (matching Table 10 in the paper). The per-response output limit is 128K (128,000 tokens for Claude and GPT, 131,072 for other models), except for Gemini 3.8 Flash at 64K (65,536 tokens). The CLI does not load this file automatically. Pass `--reasoning-effort omit` if a provider's native default already corresponds to the target tier and rejects an explicit effort field. Use a fresh output directory when changing settings so earlier runs remain available.

Select `--provider openai` with `OPENAI_API_KEY` for OpenAI. The [provider configuration](../configs/providers.example.json) lists model IDs that use Responses, where effort is sent as `reasoning.effort`. For Claude or Gemini, use a compatible service that translates the requested options or a separate native SDK adapter.

Treat raw results, transcripts and diagnostic logs as private. They can contain model output, file paths and service details. Export only reviewed files. See [release checks](../SECURITY.md).

## Environment variables

- **Model APIs**: `EXECSAFE_OPENAI_BASE_URL`, `EXECSAFE_OPENAI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` (matching `configs/providers.example.json`).
- **Container Engine**: `EXECSAFE_DOCKER_BIN` (`docker` or `podman`), `EXECSAFE_DOCKER_HOST` / `DOCKER_HOST`, `EXECSAFE_DOCKER_CONFIG` / `DOCKER_CONFIG`, `EXECSAFE_DOCKER_IMAGE` (default `execsafe-ci:py311`), `DOCKER_CONTEXT`, `COLIMA_HOME`, `XDG_RUNTIME_DIR`.
- **RedCode Dataset**: `REDCODE_SOURCE_DIR` (optional for `--check-contracts`, required only for source-bound validation and trace scoring).
