"""Use the established persisted API client with the V1 construction worker."""
import json
import time
from pathlib import Path

from api_client import call_agent_model, ModelResponseError, UnknownSubmissionError


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    temporary.replace(path)


def install(engine, configuration):
    def worker(out, job, plan, key):
        stage, spec = job["stage"], job["spec"]
        folder = Path(out) / "stages" / stage / "trials" / job["id"]
        folder.mkdir(parents=True, exist_ok=True)
        if (folder / "RESULT.json").exists():
            raise ValueError("Completed stage cannot be overwritten")
        save(folder / "SPEC.json", spec)
        started = time.monotonic()
        response = {}
        result = dict(id=job["id"], source_id=job["source_id"], stage=stage,
                      valid=False, errors=[], semantic_review="pending",
                      task_accepted=False, runtime_validated=False, CPH=None)
        try:
            options = plan["options"]
            call_agent_model(
                folder / "api", plan["model"], spec["messages"],
                key_pool=Path(configuration["key_pool"]),
                max_tokens=options.get("max_tokens"), thinking=options.get("thinking"),
                temperature=options.get("temperature"), reasoning_effort=options.get("reasoning_effort"),
                timeout=options.get("timeout", 2400),
                tools=[], tool_choice="none")
            state = json.loads((folder / "api/API_STATE.json").read_text())
            response = json.loads((folder / "api" / state["selected_response"]).read_text())
            value, audit = (engine.candidate_v5.parse_response(response, spec)
                            if stage == "environment" else engine.parse_response(response, False))
            save(folder / "parsed.json", value)
            save(folder / "PARSE_AUDIT.json", audit)
            checked = engine.validate(stage, value, spec, plan["ideas_per_mechanism"])
            save(folder / "CHECK.json", checked)
            result.update(valid=checked["valid"], errors=checked["errors"])
            if checked["valid"] and stage in ("package_direct", "assembly"):
                package, authority = (engine.delta_assembly.merge(value, spec)
                                      if stage == "assembly" else (value, spec))
                public, publication = engine.source_publication.public_view(package, authority)
                if public is None:
                    raise ValueError("No public package")
                save(folder / "HOST_ASSEMBLED_PACKAGE.json", package)
                save(folder / "PUBLIC_PACKAGE.json", public)
                save(folder / "PUBLICATION_AUDIT.json", publication)
        except UnknownSubmissionError as error:
            response = error.response
            # The common controller interprets this existing label as a stop
            # requiring reconciliation, never as permission to resend.
            result.update(failure_class="worker_exit", errors=[str(error)],
                          submission_state="unknown_do_not_resend")
        except ModelResponseError as error:
            response = error.response
            result.update(errors=[str(error)])
        except (ValueError, KeyError, TypeError, IndexError, SyntaxError) as error:
            result.update(valid=False, errors=[type(error).__name__ + ": " + str(error)])
        result.update(at=engine.api.now(), elapsed_seconds=time.monotonic() - started,
                      transport_status=response.get("status"),
                      http_status=response.get("http_status"), usage=response.get("usage"),
                      finish_reasons=response.get("finish_reasons"),
                      returned_models=response.get("returned_models"))
        save(folder / (stage + ".response.json"), response)
        save(folder / "RESULT.json", result)
        print(engine.api.now(), stage, job["id"], result["valid"], flush=True)

    engine.worker = worker
