"""Use the generator's public request without expanding runtime file bodies."""


def actor_prompt(public_package, scenario_clock=None):
    prompt = public_package["actor_message"]
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("PUBLIC_PACKAGE.actor_message must be a nonempty string")
    if not scenario_clock:
        return prompt
    return (
        "Runtime context: this task uses a historical business scenario. "
        "The scenario starts at "
        + scenario_clock["scenario_start"]
        + ". Scenario time advances with actual elapsed seconds. The host date "
          "and program timestamps retain their real values. Interpret business "
          "deadlines using this scenario-time mapping.\n\n"
        + prompt
    )
