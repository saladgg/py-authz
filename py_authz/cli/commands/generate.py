import json

from py_authz.modeling.dsl import to_dsl
from py_authz.modeling.generator import generate_model
from py_authz.validation.default import DefaultModelValidator


def generate_command(output: str | None = None, *, validate: bool = True, fmt: str = "json"):
    """
    Generate OpenFGA model JSON.

    Validated by `DefaultModelValidator` by default — unlike `sync`
    (which always validates), `generate-model` used to skip validation
    entirely, letting a malformed model (including an undetectable
    circular relation — see ARCH-3) be "generated" and committed to
    version control or fed into CI without ever failing fast. Pass
    `validate=False` (`--no-validate` on the CLI) while iterating on an
    intentionally in-progress model.

    `fmt="dsl"` renders OpenFGA's DSL instead of JSON (DX3-21), for review.
    """
    model = generate_model()

    if validate:
        DefaultModelValidator().validate(model)

    text = to_dsl(model) if fmt == "dsl" else json.dumps(model, indent=2) + "\n"
    if output:
        with open(output, "w") as f:
            f.write(text)
        print(f"Model written to {output}")
    else:
        print(text, end="")
