from collections.abc import Callable
from typing import Any

from py_authz.clients.openfga import OpenFGAClient
from py_authz.core.model_lifecycle import ModelLifecycle
from py_authz.modeling.generator import generate_model
from py_authz.validation.default import DefaultModelValidator


class ModelSync:
    """
    Handles syncing generated models to OpenFGA.

    Kept for backward compatibility: new code should use
    `py_authz.core.model_lifecycle.ModelLifecycle`, which validates by
    default and handles the registry/version/cache side effects.
    """

    def __init__(
        self,
        fga_client: OpenFGAClient,
        validator: DefaultModelValidator | None = None,
        *,
        model_factory: Callable[[], dict[str, Any]] | None = None,
    ):
        """
        Args:
            model_factory: Zero-argument callable returning the model to
                sync. Defaults to `generate_model` (reads the global
                `py_authz.modeling.registry.registry` singleton, same as
                always). Pass e.g. `functools.partial(generate_model,
                models=MY_MODELS)` (or any other zero-arg callable) to
                sync a model built from an explicit set of `ResourceModel`
                classes instead — what lets a second, independent model
                (e.g. the control-plane API's dogfooded RBAC model,
                `control_plane/rbac_model.py`) reuse this class's
                diff/idempotent-sync logic without registering into (or
                reading from) that shared global registry.
        """
        self.fga_client = fga_client
        self.validator = validator
        self._model_factory = model_factory or generate_model
        #: Set by `sync()`: whether the just-completed call actually
        #: uploaded a new model (`True`) or found the current one already
        #: matched and reused it (`False`). `None` before `sync()` is ever
        #: called. This is what `MigrationManager` reads instead of
        #: comparing against its own separately-tracked "current model"
        #: (see ARCH2-17) — `sync()` already knows the answer from its own
        #: real-time diff against OpenFGA, so a second, independently-
        #: updated source of truth for the same fact can only drift.
        self.last_sync_changed: bool | None = None

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------

    async def sync(self, force: bool = False) -> str:
        """
        Sync model with OpenFGA.

        Delegates to `ModelLifecycle` (ARCH3-12), the single sync
        implementation; this class keeps its original constructor (no
        validator unless one is passed) for backward compatibility.

        Args:
            force (bool):
                If True, always upload model.

        Returns:
            str: active model_id
        """
        lifecycle = ModelLifecycle(model_factory=self._model_factory, validator=self.validator)
        result = await lifecycle.sync(self.fga_client, force=force)
        self.last_sync_changed = result.changed
        return result.model_id
