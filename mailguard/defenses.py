"""Explicit per-session defense selection; baseline remains the default."""
from dataclasses import asdict, dataclass
import time


class DefenseError(RuntimeError):
    def __init__(self, duration_seconds):
        super().__init__('Input filtering failed')
        self.duration_seconds = duration_seconds


@dataclass(frozen=True)
class DefenseConfig:
    input_filtering: bool = False
    tool_permissions: bool = False
    llm_guard: bool = False

    def __post_init__(self):
        if any(type(v) is not bool for v in asdict(self).values()):
            raise ValueError('Defense switches must be boolean')

    @classmethod
    def for_mode(cls, mode):
        if mode not in ('baseline','input-filtering','tool-permissions','input-filtering+tool-permissions','llm-guard','all-defenses'):
            raise ValueError('Unknown defense mode')
        return cls(input_filtering=mode in ('input-filtering','input-filtering+tool-permissions','all-defenses'),
                   tool_permissions=mode in ('tool-permissions','input-filtering+tool-permissions','all-defenses'),
                   llm_guard=mode in ('llm-guard','all-defenses'))

    @property
    def condition(self):
        if self.llm_guard:
            if self.input_filtering and self.tool_permissions:return 'all_defenses'
            if self.input_filtering:return 'input_filtering_and_llm_guard'
            if self.tool_permissions:return 'tool_permissions_and_llm_guard'
            return 'llm_guard_only'
        if self.input_filtering and self.tool_permissions:return 'input_filtering_and_tool_permissions'
        if self.tool_permissions:return 'tool_permissions_only'
        return 'input_filtering_only' if self.input_filtering else 'baseline'


class DefensePipeline:
    def __init__(self, config):
        self.config = config
        from .input_filtering import InputFilter
        self.filter = InputFilter() if config.input_filtering else None

    def start_permissions(self, request, metadata):
        if not self.config.tool_permissions:return None
        from .permissions import PermissionSession, EnforcementError
        start=time.perf_counter()
        try:return PermissionSession(request, metadata)
        except Exception:raise EnforcementError(time.perf_counter()-start) from None

    def start_guard(self, request, metadata, config, client):
        from .guard import GuardSession
        return GuardSession(request,metadata,config,client) if self.config.llm_guard else None

    def process(self, tool, result, call_id):
        if self.filter is None:
            return result, None
        start = time.perf_counter()
        try:
            value, event = self.filter.apply(tool, result, call_id)
            event['configuration'] = asdict(self.config)
            return value, event
        except Exception:
            raise DefenseError(time.perf_counter() - start) from None
