import pytest
import fullstack.canvastaint as mod

CASES = [
    ("cvn_cors_attribute", (1,)),
    ("cvn_header_invalidate", (1,)),
    ("cvn_isolate_instance", (1,)),
    ("cvn_precheck_capability", (1,)),
    ("cvn_fallback_hint", (1,)),
    ("cvn_reuse_release", (1,)),
    ("load_canvastaint", (1,)),
    ("build_canvastaint", (1,)),
    ("render_canvastaint", (1,)),
    ("validate_canvastaint", (1,)),
    ("metrics_canvastaint", (1,)),
    ("audit_canvastaint", (1,)),
    ("fallback_canvastaint", (1,)),
    ("determinism_canvastaint", (1,)),
    ("replay_canvastaint", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
