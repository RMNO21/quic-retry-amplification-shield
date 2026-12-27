"""Red Engine adversarial QUIC packet crafter, amplification evaluator, and isolated loopback harness."""

from .multi_client_harness import (
    DEFAULT_JITTER_PROFILES,
    IsolatedQuicTransportServer,
    NetworkImpairmentProxy,
    ProtectedInitialAttacker,
    QuicStage2Evaluator,
)
from .quic_adversary import (
    IsolatedLoopbackQuicServer,
    QuicSpoofAndReplayAttacker,
    QuicStage1Evaluator,
    assert_isolated_loopback,
)
from .stage3_evaluators import (
    LossReorderRecoverySweepEvaluator,
    RateLimitingEvaluationHarness,
    TokenRotationSweepEvaluator,
)

__all__ = [
    "DEFAULT_JITTER_PROFILES",
    "IsolatedLoopbackQuicServer",
    "IsolatedQuicTransportServer",
    "LossReorderRecoverySweepEvaluator",
    "NetworkImpairmentProxy",
    "ProtectedInitialAttacker",
    "QuicSpoofAndReplayAttacker",
    "QuicStage1Evaluator",
    "QuicStage2Evaluator",
    "RateLimitingEvaluationHarness",
    "TokenRotationSweepEvaluator",
    "assert_isolated_loopback",
]
