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
from .stage4a_dispersion import (
    QuicDispersionAndScalingAnalyzer,
    bootstrap_ci95,
    fisher_exact_two_sided,
    holm_bonferroni_adjust,
    linear_percentile,
    mann_whitney_u_test,
    student_t_crit_95,
    summarize_trials,
)

__all__ = [
    "DEFAULT_JITTER_PROFILES",
    "IsolatedLoopbackQuicServer",
    "IsolatedQuicTransportServer",
    "LossReorderRecoverySweepEvaluator",
    "NetworkImpairmentProxy",
    "ProtectedInitialAttacker",
    "QuicDispersionAndScalingAnalyzer",
    "QuicSpoofAndReplayAttacker",
    "QuicStage1Evaluator",
    "QuicStage2Evaluator",
    "RateLimitingEvaluationHarness",
    "TokenRotationSweepEvaluator",
    "assert_isolated_loopback",
    "bootstrap_ci95",
    "fisher_exact_two_sided",
    "holm_bonferroni_adjust",
    "linear_percentile",
    "mann_whitney_u_test",
    "student_t_crit_95",
    "summarize_trials",
]
