"""Red Engine adversarial QUIC packet crafter, amplification evaluator, and isolated loopback harness."""

from .quic_adversary import (
    IsolatedLoopbackQuicServer,
    QuicSpoofAndReplayAttacker,
    QuicStage1Evaluator,
    assert_isolated_loopback,
)

__all__ = [
    "IsolatedLoopbackQuicServer",
    "QuicSpoofAndReplayAttacker",
    "QuicStage1Evaluator",
    "assert_isolated_loopback",
]
