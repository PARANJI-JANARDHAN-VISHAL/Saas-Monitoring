import math
from typing import Dict, Optional

# Configuration defaults for lambda smoothing factors
# Transcribed from Section III-E of IEEE Access 2026 paper:
# w in {30m, 1h, 2h, 8h, 1d, 7d, 30d, 90d}
LAMBDA_CONFIG = {
    "30m": 0.5,
    "1h": 0.4,
    "2h": 0.3,
    "8h": 0.2,
    "1d": 0.1,
    "7d": 0.05,
    "30d": 0.02,
    "90d": 0.01,
}

WINDOW_SECONDS = {
    "30m": 1800.0,
    "1h": 3600.0,
    "2h": 7200.0,
    "8h": 28800.0,
    "1d": 86400.0,
    "7d": 604800.0,
    "30d": 2592000.0,
    "90d": 7776000.0,
}


def get_effective_lambda(window: str, delta_t_sec: float) -> float:
    """Computes continuous-time interval-adjusted smoothing factor:

        alpha_w = 1 - exp(-lambda_w * delta_t / T_w)

    This is an engineering adaptation of the paper's discrete update rule
    (Eq. 3: EWMA_t = lambda_w * r_t + (1 - lambda_w) * EWMA_{t-1}) so irregular
    high-frequency bursts (delta_t << T_w) do not prematurely overwrite historical
    baselines. Note: when delta_t == T_w, alpha_w = 1 - exp(-lambda_w), which
    is strictly less than lambda_w (approximating lambda_w only for small lambda_w).
    """
    nominal_lambda = LAMBDA_CONFIG.get(window, 0.4)
    win_sec = WINDOW_SECONDS.get(window, 3600.0)
    ratio = max(0.0, float(delta_t_sec)) / win_sec
    alpha = 1.0 - math.exp(-nominal_lambda * ratio)
    return min(1.0, max(1e-12, alpha))


def calculate_new_ewma(
    current_rate: float,
    previous_ewma: float,
    lambda_val: float,
    delta_t_sec: Optional[float] = None,
    window: Optional[str] = None,
) -> float:
    """Calculates EWMA_new = lambda * current_rate + (1 - lambda) * previous_ewma.

    If delta_t_sec is provided, adjusts lambda dynamically for elapsed time to
    prevent rapid burst updates from prematurely overwriting long-term baselines.
    """
    effective_lambda = lambda_val
    if delta_t_sec is not None and window is not None and window in WINDOW_SECONDS:
        effective_lambda = get_effective_lambda(window, delta_t_sec)
    return (effective_lambda * current_rate) + ((1.0 - effective_lambda) * previous_ewma)


def update_all_ewma_windows(
    current_rate: float,
    previous_ewma_dict: Dict[str, float],
    delta_t_sec: Optional[float] = None,
) -> Dict[str, float]:
    """Updates all EWMA windows using the current rate and configured lambdas."""
    new_ewma = {}
    for window, lambda_val in LAMBDA_CONFIG.items():
        prev_val = previous_ewma_dict.get(window, current_rate)  # Cold start uses current rate
        new_ewma[window] = calculate_new_ewma(
            current_rate, prev_val, lambda_val, delta_t_sec=delta_t_sec, window=window
        )
    return new_ewma


def initialize_ewma_windows(initial_rate: float) -> Dict[str, float]:
    """Initializes EWMA windows for a new user (cold start)."""
    return {window: initial_rate for window in LAMBDA_CONFIG.keys()}
