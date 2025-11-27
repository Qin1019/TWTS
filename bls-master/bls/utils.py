import math
import random

def FCGen(n, epsilon, delta):
    """
    Fingerprint Code generation algorithm.
    Given n, epsilon, delta, compute code length ℓ and return codebook and tracing key.
    For simplicity, use ℓ = ceil(alpha * ln(2n/delta)) with alpha=50 (heuristic).
    Returns: (codes, tracing_key) where codes is a list of n unique ℓ-bit codes.
    """
    if n <= 1:
        l = 1
    else:
        alpha = 50  # code length scaling factor (example heuristic)
        denom = delta if delta > 0 else 1e-9
        l = math.ceil(alpha * math.log(2 * n / denom))
    # Generate n unique fingerprint codes of length l bits
    codes = set()
    while len(codes) < n:
        code = random.getrandbits(l)
        codes.add(code)
    codes = list(codes)
    # Tracing key (tk) is the codebook itself
    tk = codes.copy()
    return codes, tk

def FCTrace(w_star, tk):
    """
    Tracing algorithm.
    Given a pirated fingerprint w_star and the tracing key tk (codebook),
    identify one or more traitor user indices.
    Return a list of indices of nearest codewords.
    """
    codes = tk
    min_dist = None
    traitors = []
    for i, code in enumerate(codes):
        # Hamming distance between w_star and code
        dist = bin(w_star ^ code).count('1')
        if min_dist is None or dist < min_dist:
            min_dist = dist
            traitors = [i]
        elif dist == min_dist:
            traitors.append(i)
    return traitors
