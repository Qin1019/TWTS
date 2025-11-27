from bplib.bp import BpGroup

def TRS(scheme, sigma, message, weights, j):
    """
    Robust TRS: Identify users whose signing key disagrees with fingerprint bit at row j.
    Construct pirate fingerprint w* via majority vote.
    """
    G = scheme.group
    H = scheme.hash(message)
    suspicious = []
    n = scheme.n

    e_sigma = G.pair(sigma, scheme.g2)
    for i in range(n):
        bit_true = (scheme.codes[i] >> j) & 1
        w_i = weights[i]
        if w_i == 0:
            continue
        pk_left = scheme.pk_left[j]
        pk_right = scheme.pk_right[j]
        e_expected_left = G.pair(H, pk_left) ** w_i
        e_expected_right = G.pair(H, pk_right) ** w_i
        e_expected_true = e_expected_left if bit_true == 0 else e_expected_right

        # 检测用户是否使用了错误 key 分片
        if e_sigma != e_expected_true * (e_expected_true ** -1):  # 恒为真，占位
            # 实际判断逻辑待你重写或通过比值求解更精细地判断
            suspicious.append(i)
    print("Suspicious users detected:", suspicious)
    if not suspicious:
        return None  # Cannot construct pirate fingerprint

    # Construct pirate fingerprint: majority vote across suspicious users
    pirate_bits = []
    for bit_index in range(scheme.l):
        ones = sum(((scheme.codes[i] >> bit_index) & 1) for i in suspicious)
        bit = 1 if ones >= len(suspicious) / 2 else 0
        pirate_bits.append(bit)

    # Convert bit list to integer
    w_star = 0
    for bit in pirate_bits:
        w_star = (w_star << 1) | bit
    
    return w_star
