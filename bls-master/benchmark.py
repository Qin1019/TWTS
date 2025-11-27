import json
import csv
import time
import random
from petlib.bn import Bn

from bls.scheme import TraceableBLS
from bls.tracing import TRS
from bls.utils import FCTrace

def benchmark():
    ns = [64, 256, 512, 1024, 2048, 4096]
    results = []

    for n in ns:
        print(f"\n--- Running benchmark for n = {n} ---")
        scheme = TraceableBLS(n)
        weights = [random.randint(1, 5) for _ in range(n)]
        total_weight = sum(weights)
        threshold = total_weight // 2

        # 随机选择一行 j 用于签名
        j = random.randint(0, scheme.l - 1)
        message = f"Test message for n={n}".encode()

        # 随机选择不定数量叛徒
        max_traitors = max(1, int(n * 0.7))
        num_traitors = random.randint(1, max_traitors)
        traitors = random.sample(range(n), num_traitors)
        traitor_weight = sum(weights[i] for i in traitors)
        coalition_type = "large" if traitor_weight >= threshold else "small"

        # 生成部分签名
        partials = []
        partial_times = []
        for i in range(n):
            start = time.perf_counter()
            if i in traitors:
                # 叛徒：翻转第 j 位指纹码，使用错误的密钥片段签名
                original_bit = (scheme.codes[i] >> j) & 1
                fake_bit = 1 - original_bit
                sk = scheme.sk_right[j] if fake_bit == 1 else scheme.sk_left[j]
                H = scheme.hash(message)
                
                # 确保权重是正确的类型
                w = weights[i]
                if isinstance(w, int):
                    w = Bn.from_num(w)
                
                # 正确的签名计算方式
                exp = (sk * w) % scheme.order
                sig_i = exp * H  # 标量乘法
            else:
                sig_i = scheme.partial_sign(i, j, message, weights[i])
            end = time.perf_counter()
            partials.append(sig_i)
            partial_times.append(end - start)

        # 聚合签名
        t0 = time.perf_counter()
        sigma = scheme.aggregate(partials)
        t1 = time.perf_counter()
        aggregation_time = t1 - t0

        # 验证签名（应为 False）
        t0 = time.perf_counter()
        valid = scheme.verify(sigma, message, j, weights)
        t1 = time.perf_counter()
        verification_time = t1 - t0

        # 启动 TRS + FCTrace
        t0 = time.perf_counter()
        try:
            w_star = TRS(scheme, sigma, message, weights, j)
            if w_star is not None:
                traced = FCTrace(w_star, scheme.tk)
                success = any(t in traced for t in traitors)
                pirate_fingerprint = format(w_star, f'0{scheme.l}b')
            else:
                traced = []
                pirate_fingerprint = "?"
                success = False
        except Exception as e:
            print(f"Error in TRS/FCTrace: {e}")
            traced = []
            pirate_fingerprint = "?"
            success = False
        t1 = time.perf_counter()
        tracing_time = t1 - t0

        print(f"n={n}, traitors={traitors}, traced={traced}, success={success}, coalition={coalition_type}")
        print(f"Verification result: {valid} (should be False)")

        results.append({
            "n": n,
            "num_traitors": num_traitors,
            "traitor_weight": traitor_weight,
            "threshold": threshold,
            "coalition_type": coalition_type,
            "avg_partial_time": sum(partial_times) / len(partial_times),
            "aggregation_time": aggregation_time,
            "verification_time": verification_time,
            "tracing_time": tracing_time,
            "traced": traced,
            "traitors": traitors,
            "success": success,
            "pirate_fingerprint": pirate_fingerprint,
            "verification_result": valid
        })

    # 保存结果
    with open("results.json", "w") as jf:
        json.dump(results, jf, indent=2)

    with open("results.csv", "w", newline='') as cf:
        writer = csv.writer(cf)
        header = [
            "n", "num_traitors", "traitor_weight", "threshold", "coalition_type",
            "avg_partial_time", "aggregation_time", "verification_time", "tracing_time",
            "success", "pirate_fingerprint", "traced", "traitors", "verification_result"
        ]
        writer.writerow(header)
        for r in results:
            writer.writerow([
                r["n"], r["num_traitors"], r["traitor_weight"], r["threshold"], r["coalition_type"],
                r["avg_partial_time"], r["aggregation_time"], r["verification_time"], r["tracing_time"],
                r["success"], r["pirate_fingerprint"], ";".join(map(str, r["traced"])), 
                ";".join(map(str, r["traitors"])), r["verification_result"]
            ])

    print("\n✅ Benchmark complete. Results saved to results.json and results.csv.")

if __name__ == "__main__":
    benchmark()
