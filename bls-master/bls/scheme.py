from bls.utils import FCGen
from bplib.bp import BpGroup
import random
from petlib.bn import Bn
import os

class TraceableBLS:
    def __init__(self, n, epsilon=2**-30, delta=0.15):
        """
        Initialize the traceable weighted BLS scheme.
        Generate fingerprint codes and private/public keys.
        """
        # Initialize bilinear group
        self.group = BpGroup()  # pairing groups G1, G2, GT
        self.g1 = self.group.gen1()  # generator for G1
        self.g2 = self.group.gen2()  # generator for G2
        self.order = self.group.order()  # group order
        self.hash = self.group.hashG1  # hash function to G1

        # Generate fingerprint codes for n users
        
        codes, tk = FCGen(n, epsilon, delta)
        self.codes = codes  # list of fingerprint code integers per user
        self.tk = tk       # tracing key (we store codebook as tk)
        self.n = n
        self.l = codes[0].bit_length()  # code length (ℓ)

        # Generate secret keys (left/right) for each row and public keys in G2
        self.sk_left = []
        self.sk_right = []
        self.pk_left = []
        self.pk_right = []
        
        for i in range(self.l):
            # 使用安全的随机数生成方法
            sk_l = self._generate_random_scalar()
            sk_r = self._generate_random_scalar()
            
            self.sk_left.append(sk_l)
            self.sk_right.append(sk_r)
            
            # Public keys: g2^sk
            self.pk_left.append(sk_l * self.g2)
            self.pk_right.append(sk_r * self.g2)
            
        print(f"Successfully generated {self.l} key pairs")

    def _generate_random_scalar(self):
        """生成一个安全的随机标量"""
        try:
            # 方法1: 使用群的随机数生成
            return self.order.random()
        except:
            try:
                # 方法2: 使用系统随机数
                rand_bytes = os.urandom(32)
                scalar = Bn.from_binary(rand_bytes) % self.order
                # 确保不为0
                if scalar == 0:
                    scalar = Bn.from_num(1)
                return scalar
            except:
                # 方法3: 使用更简单的方法
                # 生成一个较小的随机数然后转换
                rand_int = random.getrandbits(256) % int(self.order)
                if rand_int == 0:
                    rand_int = 1
                return Bn.from_num(rand_int)

    def partial_sign(self, user_index, j, message, weight=1):
        """
        Compute partial signature for user 'user_index' at row j on message.
        Uses H(message)^(sk_{i,j} * weight).
        """
        H = self.hash(message)  # element of G1
        bit = (self.codes[user_index] >> j) & 1
        if bit == 0:
            sk = self.sk_left[j]
        else:
            sk = self.sk_right[j]
        
        # 确保 weight 是 Bn 类型
        if isinstance(weight, int):
            weight = Bn.from_num(weight)
        
        # 计算指数：sk * weight mod order
        exp = (sk * weight) % self.order
        
        # 标量乘法：H^exp
        sig_i = exp * H
        return sig_i

    def aggregate(self, partials):
        """
        Aggregate partial signatures (elements of G1) into a full signature.
        Signature = sum of partials in G1.
        """
        if not partials:
            return None
        sigma = partials[0]
        for sig in partials[1:]:
            sigma = sigma + sig
        return sigma

    def verify(self, sigma, message, j, weights):
        """
        Verify the aggregated signature for message, given row j and user weights.
        Check e(sigma, g2) == e(H(message), ∏ pk_{i,j}^{w_i}).
        """
        try:
            H = self.hash(message)
            
            # 初始化为None，累积公钥
            pk_sum = None
            
            for i in range(self.n):
                if weights[i] != 0:
                    bit = (self.codes[i] >> j) & 1
                    if bit == 0:
                        pk = self.pk_left[j]
                    else:
                        pk = self.pk_right[j]
                    
                    # 确保 weight 是正确的类型
                    w = weights[i]
                    if isinstance(w, int):
                        w = Bn.from_num(w)
                    
                    weighted_pk = w * pk
                    
                    if pk_sum is None:
                        pk_sum = weighted_pk
                    else:
                        pk_sum = pk_sum + weighted_pk
            
            # 如果没有有效的权重，验证失败
            if pk_sum is None:
                print("Warning: No valid weights found in verification")
                return False
            
            # Bilinear pairing check
            left = self.group.pair(sigma, self.g2)
            right = self.group.pair(H, pk_sum)
            return left == right
            
        except Exception as e:
            print(f"Error in verify: {e}")
            return False
