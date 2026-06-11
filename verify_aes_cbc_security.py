#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
验证 AES-CBC 模式的两个安全性质 (对应 eHSM 中 sm4_cbc / aes-cbc 的封装方式)

eHSM 的 CBC 封装格式 (见 core/Enclave/key_operation.cpp / openssl_operation.cpp):
    cipherblob = [ 密文(PKCS#7 padding) || IV(16B) ]
特点:
    - CBC 模式 + PKCS#7 填充
    - 随机 IV 拼接在密文末尾
    - 没有 MAC / 没有认证标签 (这是关键, 与 GCM 不同)

本脚本用 AES-CBC 复现完全相同的封装方式, 实证两个场景:
  场景1: 第三方用自己的(错误)密钥解密这段密文
  场景2: 攻击者篡改密文后再解密
"""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

BLOCK = 16  # AES / SM4 block size = 128 bit


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """复现 eHSM 封装: 密文 || IV, CBC + PKCS#7"""
    iv = os.urandom(BLOCK)
    padder = PKCS7(BLOCK * 8).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    return ct + iv  # IV 拼在末尾, 与 eHSM 一致


def decrypt(key: bytes, blob: bytes) -> bytes:
    """复现 eHSM 解密: 取末尾 16B 作 IV, 其余作密文; CBC 解密 + 去填充"""
    ct, iv = blob[:-BLOCK], blob[-BLOCK:]
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = PKCS7(BLOCK * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()  # 去填充时校验 PKCS#7


def hexd(b: bytes) -> str:
    return b.hex()


def main():
    print("=" * 70)
    print(" AES-CBC 安全性验证 (封装方式与 eHSM 的 CBC 模式一致: 无 MAC)")
    print("=" * 70)

    key_owner = os.urandom(32)        # 数据真正拥有者的密钥
    plaintext = b"transfer 100 BTC to alice; balance=secret-data"

    blob = encrypt(key_owner, plaintext)
    print("\n[准备] 用拥有者密钥加密:")
    print("  明文      :", plaintext)
    print("  密文+IV   :", hexd(blob))
    print("  正确解密  :", decrypt(key_owner, blob))

    # ------------------------------------------------------------------
    # 场景 1: 第三方用自己的(错误)密钥解密
    # ------------------------------------------------------------------
    print("\n" + "-" * 70)
    print(" 场景1: 第三方用【自己的不同密钥】解密同一段密文")
    print("-" * 70)
    success = 0
    pad_error = 0
    garbage = 0
    TRIALS = 5000
    for _ in range(TRIALS):
        wrong_key = os.urandom(32)
        try:
            out = decrypt(wrong_key, blob)
            if out == plaintext:
                success += 1
            else:
                # 极小概率: 尾块凑巧通过了 PKCS#7 校验, 但内容是乱码
                garbage += 1
        except ValueError:
            # 去填充失败 -> 解密报错 (最常见结果)
            pad_error += 1

    print(f"  尝试 {TRIALS} 个随机错误密钥:")
    print(f"    - 解出正确明文        : {success}  (理论上为 0)")
    print(f"    - 解密直接报错(填充错) : {pad_error}  (约 255/256 的概率)")
    print(f"    - 未报错但解出乱码     : {garbage}  (约 1/256 概率凑巧过填充校验)")
    print("  结论: 用错误密钥【永远拿不到原文】。要么报错, 要么得到无意义的乱码,")
    print("        系统不会、也无法把乱码还原成真正的明文。")

    # 展示一次"乱码"长什么样 (强行跳过填充校验看看解密结果)
    wrong_key = os.urandom(32)
    ct, iv = blob[:-BLOCK], blob[-BLOCK:]
    raw = Cipher(algorithms.AES(wrong_key), modes.CBC(iv)).decryptor()
    garbage_out = raw.update(ct)
    print("  示例(错误密钥的原始解密字节, 未去填充):")
    print("   ", hexd(garbage_out))

    # ------------------------------------------------------------------
    # 场景 2: 攻击者篡改密文后再解密
    # ------------------------------------------------------------------
    print("\n" + "-" * 70)
    print(" 场景2: 攻击者篡改密文 (CBC 无认证, 篡改不会被检测!)")
    print("-" * 70)

    # 2a. 翻转 IV 中的某个 bit -> 可【精确、可控地】改写第一个明文块
    print("\n 2a) CBC 比特翻转攻击: 改 IV 即可精确控制第一个明文分组")
    # 第一明文块 = D(C0) XOR IV  =>  改 IV 的第 i 字节, 明文第 i 字节同样被 XOR
    target_pos = 0
    # 把明文第 0 字节从 't' 改成 'T' (即 XOR 上 ('t'^'T'))
    delta = plaintext[target_pos] ^ ord('X')  # 想把它变成 'X'
    tampered = bytearray(blob)
    iv_start = len(blob) - BLOCK
    tampered[iv_start + target_pos] ^= delta
    forged = decrypt(key_owner, bytes(tampered))
    print("    原始明文 :", plaintext)
    print("    篡改后   :", forged, "  <-- 攻击者把首字符精确改成了 'X'")
    print("    说明: 攻击者无需密钥, 仅靠改 IV 就【可预测地】改写了明文内容,")
    print("          解密方完全察觉不到, 还会当成合法数据使用。")

    # 2b. 随机篡改密文块 -> 解密结果不可控, 但也未必报错
    print("\n 2b) 随机篡改密文字节:")
    n_err, n_ok = 0, 0
    for _ in range(2000):
        t = bytearray(blob)
        pos = os.urandom(1)[0] % (len(blob) - BLOCK)  # 只改密文区, 不改 IV
        t[pos] ^= 0xFF
        try:
            decrypt(key_owner, bytes(t))
            n_ok += 1     # 解密"成功"(没报错), 但明文已被破坏
        except ValueError:
            n_err += 1    # 恰好填充被破坏 -> 报错
    print(f"    篡改 2000 次: 报错 {n_err} 次, 未报错但明文已损坏 {n_ok} 次")
    print("    说明: CBC 没有完整性校验, 部分篡改连'报错'都不会有,")
    print("          解密方会拿到一段被悄悄改动过的'明文'。")

    print("\n" + "=" * 70)
    print(" 总结")
    print("=" * 70)
    print(" 场景1 (换密钥解密) : 拿不到原文 —— 机密性成立。")
    print("                      但'解错'通常只表现为填充报错或乱码,")
    print("                      报错本身并不能用来证明密钥是否正确。")
    print(" 场景2 (篡改密文)   : CBC 模式【没有完整性/真实性保护】。")
    print("                      - 改 IV => 可精确控制第一个明文块 (比特翻转攻击)")
    print("                      - 改密文 => 明文被破坏, 且常常不会报错")
    print(" 安全建议: 若需要防篡改, 应使用 AES-GCM 等 AEAD 认证加密,")
    print("           或对 CBC 密文额外加 HMAC (Encrypt-then-MAC)。")


if __name__ == "__main__":
    main()
