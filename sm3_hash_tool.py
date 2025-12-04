import sys
import struct
import os
import time
import random
import subprocess
import tempfile

def rotl(x, n):
    """循环左移n位，确保结果为32位无符号整数"""
    return ((x << n) & 0xFFFFFFFF) | ((x >> (32 - n)) & 0xFFFFFFFF)

def p0(x):
    """SM3置换函数P0：x ^ (x <<< 9) ^ (x <<< 17)"""
    return x ^ rotl(x, 9) ^ rotl(x, 17)

def p1(x):
    """SM3置换函数P1：x ^ (x <<< 15) ^ (x <<< 23)"""
    return x ^ rotl(x, 15) ^ rotl(x, 23)

def ff(x, y, z, j):
    """SM3布尔函数FF_j：分两轮迭代（0-15轮/16-63轮）"""
    if j <= 15:
        return x ^ y ^ z
    else:
        return (x & y) | (x & z) | (y & z)

def gg(x, y, z, j):
    """SM3布尔函数GG_j：分两轮迭代（0-15轮/16-63轮）"""
    if j <= 15:
        return x ^ y ^ z
    else:
        return (x & y) | ((~x) & z)

def pad_message(data):
    """消息填充"""
    data_len = len(data)
    bit_len = data_len * 8
    padded = data + b'\x80'
    while len(padded) % 64 != 56:
        padded += b'\x00'
    padded += struct.pack('>Q', bit_len)
    return padded

def expand_group(group):
    """分组扩展"""
    W = [0] * 68
    W_prime = [0] * 64
    for i in range(16):
        W[i] = struct.unpack('>I', group[i * 4:(i + 1) * 4])[0]
    for i in range(16, 68):
        temp = W[i - 16] ^ W[i - 9] ^ rotl(W[i - 3], 15)
        temp = p1(temp)
        temp2 = rotl(W[i - 13], 7) ^ W[i - 6]
        W[i] = (temp ^ temp2) & 0xFFFFFFFF
    for i in range(64):
        W_prime[i] = (W[i] ^ W[i + 4]) & 0xFFFFFFFF
    return W, W_prime

def compress(iv, group):
    """压缩函数 - 修正版本"""
    A, B, C, D, E, F, G, H = iv
    W, W_prime = expand_group(group)
    for j in range(64):
        T_j = 0x79CC4519 if j <= 15 else 0x7A879D8A
        temp1 = rotl(A, 12)
        temp2 = rotl(T_j, j % 32)
        SS1_input = (temp1 + E + temp2) & 0xFFFFFFFF
        SS1 = rotl(SS1_input, 7)
        SS2 = SS1 ^ temp1
        TT1 = (ff(A, B, C, j) + D + SS2 + W_prime[j]) & 0xFFFFFFFF
        TT2 = (gg(E, F, G, j) + H + SS1 + W[j]) & 0xFFFFFFFF
        D = C
        C = rotl(B, 9)
        B = A
        A = TT1
        H = G
        G = rotl(F, 19)
        F = E
        E = p0(TT2) & 0xFFFFFFFF
    new_iv = [(A^iv[0]),(B^iv[1]),(C^iv[2]),(D^iv[3]),(E^iv[4]),(F^iv[5]),(G^iv[6]),(H^iv[7])]
    return [x & 0xFFFFFFFF for x in new_iv]

def sm3_hash(data):
    """SM3哈希主函数"""
    iv = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]
    padded_data = pad_message(data)
    for i in range(0, len(padded_data), 64):
        group = padded_data[i:i + 64]
        iv = compress(iv, group)
    return ''.join([f'{x:08x}' for x in iv])
def get_openssl_sm3(data, is_file=False, file_path=""):
    """调用OpenSSL获取标准SM3哈希值"""
    try:
        if is_file:
            cmd = ["openssl", "dgst", "-sm3", file_path]
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, check=True)
        else:
            # 用临时文件避免命令行编码问题
            with tempfile.NamedTemporaryFile(delete=False, mode='wb') as f:
                f.write(data)
                temp_file = f.name
            cmd = ["openssl", "dgst", "-sm3", temp_file]
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, check=True)
            os.unlink(temp_file)  # 删除临时文件
        # 解析OpenSSL输出（格式："SM3(xxx)= 哈希值"）
        output = result.stdout.strip()
        return output.split("= ")[1] if "= " in output else output
    except subprocess.CalledProcessError as e:
        print(f"⚠️ OpenSSL命令执行失败：{e.stderr}", file=sys.stderr)
        return ""
    except Exception as e:
        print(f"⚠️ 获取OpenSSL结果异常：{str(e)}", file=sys.stderr)
        return ""