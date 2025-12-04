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

    def verify_standard_cases():
        """验证标准用例"""
        print("=" * 60)
        print(" SM3算法标准用例验证")
        print("=" * 60)
        standard_cases = [
            ("", "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"),
            ("abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
            ("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
             "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")
        ]
        all_passed = True
        for i, (input_str, expected) in enumerate(standard_cases, 1):
            data = input_str.encode('utf-8')
            result = sm3_hash(data)
            openssl_result = get_openssl_sm3(data, is_file=False)
            print(f"\n用例{i}: '{input_str if input_str else '空字符串'}'")
            print(f"  自研结果: {result}")
            print(f"  预期结果: {expected}")
            print(f"  OpenSSL结果: {openssl_result}")
            custom_correct = (result == expected)
            openssl_match = (result == openssl_result) if openssl_result else False
            if custom_correct and openssl_match:
                print("  ✅ 通过 (与预期和OpenSSL一致)")
            else:
                print("  ❌ 失败")
                all_passed = False
        return all_passed

    def verify_boundary_cases():
        """验证边界用例"""
        print("\n" + "=" * 60)
        print(" SM3算法边界用例验证")
        print("=" * 60)
        temp_files = []
        boundary_cases = [
            ("空文件", b"", "temp_empty.txt", True),
            ("1字节输入", b"a", "temp_1byte.txt", False),
            ("56字节输入", b"a" * 56, "temp_56byte.txt", False),
            ("1024字节输入", b"x" * 1024, "temp_1024byte.txt", False)
        ]
        # 创建临时文件
        for case_name, data, filename, _ in boundary_cases:
            with open(filename, "wb") as f:
                f.write(data)
            temp_files.append(filename)
        empty_hash = sm3_hash(b"")
        all_passed = True
        for i, (case_name, data, filename, same_as_empty) in enumerate(boundary_cases, 1):
            print(f"\n用例{i}: {case_name}")
            with open(filename, "rb") as f:
                file_data = f.read()
            result = sm3_hash(file_data)
            openssl_result = get_openssl_sm3(file_data, is_file=True, file_path=filename)
            print(f"  自研结果: {result}")
            print(f"  OpenSSL结果: {openssl_result}")
            if same_as_empty:
                if result == empty_hash and result == openssl_result:
                    print("  ✅ 通过 (与空字符串哈希一致)")
                else:
                    print("  ❌ 失败")
                    all_passed = False
            else:
                if result == openssl_result:
                    print("  ✅ 通过 (与OpenSSL一致)")
                else:
                    print("  ❌ 失败")
                    all_passed = False
        # 清理临时文件
        for filename in temp_files:
            if os.path.exists(filename):
                os.remove(filename)
        return all_passed

    def collision_resistance_test():
        """抗碰撞性测试"""
        print("\n" + "=" * 60)
        print(" SM3算法抗碰撞性测试")
        print("=" * 60)
        print("生成10000组随机输入（长度16-256字节），检查哈希碰撞...")
        hash_map = {}
        collision_found = False
        start_time = time.time()
        for i in range(10000):
            length = random.randint(16, 256)
            data = os.urandom(length)
            hash_value = sm3_hash(data)
            if hash_value in hash_map:
                collision_found = True
                break
            hash_map[hash_value] = data
        end_time = time.time()
        if collision_found:
            print("❌ 发现碰撞！")
            print(f"  输入1（前16字节）: {hash_map[hash_value][:16].hex()}")
            print(f"  输入2（前16字节）: {data[:16].hex()}")
            print(f"  共同哈希值: {hash_value}")
        else:
            print(f"✅ 未发现碰撞 (测试10000组，耗时{end_time - start_time:.2f}秒)")
        return not collision_found

    def avalanche_effect_test():
        """雪崩效应测试"""
        print("\n" + "=" * 60)
        print("⚡ SM3算法雪崩效应测试")
        print("=" * 60)
        original_data = b"sm3_avalanche_test_input_data_for_better_diffusion"
        original_hash = sm3_hash(original_data)
        print(f"原始数据长度: {len(original_data)} 字节")
        print(f"原始哈希: {original_hash}")
        original_bin = bin(int(original_hash, 16))[2:].zfill(256)
        # 测试不同比特位置
        test_positions = [
            (0, 0), (0, 7),  # 开头字节
            (10, 1),  # 中间位置
            (len(original_data) // 2, 4),  # 正中间
            (len(original_data) - 1, 7)  # 最后字节
        ]
        diff_counts = []
        passed_count = 0
        for i, (byte_pos, bit_pos) in enumerate(test_positions, 1):
            if byte_pos >= len(original_data):
                continue
            # 翻转指定比特
            modified_data = bytearray(original_data)
            modified_data[byte_pos] ^= (1 << bit_pos)
            modified_data = bytes(modified_data)
            modified_hash = sm3_hash(modified_data)
            modified_bin = bin(int(modified_hash, 16))[2:].zfill(256)
            # 计算差异比特数
            diff_count = sum(1 for a, b in zip(original_bin, modified_bin) if a != b)
            diff_counts.append(diff_count)
            status = "✅ 通过" if diff_count >= 128 else "❌ 失败"
            if diff_count >= 128:
                passed_count += 1
            print(f"测试{i}: 翻转字节{byte_pos:2d}的位{bit_pos} -> 差异比特数: {diff_count:3d} {status}")
        # 统计
        avg_diff = sum(diff_counts) / len(diff_counts) if diff_counts else 0
        print(f"\n 统计: 测试{len(diff_counts)}次，通过{passed_count}次，平均差异{avg_diff:.1f}位")
        if avg_diff >= 128:
            print("雪崩效应测试: ✅ 通过")
        else:
            print("雪崩效应测试: ❌ 失败")
        return avg_diff >= 128

    def performance_test():
        """性能测试"""
        print("\n" + "=" * 60)
        print("⏱SM3算法性能测试")
        print("=" * 60)
        # 6种测试输入大小（字节）
        test_sizes = [16, 1024, 10 * 1024, 100 * 1024, 1024 * 1024, 10 * 1024 * 1024]
        results = []
        print("测试不同大小输入的哈希计算性能...")
        for size in test_sizes:
            test_data = os.urandom(size)  # 生成随机测试数据
            times = []
            # 运行10次
            for _ in range(10):
                start = time.perf_counter()
                sm3_hash(test_data)
                end = time.perf_counter()
                times.append((end - start) * 1000)  # 转毫秒
            # 去最大最小，算平均
            sorted_times = sorted(times)
            avg_time = sum(sorted_times[1:-1]) / (len(sorted_times) - 2)
            # 计算吞吐量（MB/s）
            throughput = (size / (1024 * 1024)) / (avg_time / 1000) if avg_time > 0 else 0
            # 格式化输入大小（B→KB/MB）
            if size < 1024:
                size_str = f"{size}B"
            elif size < 1024 * 1024:
                size_str = f"{size // 1024}KB"
            else:
                size_str = f"{size // (1024 * 1024)}MB"
            results.append(
                {"size": size_str, "avg_time_ms": round(avg_time, 2), "throughput_mb_s": round(throughput, 2)})
        # 输出表格
        print("\n性能测试结果:")
        print(f"{'输入大小':<10} {'平均耗时(ms)':<15} {'吞吐量(MB/s)':<15}")
        print("-" * 45)
        for res in results:
            print(f"{res['size']:<10} {res['avg_time_ms']:<15} {res['throughput_mb_s']:<15}")
        return results
def command_line_tool():
    """命令行工具"""
    if len(sys.argv) < 3:
        print("用法:")
        print("  python sm3_tool.py -s <字符串> [--encoding <编码>]")
        print("  python sm3_tool.py -f <文件路径>")
        print("  python sm3_tool.py --verify  (运行完整验证)")
        print("\n示例:")
        print("  python sm3_tool.py -s \"abc\"")
        print("  python sm3_tool.py -f test.txt")
        print("  python sm3_tool.py -s \"中文\" --encoding gbk")
        return

    if sys.argv[1] == "-s":
        # 字符串哈希
        input_str = sys.argv[2]
        encoding = "utf-8"
        if len(sys.argv) > 3 and sys.argv[3] == "--encoding":
            encoding = sys.argv[4]
        data = input_str.encode(encoding)
        result = sm3_hash(data)
        openssl_result = get_openssl_sm3(data, is_file=False)
        print(f"输入字符串: {input_str}")
        print(f"SM3哈希值: {result}")
        if openssl_result:
            print(f"OpenSSL验证: {openssl_result}")
            print("✅ 与OpenSSL结果一致" if result == openssl_result else "❌ 与OpenSSL结果不一致")

    elif sys.argv[1] == "-f":
        # 文件哈希
        file_path = sys.argv[2]
        if not os.path.exists(file_path):
            print(f"错误: 文件不存在: {file_path}")
            return
        with open(file_path, "rb") as f:
            data = f.read()
        result = sm3_hash(data)
        openssl_result = get_openssl_sm3(data, is_file=True, file_path=file_path)
        print(f"输入文件: {file_path}")
        print(f"文件大小: {len(data)} 字节")
        print(f"SM3哈希值: {result}")
        if openssl_result:
            print(f"OpenSSL验证: {openssl_result}")
            print("✅ 与OpenSSL结果一致" if result == openssl_result else "❌ 与OpenSSL结果不一致")

    elif sys.argv[1] == "--verify":
        # 完整验证
        run_complete_verification()

    else:
        print("错误: 未知参数")
        command_line_tool()

def run_complete_verification():
    """运行完整验证"""
    print("SM3算法完整验证")
    print("=" * 60)
    start_time = time.time()
    # 运行所有测试
    standard_passed = verify_standard_cases()
    boundary_passed = verify_boundary_cases()
    collision_passed = collision_resistance_test()
    avalanche_passed = avalanche_effect_test()
    performance_results = performance_test()
    total_time = time.time() - start_time
    # 输出总结
    print("\n" + "=" * 60)
    print(" 验证总结")
    print("=" * 60)
    print(f"标准用例验证: {'✅ 通过' if standard_passed else '❌ 失败'}")
    print(f"边界用例验证: {'✅ 通过' if boundary_passed else '❌ 失败'}")
    print(f"抗碰撞性测试: {'✅ 通过' if collision_passed else '❌ 失败'}")
    print(f"雪崩效应测试: {'✅ 通过' if avalanche_passed else '❌ 失败'}")
    print(f"性能测试: ✅ 完成")
    print(f"\n总耗时: {total_time:.2f} 秒")
    if all([standard_passed, boundary_passed, collision_passed, avalanche_passed]):
        print("\n 所有验证通过！SM3算法实现正确。")
    else:
        print("\n 部分验证失败，请检查算法实现。")

def main():
    if len(sys.argv) > 1:
        # 命令行模式
        command_line_tool()
    else:
        # 交互模式
        print("SM3哈希算法实现")
        print("=" * 40)
        print("1. 计算字符串哈希")
        print("2. 计算文件哈希")
        print("3. 运行完整验证")
        print("4. 退出")
        choice = input("\n请选择操作 (1-4): ").strip()
        if choice == "1":
            input_str = input("请输入字符串: ")
            encoding = input("请输入编码 (默认utf-8): ").strip() or "utf-8"
            data = input_str.encode(encoding)
            print(f"\nSM3哈希值: {sm3_hash(data)}")
        elif choice == "2":
            file_path = input("请输入文件路径: ")
            if not os.path.exists(file_path):
                print("错误: 文件不存在")
                return
            with open(file_path, "rb") as f:
                data = f.read()
            print(f"\n文件大小: {len(data)} 字节")
            print(f"SM3哈希值: {sm3_hash(data)}")
        elif choice == "3":
            run_complete_verification()
        elif choice == "4":
            return
        else:
            print("错误: 无效选择")

if __name__ == "__main__":
    main()
