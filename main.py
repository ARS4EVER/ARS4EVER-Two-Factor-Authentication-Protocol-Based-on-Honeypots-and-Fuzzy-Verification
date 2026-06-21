#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一石二鸟双因子身份认证协议 - 主入口
基于论文 "Two Birds with One Stone" 方案设计
"""

import argparse
import logging
import sys
import time

from auth_system import (
    CryptoCore, 
    SmartCard, 
    AuthenticationServer,
    TypoValidationError,
    ServerSideCheckError,
    CardSuspendedError
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)


def demo_full_authentication():
    """演示完整的双因子认证流程"""
    print("\n" + "="*60)
    print("  一石二鸟双因子身份认证协议演示")
    print("="*60)
    
    # 初始化密码学引擎和服务器
    crypto = CryptoCore()
    server = AuthenticationServer(crypto, n_0=256, m_0=10)
    
    print("\n[步骤 1] 用户注册")
    username = "alice"
    password = "secure_password_123"
    entropy_b = "high_entropy_secret_string_for_demo_2024"
    
    h0_b_pw = crypto.H0_to_int(entropy_b.encode() + password.encode())
    t_reg = int(time.time())
    
    card = server.register_user(username, h0_b_pw, t_reg)
    card.activate_card(entropy_b)
    print(f"  ✓ 用户 {username} 注册成功")
    print(f"  ✓ 智能卡已激活")
    
    print("\n[步骤 2] 用户登录")
    try:
        # Phase 1: 客户端生成登录请求
        print("  客户端生成登录请求...")
        login_packet, u_client = card.generate_login_request(username, password)
        print("  ✓ 登录请求生成成功")
        
        # Phase 2: 服务端处理登录请求
        print("  服务端处理登录请求...")
        challenge = server.process_login(login_packet)
        print("  ✓ 服务端挑战生成成功")
        
        # Phase 3: 客户端处理挑战
        print("  客户端处理服务端挑战...")
        confirm_payload, client_session_key = card.process_challenge(
            challenge, u_client, username, password
        )
        print("  ✓ 客户端确认生成成功")
        
        # Phase 4: 服务端完成验证
        print("  服务端完成最终验证...")
        server_session_key = server.finalize_verification(confirm_payload)
        print("  ✓ 服务端验证完成")
        
        # 验证会话密钥一致
        if client_session_key == server_session_key:
            print(f"\n[成功] 认证完成！")
            print(f"  会话密钥: {client_session_key.hex()[:16]}...")
        else:
            print("\n[失败] 会话密钥不一致！")
            
    except TypoValidationError as e:
        print(f"\n[失败] 本地验证失败: {e}")
    except ServerSideCheckError as e:
        print(f"\n[失败] 服务端验证失败: {e}")
    except CardSuspendedError as e:
        print(f"\n[失败] 卡片已锁定: {e}")


def demo_honeyword_detection():
    """演示蜜罐密码检测机制"""
    print("\n" + "="*60)
    print("  蜜罐密码检测机制演示")
    print("="*60)
    
    crypto = CryptoCore()
    server = AuthenticationServer(crypto, n_0=256, m_0=3)  # 设置较小的阈值便于演示
    
    # 用户注册
    username = "bob"
    password = "my_secret_password"
    entropy_b = "high_entropy_secret_string_that_is_long_enough_for_security_bob_2024"
    
    h0_b_pw = crypto.H0_to_int(entropy_b.encode() + password.encode())
    t_reg = int(time.time())
    
    card = server.register_user(username, h0_b_pw, t_reg)
    card.activate_card(entropy_b)
    
    print(f"\n[步骤 1] 用户 {username} 注册成功")
    
    # 模拟攻击者窃取卡片
    extracted_params = card.read_public_parameters()
    print(f"\n[步骤 2] 模拟攻击者窃取卡片参数")
    print(f"  攻击者提取到: N_i, A_i, mask_a_i, y, n_0, b")
    
    # 攻击者尝试不同的密码
    print("\n[步骤 3] 攻击者尝试破解密码...")
    attack_passwords = ["password1", "123456", "qwerty"]
    
    for i, attacker_pw in enumerate(attack_passwords, 1):
        print(f"\n  尝试 #{i}: 使用密码 '{attacker_pw}'")
        
        # 攻击者构造恶意登录请求
        u_attacker = crypto.generate_random_exponent()
        c_1 = pow(crypto.g, u_attacker, crypto.p)
        y_1 = pow(extracted_params["y"], u_attacker, crypto.p)
        
        h0_b_pw_attacker = crypto.H0_to_int(extracted_params["b"].encode() + attacker_pw.encode())
        k_wrong = extracted_params["N_i"] ^ h0_b_pw_attacker
        
        a_i = extracted_params["mask_a_i"] ^ extracted_params["A_i"]
        
        # 构造混淆身份
        import hashlib
        mask_cid = hashlib.sha256(str(c_1).encode() + str(y_1).encode()).digest()
        cid_i = crypto.xor_bytes(username.encode(), mask_cid)
        
        # 构造 CAK_i
        a_i_bytes = a_i.to_bytes((a_i.bit_length() + 7) // 8 or 1, byteorder='big')
        k_wrong_bytes = k_wrong.to_bytes(32, byteorder='big')
        plain_cak = a_i_bytes + k_wrong_bytes
        keystream_cak = crypto.H3_kdf(str(y_1).encode() + str(c_1).encode(), len(plain_cak))
        cak_i = crypto.xor_bytes(plain_cak, keystream_cak)
        
        # 计算完整性哈希
        m_i_input = str(y_1).encode() + k_wrong_bytes + cid_i + cak_i
        m_i = hashlib.sha256(m_i_input).hexdigest()
        
        # 构造登录请求
        from auth_system.data import LoginRequestPacket
        malicious_packet = LoginRequestPacket(c_1=c_1, cid_i=cid_i, cak_i=cak_i, m_i=m_i)
        
        try:
            server.process_login(malicious_packet)
            print("  ✓ 登录成功（攻击者猜对了密码！）")
        except ServerSideCheckError as e:
            print(f"  ✗ 蜜罐检测触发: {e}")
        except CardSuspendedError as e:
            print(f"  ✗ 账户已锁定: {e}")
            break


def demo_local_password_change():
    """演示本地密码修改功能"""
    print("\n" + "="*60)
    print("  本地密码修改功能演示")
    print("="*60)
    
    crypto = CryptoCore()
    
    # 创建卡片
    entropy_b = "high_entropy_string_for_password_demo"
    old_password = "old_password_123"
    new_password = "new_secure_password_456"
    
    h0_b_pw_old = crypto.H0_to_int(entropy_b.encode() + old_password.encode())
    n_i = 123456 ^ h0_b_pw_old
    
    h0_id = crypto.H0_to_int("charlie".encode())
    fuzzy_idx = (h0_id ^ h0_b_pw_old) % 256
    a_i_fuzzy = crypto.H0_to_int(fuzzy_idx.to_bytes(32, byteorder='big'))
    a_i = 789012
    mask_a_i = a_i_fuzzy ^ a_i
    
    card = SmartCard(
        n_i=n_i,
        a_i_fuzzy=a_i_fuzzy,
        mask_a_i=mask_a_i,
        y_server=987654,
        n_0=256,
        crypto_engine=crypto
    )
    
    card.activate_card(entropy_b)
    print(f"\n[步骤 1] 卡片已激活")
    
    print("\n[步骤 2] 修改密码...")
    print(f"  旧密码: {old_password}")
    print(f"  新密码: {new_password}")
    
    result = card.change_password_locally("charlie", old_password, new_password)
    
    if result:
        print("  ✓ 密码修改成功")
        
        # 验证新密码可以使用
        print("\n[步骤 3] 验证新密码...")
        verify_result = card.verify_local_typos("charlie", new_password)
        if verify_result:
            print("  ✓ 新密码验证成功")
        else:
            print("  ✗ 新密码验证失败")
    else:
        print("  ✗ 密码修改失败")


def main():
    parser = argparse.ArgumentParser(description='一石二鸟双因子身份认证协议演示')
    parser.add_argument('--demo', choices=['auth', 'honeyword', 'password', 'all'], 
                        default='auth', help='演示模式')
    parser.add_argument('--test', action='store_true', help='运行测试')
    args = parser.parse_args()
    
    logger.info(f"启动演示程序，模式: {args.demo}")
    
    if args.test:
        print("运行测试...")
        import subprocess
        result = subprocess.run([sys.executable, '-m', 'pytest', 'tests/', '-v'], 
                               capture_output=True, text=True)
        print(result.stdout)
        if result.stderr:
            print("错误:", result.stderr)
        return
    
    if args.demo == 'auth' or args.demo == 'all':
        demo_full_authentication()
    
    if args.demo == 'honeyword' or args.demo == 'all':
        demo_honeyword_detection()
    
    if args.demo == 'password' or args.demo == 'all':
        demo_local_password_change()
    
    print("\n" + "="*60)
    print("  演示完成")
    print("="*60)


if __name__ == '__main__':
    main()
