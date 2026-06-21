# 一石二鸟双因子身份认证协议

基于 IEEE TDSC 2018 论文《Fuzzy Verifiers for Resilient Password Authentication》的工业级模块化 Python 实现。

## 项目简介

本项目完整复现了 Ding Wang 与 Ping Wang 提出的"模糊验证器 + 蜜罐密码"协同架构，解决了传统双因子认证方案中"本地自主改密"与"抗智能卡丢失攻击"难以同时满足的矛盾。

## 核心安全特性

| 指标 | 特性说明 | 相关模块 |
|------|---------|---------|
| **C1** | 无密码验证表 | 服务器只存储绑定信息，无任何密码相关哈希项 |
| **C2** | 密码友好性 | 用户可在智能卡本地无服务端交互地自由改密 |
| **C3** | 无密码泄露 | 特权管理员也无法获取用户明文密码 |
| **C4** | 抗智能卡丢失攻击 | 即使卡被物理提取，攻击者也无法高效离线破解 |
| **C5** | 抵抗已知攻击 | 完美抵抗重放、平行会话、去同步等攻击 |
| **C9** | 即时本地容错检测 | Typo错误在本地卡端直接拦截，不消耗网络资源 |
| **C10** | 双向身份鉴别 | 用户与服务器互证合法性 |
| **C11** | 用户匿名性 | 通信过程中身份经会话掩码混淆，无法追踪 |
| **C12** | 完美前向安全性 | 长期密钥泄露不影响历史会话的安全性 |
| **C13** | 持久化存储 | SQLite 数据库支持，支持用户数据和会话持久化 |
| **C14** | 安全审计 | 完整的审计日志记录，便于安全监控和追溯 |

## 目录结构

```
身份认证/
├── __init__.py                # 包初始化文件
├── crypto_core.py             # 密码学核心原语模块
├── data_types.py              # 数据类型与异常类定义
├── smart_card.py              # 智能卡模拟模块
├── server_core.py             # 服务端认证核心（内存版本）
├── server_core_persistent.py  # 服务端认证核心（持久化版本）
├── network_channel.py         # 网络信道模拟
├── persistence.py             # SQLite 数据库持久化模块
├── config.py                  # 配置管理模块
├── smart_card_utils.py        # 智能卡序列化与存储工具
├── main.py                    # 主程序与完整测试套件
├── example_1_basic_usage.py   # 示例1: 基本使用场景
├── example_2_attack_detection.py  # 示例2: 攻击检测与蜜罐防御
├── example_3_password_change.py   # 示例3: 本地密码修改
├── run_all_examples.py        # 运行所有示例
├── 论文分析与认证方案实现.md  # 深度技术分析文档
└── README.md                  # 本文件
```

## 环境要求

- **Python 3.7+**
- 无第三方依赖（仅使用 Python 标准库）

## 快速开始

### 1. 运行完整测试

```bash
python main.py
```

这将执行包含注册、登录、Typo 检测、蜜罐攻击模拟、本地改密等所有 6 个场景的完整安全测试。

### 2. 运行实际应用场景示例

```bash
# 运行基本使用示例（注册、登录流程）
python example_1_basic_usage.py

# 运行攻击检测示例（智能卡丢失后的蜜罐防御）
python example_2_attack_detection.py

# 运行本地改密示例（无需服务器交互）
python example_3_password_change.py

# 或运行所有示例
python run_all_examples.py
```

### 3. 预期输出

程序会显示每个场景的执行过程，最终输出测试摘要：

```
================================================================================
示例 1: 基本使用场景
================================================================================

[步骤 1] 初始化系统组件

[步骤 2] 用户注册
  用户 ID: zhang_san
  ✓ 用户注册成功

[步骤 3] 保存智能卡
  ✓ 智能卡已保存

[步骤 4] 用户登录
  ✓ 登录成功！双向认证完成
  会话密钥 (hex): 55b88f218a6d6d99...
```

## 模块详解

### 1. crypto_core.py (密码学核心)

**功能**：提供 RFC 3526 Oakley Group 2 标准的 1024-bit 大素数群 Diffie-Hellman 运算及多用途哈希函数簇。

**核心类**：`CryptoCore`

**主要方法**：
- `H0_to_int(data: Union[bytes, str]) -> int`：SHA-256 哈希，投射到整数域
- `H1_hash(data: bytes) -> str`：报文完整性签名
- `H2_hash(data: bytes) -> str`：会话防抵赖签名
- `H3_kdf(key_material: bytes, target_len: int) -> bytes`：HKDF-Expand 简化密钥导出
- `generate_random_exponent() -> int`：生成安全的群内随机素数阶指数

**代码位置**：[crypto_core.py](file:///c:/Users/25689/Desktop/身份认证/crypto_core.py)

### 2. data_types.py (数据类型定义)

**功能**：定义强类型传输契约与自定义异常体系。

**数据类**：
- `RegistrationPayload`：注册期静态因子
- `LoginRequestPacket`：登录网络鉴别包
- `ServerChallengeResponse`：服务端挑战响应
- `ClientConfirmationPayload`：客户端确认令牌

**异常类**：
- `CryptoCoreError`：密码学模块错误
- `DataValidationError`：数据验证错误
- `AuthenticationError`：身份鉴别基础异常
- `TypoValidationError`：本地 Typo 检测失败
- `CardSuspendedError`：账户挂起
- `ServerSideCheckError`：服务端校验失败
- `SmartCardError`：智能卡异常
- `AuthenticationServerError`：服务端异常
- `NetworkChannelError`：网络信道异常

**代码位置**：[data_types.py](file:///c:/Users/25689/Desktop/身份认证/data_types.py)

### 3. smart_card.py (智能卡模拟)

**功能**：模拟受 Type III+ 对手模型保护的物理智能卡，提供本地 Typo 检测与自主改密。

**核心类**：`SmartCard`

**核心机制**：
- **模糊验证器**：故意降低验证精度，将密码空间划分为 n0 个等价类（默认 256）
- **本地改密**：无需服务器交互，安全更新卡内存储

**主要方法**：
- `activate_card(entropy_b: str)`：激活卡片，注入高熵因子 b
- `verify_local_typos(id_val: str, pw_val: str) -> bool`：本地 Typo 检测
- `generate_login_request(id_val: str, pw_val: str) -> Tuple[LoginRequestPacket, int]`：生成登录请求
- `process_challenge(...)`：处理服务端挑战
- `change_password_locally(...)`：本地自主改密

**代码位置**：[smart_card.py](file:///c:/Users/25689/Desktop/身份认证/smart_card.py)

### 4. server_core.py (服务端核心 - 内存版本)

**功能**：实现中央认证服务器，支持无验证表运行与蜜罐密码追踪。

**核心类**：`AuthenticationServer`

**核心安全逻辑**：
- 蜜罐联动机制：当智能卡丢失后，攻击者的在线尝试会被记录到 Honey List，达到阈值后账户挂起
- 会话管理：支持会话超时清理与最大并发限制

**代码位置**：[server_core.py](file:///c:/Users/25689/Desktop/身份认证/server_core.py)

### 5. server_core_persistent.py (服务端核心 - 持久化版本)

**功能**：支持 SQLite 数据库持久化的认证服务器，具备完整的审计功能。

**核心类**：`AuthenticationServer`（继承自内存版本）

**新增特性**：
- 用户数据持久化存储
- 会话持久化存储
- 安全审计日志记录
- 系统统计信息查询

**代码位置**：[server_core_persistent.py](file:///c:/Users/25689/Desktop/身份认证/server_core_persistent.py)

### 6. persistence.py (持久化存储)

**功能**：提供 SQLite 数据库抽象层，支持用户数据、会话和审计日志的持久化存储。

**核心类**：`DatabaseManager`

**主要方法**：
- `save_user(user)`：保存/更新用户
- `get_user(id_val)`：获取用户
- `save_session(session)`：保存会话
- `get_session(session_id)`：获取会话
- `log_audit_event(...)`：记录审计日志
- `get_audit_logs(...)`：查询审计日志
- `get_statistics()`：获取系统统计
- `backup_database()`：创建数据库备份

**代码位置**：[persistence.py](file:///c:/Users/25689/Desktop/身份认证/persistence.py)

### 7. config.py (配置管理)

**功能**：提供环境变量、配置文件和默认配置支持。

**核心类**：`ConfigManager`

**配置项**：
- `DatabaseConfig`：数据库路径、备份设置
- `SecurityConfig`：n0、m0、会话超时、最大会话数
- `APIConfig`：主机、端口、调试模式、CORS设置
- `LoggingConfig`：日志级别、文件路径

**代码位置**：[config.py](file:///c:/Users/25689/Desktop/身份认证/config.py)

### 8. smart_card_utils.py (智能卡工具)

**功能**：提供智能卡的序列化、导出、导入和本地存储功能。

**核心类**：
- `ExportedSmartCard`：可导出的智能卡数据结构
- `SmartCardStorage`：智能卡本地存储管理器
- `ClientHelper`：客户端辅助工具类，简化登录流程

**代码位置**：[smart_card_utils.py](file:///c:/Users/25689/Desktop/身份认证/smart_card_utils.py)

### 9. network_channel.py (网络信道模拟)

**功能**：模拟不可信的公共网络，支持报文拦截、篡改与统计功能。

**核心类**：`NetworkChannel`

**主要方法**：
- `transmit_login_request(packet)`：中转登录请求
- `transmit_challenge(challenge)`：中转挑战响应
- `get_statistics()`：获取信道状态统计

**代码位置**：[network_channel.py](file:///c:/Users/25689/Desktop/身份认证/network_channel.py)

### 10. main.py (主程序与测试)

**功能**：完整的测试运行器与 6 个安全场景的自动化测试。

**测试场景**：
- 场景 A：用户注册
- 场景 B：本地 Typo 检测
- 场景 C：正常登录握手
- 场景 D：蜜罐防御与攻击模拟
- 场景 E：挂起账户保护
- 场景 F：本地密码更改

**代码位置**：[main.py](file:///c:/Users/25689/Desktop/身份认证/main.py)

## 工作原理

### 1. 模糊验证器机制

**原理**：通过引入模运算降低验证器的密码学精度，将庞大的密码空间均匀划分为 n0 个等价类。当攻击者物理提取卡内数据后，离线字典攻击只能识别出等价类集合，无法定位真实密码。

**数学表达**：
```
fuzzy_idx = (H0(ID_i) XOR H0(b || PW_i)) mod n0
A_i = H0(fuzzy_idx)
```

### 2. 蜜罐密码联动

**原理**：当攻击者使用等价类中的错误密码在线尝试时，服务端会检测到物理特征匹配但密钥不匹配的现象，将其记录到 Honey List。当达到 m0（默认 10）个不同的错误密钥时，账户自动挂起。

### 3. 协议流程

#### 注册阶段
1. 用户选择 ID、PW，生成智能卡高熵因子 b
2. 服务器生成随机盐值 a_i，计算卡端存储参数
3. 发放物理智能卡

#### 登录阶段
1. **客户端**：输入 ID 和 PW，本地 Typo 检测 → 生成混淆登录包
2. **服务端**：验证物理因子与密钥 → 签发挑战
3. **客户端**：验证服务端 → 生成确认包
4. **服务端**：最终验证 → 生成共享会话密钥

## 配置参数

在初始化 `AuthenticationServer` 时可配置以下安全参数：

| 参数名 | 默认值 | 说明 |
|--------|--------|------|
| `n0` | 256 | 模糊验证器的等价类数量 |
| `m0` | 10 | 触发账户挂起的蜜罐阈值 |
| `session_timeout` | 300 | 会话超时时间（秒） |
| `max_sessions` | 100 | 最大并发会话数 |

## 实际应用场景使用案例

### 案例 1：企业内部认证系统

**场景描述**：企业需要为员工提供安全的双因素认证，支持离线改密，并在智能卡丢失时能够检测和阻止攻击。

```python
from crypto_core import CryptoCore
from server_core_persistent import AuthenticationServer
from persistence import DatabaseManager
from smart_card_utils import SmartCardStorage, ClientHelper

# 初始化服务器（生产环境配置）
crypto = CryptoCore()
db_manager = DatabaseManager(db_path="enterprise_auth.db")
server = AuthenticationServer(
    crypto, 
    n0=256,      # 等价类数量
    m0=5,        # 蜜罐阈值，企业环境可设置更低
    session_timeout=1800,  # 30分钟会话超时
    max_sessions=1000,     # 支持1000并发会话
    db_manager=db_manager
)

# 创建智能卡存储
card_storage = SmartCardStorage(storage_dir="employee_cards")

# 创建客户端助手
client_helper = ClientHelper(crypto, card_storage)

# 员工注册流程
employee_id = "zhangsan@company.com"
password = "Secure@Work2024!"
b_secret = "EmployeeCardSecret123"  # 由IT部门生成并写入物理卡

# 计算密码哈希
h0_b_pw = crypto.H0_to_int(b_secret.encode() + password.encode())
t_reg = int(time.time())

# 注册并获取智能卡
smart_card = server.register_user(employee_id, h0_b_pw, t_reg, ip_address="192.168.1.100")
smart_card.activate_card(b_secret)

# 保存智能卡到文件（模拟物理卡发放）
card_storage.save_card(smart_card, f"card_{employee_id}", b_secret)

# 员工登录流程（使用客户端助手）
session_key = client_helper.login(
    card_id=f"card_{employee_id}",
    user_id=employee_id,
    password=password,
    channel=network_channel  # 实际应用中为网络连接
)

if session_key:
    print(f"登录成功！会话密钥: {session_key.hex()}")
else:
    print("登录失败")

# 本地改密（员工出差时）
new_password = "NewSecure@Work2024!"
smart_card.change_password_locally(employee_id, password, new_password)
card_storage.save_card(smart_card, f"card_{employee_id}", b_secret)
```

### 案例 2：金融交易安全认证

**场景描述**：银行需要为客户提供安全的在线交易认证，要求即使智能卡丢失也无法被攻击。

```python
from crypto_core import CryptoCore
from server_core_persistent import AuthenticationServer
from persistence import DatabaseManager

# 初始化银行认证服务器
crypto = CryptoCore()
db_manager = DatabaseManager(db_path="bank_auth.db")
server = AuthenticationServer(
    crypto,
    n0=512,        # 更高的等价类数量，提高安全性
    m0=3,          # 金融场景更严格的蜜罐阈值
    session_timeout=300,  # 5分钟超时，更短更安全
    max_sessions=5000,
    db_manager=db_manager
)

# 客户开户注册
customer_id = "622202********1234"  # 脱敏后的银行卡号
password = "Bank@Pass123!"
b_secret = generate_high_entropy_secret()  # 银行系统生成

h0_b_pw = crypto.H0_to_int(b_secret.encode() + password.encode())
smart_card = server.register_user(customer_id, h0_b_pw, int(time.time()))
smart_card.activate_card(b_secret)

# 模拟智能卡丢失后的攻击检测
# 攻击者提取卡内数据
extracted_data = smart_card.read_public_parameters()

# 创建伪造智能卡
fake_card = SmartCard(
    n_i=extracted_data["N_i"],
    a_i_fuzzy=extracted_data["A_i"],
    mask_a_i=extracted_data["mask_a_i"],
    y_server=extracted_data["y"],
    n_0=extracted_data["n_0"],
    crypto_engine=crypto
)
fake_card.activate_card(extracted_data["b"])

# 攻击者尝试多种候选密码（蜜罐防御会检测到）
for attempt in range(3):
    try:
        fake_pw = f"GuessPassword{attempt}!"
        login_pkt, _ = fake_card.generate_login_request(customer_id, fake_pw)
        server.process_login(login_pkt)
    except Exception as e:
        print(f"攻击被检测: {e}")

# 账户被自动挂起
user = db_manager.get_user(customer_id)
assert user.suspended == True, "账户应该被挂起"

# 银行客服验证身份后解除挂起
server.unsuspend_user(customer_id)
```

### 案例 3：IoT 设备认证

**场景描述**：IoT 设备需要安全的身份认证，支持离线操作和远程管理。

```python
from crypto_core import CryptoCore
from server_core_persistent import AuthenticationServer
from persistence import DatabaseManager
from smart_card_utils import SmartCardStorage

# 初始化 IoT 认证服务器
crypto = CryptoCore()
db_manager = DatabaseManager(db_path="iot_auth.db")
server = AuthenticationServer(
    crypto,
    n0=128,        # IoT 设备资源受限，使用较小的等价类
    m0=5,
    session_timeout=7200,  # 2小时会话
    max_sessions=10000,
    db_manager=db_manager
)

# 设备注册
device_id = "iot_device_001"
device_key = "DeviceSecretKey123"
password = "IoT@Secure2024"

h0_b_pw = crypto.H0_to_int(device_key.encode() + password.encode())
smart_card = server.register_user(device_id, h0_b_pw, int(time.time()))
smart_card.activate_card(device_key)

# 保存到设备存储
card_storage = SmartCardStorage(storage_dir="iot_cards")
card_storage.save_card(smart_card, device_id, device_key)

# 设备定期认证
def device_authenticate(device_id, password):
    card, key = card_storage.load_card(device_id, crypto)
    
    # 本地验证
    if not card.verify_local_typos(device_id, password):
        return None
    
    # 生成登录请求
    login_pkt, u_client = card.generate_login_request(device_id, password)
    
    # 发送到服务器（通过MQTT/HTTP）
    challenge = server.process_login(login_pkt)
    
    # 处理挑战
    confirm_pkt, session_key = card.process_challenge(challenge, u_client, device_id, password)
    
    # 最终验证
    server_key = server.finalize_verification(confirm_pkt)
    
    return session_key if session_key == server_key else None
```

## 安全模型

### Type III+ 对手模型

本方案针对以下强大的对手能力进行设计：

- **C-1**：完全控制公共通信信道，可窃听、拦截、篡改、插入、删除任意报文
- **C-2**：可通过侧信道提取智能卡内所有静态秘密，或通过恶意读卡器窃取密码（但不同时发生）
- **C-3**：可获取此前会话的临时密钥
- **C-4**：可获取服务器长期私钥与完整数据库
- **C-01**：可离线穷举低熵 ID 与 PW 的组合
- **C-02**：可直接获取用户真实身份

### Zipf 定律密码分布

方案考虑了真实密码分布的非均匀性（符合 Zipf 定律），安全证明在攻击者拥有巨大优势的情况下依然有效。

## 技术细节

### 密码学参数

- **群参数**：RFC 3526 Oakley Group 2，1024-bit MODP
- **素数阶**：q = (p - 1) / 2，其中 p 为群模数
- **生成元**：g = 2
- **哈希函数**：SHA-256

### 鲁棒性增强

- 所有模块增加了输入参数验证
- 异常处理机制完善
- 服务端会话管理与超时清理
- 网络信道报文完整性校验
- 状态检查防止无效操作
- 数据库大整数支持（使用 BLOB 存储）

## 进一步阅读

- 详细的技术分析与论文解读请参考：[论文分析与认证方案实现.md](file:///c:/Users/25689/Desktop/身份认证/论文分析与认证方案实现.md)
- 原论文：Ding Wang, Ping Wang. "Fuzzy Verifiers for Resilient Password Authentication", IEEE Transactions on Dependable and Secure Computing (TDSC), 2018.

## 许可证

本项目仅用于学术研究和学习用途。

## 贡献

欢迎提交问题和改进建议！

---

**注意**：这是一个教育和研究项目，虽然经过了详细的安全设计，但在生产环境使用前请进行全面的安全评估。
