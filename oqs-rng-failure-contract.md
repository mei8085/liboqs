# liboqs 随机源故障契约分析：返回成功能否证明熵合格？

> 分析对象：本仓库（liboqs，分支 task/425）
> 分析范围：随机源选择与分发（`src/common/rand/`）、KEM 密钥生成/封装、SIG 密钥生成/签名的实际取随机数路径、各上游集成层的错误传播、公开 API 的返回码语义
> 核心问题：密码运算返回 `OQS_SUCCESS`，是否足以让应用确认底层随机源提供了合格熵，并阻止使用失效随机源产生的密钥？

---

## 0. 结论（TL;DR）

**不能。** 在当前接口契约下，`OQS_KEM_keypair()` / `OQS_KEM_encaps()` / `OQS_SIG_keypair()` / `OQS_SIG_sign()` 返回 `OQS_SUCCESS` 只承诺"计算流程跑完了"，**不承诺熵的来源有效或质量合格**。原因有三层：

1. **分发原语 `OQS_randombytes()` 是 `void` 函数**（`src/common/rand/rand.h:60`），语言层面就不存在"随机数获取失败"的返回通道。
2. **内置后端（system / OpenSSL）的失败处置是 `exit(EXIT_FAILURE)` 直接终止进程**，而不是返回错误码（`rand.c:72, 78, 92, 98, 104, 115, 121, 143`）。应用要么永远看不到失败（进程已死），要么看到成功——不存在"带错误码的失败返回"。
3. **自定义回调也是 `void` 签名**（`rand.h:46`），回调在机制上无法报告故障；而 mlkem-native / mldsa-native / HQC / SLH-DSA 等上游本具备的 fallible 错误路径，被 liboqs 集成层的"恒返回 0"垫片短路（`config_c.h:177-181`、`oqs_glue.c:15-18`、`slh_dsa_..._256f.c:39-43`）。因此**输出低质量、可预测、全零或陈旧字节的随机源，在每一层都与合格随机源不可区分，密钥照常产出并返回成功**。

应用仅靠返回值无法拦截失效随机源产生的密钥；需要回调侧的"宁停勿坏"契约、运行期健康自检、密钥成对一致性测试（PCT）等补偿措施，或按本文第 5 节演进到 fallible API。

---

## 1. 随机源选择与调用链的实际代码结构

### 1.1 分发层：一个进程级全局函数指针

`src/common/rand/rand.c` 的核心只有一个全局可变指针：

```c
// rand.c:38-41 —— 编译期决定默认后端
#ifdef OQS_USE_OPENSSL
static void (*oqs_randombytes_algorithm)(uint8_t *, size_t) = &OQS_randombytes_openssl;
#else
static void (*oqs_randombytes_algorithm)(uint8_t *, size_t) = &OQS_randombytes_system;
#endif

// rand.c:62-64 —— 所有算法实际调用的入口
OQS_API void OQS_randombytes(uint8_t *random_array, size_t bytes_to_read) {
    oqs_randombytes_algorithm(random_array, bytes_to_read);
}
```

三个控制接口：

| 接口 | 签名 | 行为 | 可观察返回值 |
|---|---|---|---|
| `OQS_randombytes_switch_algorithm` | 返回 `OQS_STATUS`（`rand.c:42-56`） | 按名字串在 system/OpenSSL 间切换；未知名字返回 `OQS_ERROR` | **仅校验名字串**，与熵质量无关 |
| `OQS_randombytes_custom_algorithm` | `void`（`rand.c:58-60`） | 直接覆写全局指针 | 无；**不校验 NULL**，注册 NULL 会在下次调用时空指针跳转 |
| `OQS_randombytes` | `void`（`rand.c:62-64`） | 间接调用当前指针 | 无任何失败通道 |

注意两点既有事实：

- 该指针是**普通全局变量，没有锁或原子保护**，运行期并发切换与密码调用构成数据竞争；`rand.h:29-31` 的 `@warning` 还明确说明 `switch_algorithm` 会覆盖此前注册的自定义算法。
- `OQS_init()`（`src/common/common.c:237-241`）不做任何 RNG 初始化或健康检查；库里也不存在任何 RNG 自检/健康测试代码（全树 grep 无 health/selftest 实现）。

### 1.2 内置后端：统一的"失败即终止进程"策略

`OQS_randombytes_system` 按平台编译，所有分支对硬故障的处置都是 `exit(EXIT_FAILURE)`：

| 平台/后端 | 代码位置 | 故障判定 | 故障处置 | 有无 stderr 信息 |
|---|---|---|---|---|
| Windows BCrypt | `rand.c:68-73` | `BCryptGenRandom != STATUS_SUCCESS` | `exit(EXIT_FAILURE)` | 无 |
| Windows CryptoAPI | `rand.c:75-81` | 获取上下文或 `CryptGenRandom` 失败 | `exit(EXIT_FAILURE)` | 无 |
| macOS | `rand.c:85-87` | `arc4random_buf` 本身**无返回值**，libc 内部保证不失败（否则阻塞/abort） | 不可表达 | — |
| 嵌入式（`OQS_EMBEDDED_BUILD`） | `rand.c:89-93` | 被调用即故障 | 打印两行提示后 `exit` | 有 |
| `getentropy` | `rand.c:95-106` | 任一 256 字节块调用返回非 0 | `exit(EXIT_FAILURE)` | 无 |
| `/dev/urandom` 回退 | `rand.c:108-125` | `fopen` 失败、短读、`ferror` | `perror` + `exit` | 有 |

OpenSSL 后端（`rand.c:128-146`）略复杂，但结论相同：先对 `RAND_status()` 做最多 4 次 `RAND_poll()` 重试，随后 `RAND_bytes` 一旦不返回 1，即打印 `"No OpenSSL randomness retrieved. DRBG available?"` 后 `exit(EXIT_FAILURE)`。注释直言其原因：*"because of void signature we have no other way to signal the problem"*（`rand.c:141-142`）。

**内置后端的契约是 fail-terminate（宁停勿坏），不是 fail-return。** 应用拿不到、也不需要处理 RNG 错误码——进程在错误码可能产生之前就已结束。但这也意味着把 liboqs 链接进不能接受 `exit()` 的宿主（数据库引擎、浏览器、RTOS 任务、共享库）时，该策略本身是一种可用性风险。

### 1.3 自定义回调：责任完全外包，且无故障通道

```c
// rand.h:38-46
OQS_API void OQS_randombytes_custom_algorithm(void (*algorithm_ptr)(uint8_t *, size_t));
```

回调签名是 `void`，因此：

- 回调**无法通过返回值报告失败**，它能选择的只有：正常返回（库无条件信任缓冲区内容）、自行 `abort()/exit()`、或 `longjmp` 到宿主的受控回收路径。
- 库不检查回调是否写满了请求长度、不检查输出是否全零/重复/陈旧——**短写、部分填充、恒定输出在机制上都不可检测**。
- `CONFIGURE.md:269-277` 对嵌入式构建的要求是"在调用密码 API 前必须注册自定义回调，否则所有密钥生成和签名操作都会失败"——其"失败"的实际形态是 `rand.c:89-93` 的进程退出，而不是错误码。

仓库内的两个真实用法印证了这一契约的薄弱：

- **Zephyr 示例**（`zephyr/samples/KEMs/src/main.c:24-28, 185`）：`zephyr_randombytes` 包装 `sys_rand_get()`，而后者在新版 Zephyr 中是带 `int` 返回值的 fallible API——**返回值被直接丢弃**，硬件 RNG 驱动故障会被静默吞掉。
- **fuzz 测试**（`tests/fuzz_test_kem.c:36-40, 57`）：`fuzz_rand` 用 libc `rand()` 逐字节填充，是确定性的低质熵源，但所有 KEM/SIG 运算在它之下照常返回成功——这从反面证明成功返回值不携带任何熵质量信息。

### 1.4 NIST KAT DRBG：确定性测试源，同样以 void 接入

`src/common/rand/rand_nist.c` 实现 AES-26-CTR DRBG（`DRBG_ctx` 为文件级静态状态，`rand_nist.c:32`），通过 `OQS_randombytes_custom_algorithm(&OQS_randombytes_nist_kat)` 注册（`tests/test_helpers.c:35`）。它确定性、永不失败、无新鲜熵输入，**只允许用于 KAT/测试路径**；一旦在生产代码中误注册，输出完全可预测而所有 API 依然返回成功。

### 1.5 算法层的三种集成模式

全树有 764 个文件触及 randombytes 符号，集成模式可归为三类：

**模式 A：PQClean 系，void 直连，无任何检查。**
`src/common/pqclean_shims/randombytes.h:8` 用 `#define randombytes OQS_randombytes` 把上游调用重定向到 void 入口。上游代码把调用当语句使用，无从检查：

```c
// src/kem/kyber/oldpqclean_kyber768_aarch64/kem.c:40,66
randombytes(sk + KYBER_SECRETKEYBYTES - KYBER_SYMBYTES, KYBER_SYMBYTES);
randombytes(buf, KYBER_SYMBYTES);
// src/sig/falcon/pqclean_falcon-512_clean/pqclean.c:60,177,192 同构
```

Kyber、Falcon、NTRU、Classic-McEliece 等大量算法属于此类。随机源若输出坏数据，算法层无任何感知或拦截点。

**模式 B：上游本是 fallible 设计，liboqs 垫片恒返回成功。** 这是最关键的一类，因为错误传播路径在上游确实存在，却在集成边界被掐断：

- **mlkem-native（ML-KEM）**：上游 `mlk_randombytes` 声明为 `MLK_MUST_CHECK_RETURN_VALUE` 且文档注明失败传播为 `MLK_ERR_RNG_FAIL`（`mlkem-native_ml-kem-768_ref/mlkem/src/randombytes.h:26-49`，错误码定义于 `mlkem_native.h:97`，值为 -3）。`mlk_kem_keypair`/`mlk_kem_enc` 中确实有错误分支（`mlkem/src/kem.c:291-295, 379-383`）。但 liboqs 的配置把它替换成：

  ```c
  // integration/liboqs/config_c.h:177-181
  static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len) {
      OQS_randombytes(ptr, len);
      return 0;   // 恒成功，上游 MLK_ERR_RNG_FAIL 分支在 liboqs 构建中不可达
  }
  ```

  随后 `kem_glue.c:45-48` 再把 mlkem-native 的宽错误集折叠为 `OQS_SUCCESS/OQS_ERROR` 两值。
- **mldsa-native（ML-DSA）**：同样的恒 0 垫片，`mldsa-native_ml-dsa-44_ref/integration/liboqs/config_c.h:182-186`。
- **HQC**：上游接口直接叫 `randombytes_fallible`（`pqc-hqc_hqc_shims/randombytes_fallible.h:28`，注明"must be backed by a secure RBG"），而 liboqs 实现（`oqs_glue.c:9-18`）带有一段直白的 TODO：

  > *"HQC's randombytes API is fallible ... OQS_randombytes is not fallible and will either mask the underlying failure or panic and exit. This makes it impossible to do a plug-and-play shim for randombytes."*

  实现即 `OQS_randombytes(out, outlen); return 0;`。
- **SLH-DSA 包装层**：`slh_randombytes` 调用 void 入口后 `return OQS_SUCCESS`（`src/sig/slh_dsa/wrappers/.../slh_dsa_sha3_512_prehash_sha2_256f.c:39-43`）。

**模式 C：derand  API，随机源责任整体上移。** `OQS_KEM_keypair_derand` / `OQS_KEM_encaps_derand`（`src/kem/kem.c:625-647`）及各 SIG 的 derand 变体接受调用方提供的种子，完全绕过 `OQS_randombytes`。此时熵合格与否 100% 是调用方的责任，库连"接触过随机源"都谈不上。

### 1.6 公开 API 层：透传与两值状态码

`OQS_KEM_keypair`（`kem.c:633-639`）、`OQS_SIG_keypair`（`sig.c:4143-4149`）等只是把函数指针的返回向上透传。`OQS_STATUS` 枚举（`src/common/common.h:147-154`）只有：

```c
OQS_ERROR = -1,
OQS_SUCCESS = 0,
OQS_EXTERNAL_LIB_ERROR_OPENSSL = 50,
```

**不存在 RNG/熵专属错误码**，也没有任何字段可以表达"密钥已生成但随机源健康状态未知"。此外，mlkem-native/mldsa-native 自带的密钥生成成对一致性测试（PCT，失败时返回 `MLK_ERR_PCT_FAIL`）在 liboqs 配置中**默认关闭**（`config_c.h:222` 的 `/* #define MLK_CONFIG_KEYGEN_PCT */`），密钥交付前没有独立的一致性闸门。

---

## 2. 分层诊断：随机源故障在各层能观察到什么

区分三种故障形态：**(a) 硬故障**（设备打开失败、驱动报错、DRBG 未就绪）；**(b) 静默坏输出**（全零、恒定、重复、短写、陈旧缓冲、低熵可预测——fuzz RNG 即属此类）；**(c) 配置错误**（未注册回调、误注册 KAT DRBG、运行期被覆盖）。

| 层次 | 内置后端 + 硬故障 (a) | 自定义回调 + 硬故障 (a) | 静默坏输出 (b) | 配置错误 (c) |
|---|---|---|---|---|
| 回调本身 | 不适用 | 无返回通道；仅能自行 abort/exit/longjmp | 不可自检，正常返回 | — |
| `OQS_randombytes` 分发（`rand.c:62-64`） | 不可达：进程已 `exit` | 不可感知（void） | 不可感知（void） | 嵌入式未注册→`exit`（`rand.c:89-93`）；注册 NULL→空指针崩溃 |
| PQClean 算法（模式 A） | 不可达 | 无检查点，继续计算 | 无检查点，继续计算 | 同上 |
| mlkem/mldsa/HQC/SLH（模式 B） | 不可达 | 上游错误分支存在但垫片恒返回 0，**分支不可达** | 同上，错误分支不会触发 | 同上 |
| PCT 闸门 | 默认关闭，不构成观察点 | 同左 | 能拦住部分计算损坏，**拦不住"自洽但低熵"的密钥** | — |
| `OQS_KEM/SIG_*` API | 不可达（进程终止） | 返回 `OQS_SUCCESS` | 返回 `OQS_SUCCESS`，产出弱密钥/弱密文/弱随机数签名 | 进程终止或崩溃 |
| 应用通过返回值可观察到的 | 仅有进程退出码 `EXIT_FAILURE`（且与其他退出原因不可区分）；部分路径有 stderr 文本 | **什么都观察不到** | **什么都观察不到** | 崩溃/退出，非错误码 |

关键推论：

1. **内置后端把"熵故障"转化为"进程死亡"，所以应用永远不会面对"带着坏密钥的成功返回"——但这不是返回值提供的保证，而是放弃返回的结果。** 一旦宿主用自定义回调替换后端（嵌入式、HSM、用户态沙箱均属常态），这层保护就消失了。
2. **自定义回调场景下，硬故障和静默坏输出在库内完全不可区分，二者都表现为 `OQS_SUCCESS`。** 上游精心设计的 `MLK_ERR_RNG_FAIL` 等错误码在 liboqs 构建中是死代码。
3. 输出侧没有任何统计健康检查；即使启用 PCT，PCT 验证的是公私钥数学一致性，**低熵但自洽的密钥（例如用全零种子确定性生成的 ML-KEM 密钥对）可以顺利通过 PCT**。
4. 签名算法的随机化（如 Falcon 的 nonce、SLH-DSA 的 `addrnd`，`..._256f.c:61,96`）同样取自该 void 通道；坏熵导致的是可预测随机数签名（k 值重用类风险），而签名 API 仍返回成功。

---

## 3. 返回码到底承诺了什么

### 3.1 `OQS_SUCCESS` 的实际承诺边界

对照代码，`OQS_SUCCESS` 能承诺的仅为：

- 入参非 NULL、算法已启用（`kem.c:634`、`sig.c:4144` 的显式检查）；
- 算法内部计算流程未触发其**可表达的**错误（内存分配失败、参数校验失败、PCT 失败——而 PCT 默认关闭）；
- 输出缓冲区被写入了符合格式的字节串。

它**不承诺**：

- 随机字节来自合格熵源、具备新鲜性/不可预测性/满长度；
- 自定义回调处于健康状态；
- 密钥具备其安全参数所暗示的熵强度。

`common.h:131-134` 要求导入实现把自有状态码翻译为 `OQS_SUCCESS/OQS_ERROR`，这一二值化在设计上就丢失了错误类别信息；而 RNG 故障由于 void 契约，连进入二值化的资格都没有（HQC glue 的 TODO 明确记录了这一结构性缺口）。

### 3.2 应用能否仅靠返回值阻止使用失效随机源产生的密钥？

**判定：不能。** 分场景：

- **内置后端**：失败时进程已终止，应用没有机会"检查返回值并拒绝密钥"——保障来自 `exit()` 而非返回码；若宿主拦截/替代了退出行为（例如自定义 `exit`、Windows 结构化异常、库被静态链接进无进程边界的组件），则保障失效。
- **自定义回调（问题的核心场景）**：回调没有失败返回通道，算法层检查点被恒 0 垫片短路，API 层只有二值状态码且无 RNG 类别。**无论随机源失效方式是硬故障还是输出坏数据，`OQS_KEM_keypair`/`OQS_SIG_keypair` 都会返回 `OQS_SUCCESS` 并交付密钥。** 应用仅凭返回值无法识别，更无法阻止该密钥进入后续封装/签名/持久化流程。

---

## 4. 故障影响面：弱密钥会流向哪里

- **KEM 密钥生成**：低熵种子 → 攻击者可枚举/重建私钥（ML-KEM/Kyber 的 d/z、NTRU、Falcon 种子等均经此通道）。
- **KEM 封装**：封装随机数可预测 → 共享秘密可被被动观察者恢复（`mlk_kem_enc` 的 coins，`kem.c:379-383`）。
- **SIG 密钥生成与签名**：弱密钥或可签名随机数（Falcon nonce、SLH-DSA addrnd）→ 密钥恢复或签名伪造风险。
- **全局单指针放大效应**：随机源是进程级单例，一次注册影响此后**所有算法、所有线程、所有密钥**；且无锁切换意味着故障可能在运行期被意外引入（`rand.h:29-31` 记载的覆盖语义）。
- **静默特性使审计困难**：无错误码、无计数器、无日志钩子（仅个别 exit 路径写 stderr），事后无法从库的状态判断某次密钥生成时的熵健康状况。

---

## 5. 保留既有调用兼容性的演进方案

目标：不破坏现有 ABI/API 与"内置后端宁停勿坏"的现行语义，让**愿意处理错误的新调用方**获得端到端的故障传播通道，旧调用方零改动继续工作。分四层推进。

### 5.1 阶段一（零风险）：契约文档化与头注释明确化

- 在 `rand.h` 中写明：`OQS_randombytes` 为 void，自定义回调对熵质量、满长度写入、线程安全承担全部责任；回调无法恢复时必须自行终止宿主，不得静默返回。
- 明确 `OQS_SUCCESS` 不构成熵合格证明；标记 `OQS_randombytes_nist_kat` 为测试专用。
- 在 `OQS_randombytes_custom_algorithm` 文档中补充 NULL 注册与运行期并发切换的风险。

### 5.2 阶段二（新增并行 API，旧 API 变为薄包装）

新增 fallible 原语与 v2 回调，**不改动任何现有符号的签名**：

```c
/* 新增：带错误通道的取随机数原语 */
OQS_API OQS_STATUS OQS_randombytes_ex(uint8_t *buf, size_t len);

/* 新增：fallible 回调注册；旧 void 注册保留并内部适配为"恒成功" */
typedef OQS_STATUS (*OQS_randombytes_callback_ex)(uint8_t *buf, size_t len);
OQS_API void OQS_randombytes_custom_algorithm_ex(OQS_randombytes_callback_ex cb);

/* 新增：健康/自检查询（见 5.4） */
OQS_API OQS_STATUS OQS_randombytes_selftest(void);
```

实现要点：

- 内部分发指针统一为 fallible 形态；内置后端把当前各 `exit()` 路径改为**返回 `OQS_ERROR`**。
- 旧 `OQS_randombytes` 保留原语义，实现为：调用 `OQS_randombytes_ex`，失败时 `exit(EXIT_FAILURE)`——旧调用方行为与现在逐字节一致。
- 旧 void 回调经适配器包装后恒返回成功，语义等同现状，但在头文件中显式说明该适配意味着放弃故障传播。
- 可配合 CMake 选项 `OQS_RNG_FAILURE_POLICY=exit|error`（默认 `exit`）让不能接受进程退出的宿主选择 error 策略。

### 5.3 阶段三（打通算法层错误传播）

- 将 5.2 节列举的恒 0 垫片（mlkem `config_c.h:177-181`、mldsa `config_c.h:182-186`、HQC `oqs_glue.c:15-18`、SLH `slh_randombytes`）改为调用 `OQS_randombytes_ex` 并透传非零码——上游 `MLK_ERR_RNG_FAIL`/`MLD_ERR_RNG_FAIL`/`randombytes_fallible` 路径本就存在，改动量小且有上游测试覆盖。
- 在 `OQS_STATUS` 枚举**末尾追加**（保持既有数值不变，C 枚举追加对 ABI 安全）：

  ```c
  OQS_RNG_ERROR = 51,   /* 紧随既有 50，SUCCESS/ERROR 数值不变 */
  ```

- 新增 `OQS_KEM_keypair_ex` / `OQS_KEM_encaps_ex` / `OQS_SIG_keypair_ex` / `OQS_SIG_sign_ex` 输出细粒度码；旧 API 把 `OQS_RNG_ERROR` 折叠为 `OQS_ERROR`（或按 failure policy 退出），旧调用方源码与二进制均不受影响。

### 5.4 阶段四（纵深防御：PCT 与健康自检）

- 默认启用 mlkem/mldsa 的 `MLK_CONFIG_KEYGEN_PCT`/`MLD_CONFIG_KEYGEN_PCT`（当前 `config_c.h:222` 注释关闭），让密钥交付前的成对一致性测试成为标配；对不支持 PCT 的算法在 `*_ex` 层补 encap/decap、sign/verify 往返自测。
- 提供 `OQS_randombytes_selftest()`：启动期已知答案测试（针对 DRBG 类后端）、重复填充去重、全零/定值检测；允许应用在密钥生成前主动调用，并可注册"健康状态变更"回调供嵌入式主机监控 RNG 硬件。
- 为全局指针的切换增加一次性初始化约束或内部互斥（仅保护切换路径，不影响热路径性能），消除并发切换的数据竞争。

### 5.5 兼容性矩阵

| 调用方类型 | 演进后行为 | 是否需要改动 |
|---|---|---|
| 只用内置后端、只调旧 API 的现有应用 | 与现状完全一致（失败仍 exit，成功仍二值码） | 否 |
| 已注册 void 自定义回调的应用 | 经适配器恒成功，语义同现状；文档提示其局限性 | 否 |
| 需要故障传播的新应用/嵌入式宿主 | 迁移到 `*_ex` API + fallible 回调 + 自检 | 渐进、可选 |
| KAT/fuzz 测试 | 继续使用 KAT DRBG 与 void 通道 | 否 |

---

## 6. 接口未改变时，调用方仍须承担的安全条件

在当前（未演进）接口下，以下条件无法由库兜底，必须由集成方/应用方显式保证：

1. **自定义回调的全量责任**：每次调用必须写满 `len` 字节新鲜输出，不得短写、复用陈旧缓冲或返回确定性数据；回调自身必须线程安全、不得与注册/切换并发。由于签名为 void，**回调检测到不可恢复故障时必须自行 `abort()/exit()` 或 `longjmp` 到受控终止路径，严禁静默返回**——这是当前唯一能阻止坏熵进入密钥生成的机制点。Zephyr 示例丢弃 `sys_rand_get` 返回值（`zephyr/samples/KEMs/src/main.c:24-28`）的做法必须修正为检查返回值并在失败时终止。
2. **注册时机与单例纪律**：在启动阶段、单线程内、任何密码 API 调用之前完成注册；运行期不调用 `OQS_randombytes_switch_algorithm`（会覆盖自定义回调，见 `rand.h:29-31`），不与密码调用并发切换全局指针。
3. **正确解读返回码**：`OQS_SUCCESS` 仅表示计算完成，**不得作为熵合格或密钥可信的判据**；应用需自行维护"随机源健康"这一独立于 OQS 返回码的状态量。
4. **宿主退出策略评估**：内置后端以 `exit(EXIT_FAILURE)` 处置 RNG 故障。若 liboqs 被链接进无进程边界或不能容忍退出的组件，必须改用自定义回调并自行实现等价的 fail-closed 策略，同时评估 OpenSSL 后端写 stderr 的副作用。
5. **derand API 的种子责任**：使用 `*_keypair_derand`/`*_encaps_derand` 时，种子的熵强度、一次性使用、用后 `OQS_MEM_cleanse` 清零全部由调用方负责；库不接触随机源，也就不提供任何相关保证。
6. **测试源隔离**：`OQS_randombytes_nist_kat` 等确定性 DRBG 仅限 KAT/CI；生产构建应通过代码审查或链接约束确保其不会被注册（可考虑符号可见性收紧作为辅助手段）。
7. **应用层补偿控制**：(a) 密钥生成后执行 PCT 或 encap/decap、sign/verify 往返自测后再放行密钥；(b) 对随机源做启动期已知答案测试与运行期健康监控（重复率、零值、超时、硬件 RNG 状态寄存器）；(c) 建立密钥轮换与撤销流程，作为随机源事后失效的最后防线。
8. **部署冒烟测试**：`OQS_EMBEDDED_BUILD` 下忘记注册回调的表现是首次取随机数时进程退出（`rand.c:89-93`）而非可处理错误，产线测试必须覆盖首次密钥生成路径，不能只测纯计算接口。
9. **输出缓冲卫生**：调用方无法观察短写，敏感缓冲区建议先初始化再传入，并在密钥生成失败或放弃时按 `OQS_MEM_secure_free` 路径清零。

---

## 7. 证据索引

| 主题 | 位置 |
|---|---|
| 默认后端选择与全局函数指针 | `src/common/rand/rand.c:38-41` |
| 算法切换（仅名字校验） | `src/common/rand/rand.c:42-56` |
| 自定义回调注册（void、无 NULL 校验、无锁） | `src/common/rand/rand.c:58-60`，`src/common/rand/rand.h:38-46` |
| void 分发入口 | `src/common/rand/rand.c:62-64` |
| 内置后端各平台 exit 处置 | `src/common/rand/rand.c:68-125` |
| OpenSSL 后端 poll 重试与 exit | `src/common/rand/rand.c:128-146` |
| 嵌入式未注册回调即 exit | `src/common/rand/rand.c:89-93`；`CONFIGURE.md:269-277` |
| PQClean void 重定向与无检查调用 | `src/common/pqclean_shims/randombytes.h:8`；`src/kem/kyber/oldpqclean_kyber768_aarch64/kem.c:40,66`；`src/sig/falcon/pqclean_falcon-512_clean/pqclean.c:60,177,192` |
| mlkem-native 恒成功垫片 | `src/kem/ml_kem/mlkem-native_ml-kem-768_ref/integration/liboqs/config_c.h:172-182` |
| mlkem-native 上游 RNG 错误路径（liboqs 下不可达） | 同目录 `mlkem/src/kem.c:291-295,379-383`；`mlkem/src/randombytes.h:26-49`；`mlkem/mlkem_native.h:97` |
| PCT 默认关闭 | 同目录 `integration/liboqs/config_c.h:208-222` |
| 错误集二值化折叠 | 同目录 `integration/liboqs/kem_glue.c:43-48` |
| mldsa-native 恒成功垫片 | `src/sig/ml_dsa/mldsa-native_ml-dsa-44_ref/integration/liboqs/config_c.h:177-187` |
| HQC fallible 接口与恒 0 实现（含官方 TODO） | `src/kem/hqc/pqc-hqc_hqc_shims/randombytes_fallible.h:17-28`；`.../oqs_glue.c:9-18` |
| SLH-DSA 恒成功包装 | `src/sig/slh_dsa/wrappers/prehash_sha3_512/slh_dsa_sha3_512_prehash_sha2_256f.c:39-43,61,96` |
| `OQS_STATUS` 无 RNG 类别 | `src/common/common.h:127-154` |
| KEM/SIG API 透传 | `src/kem/kem.c:625-663`；`src/sig/sig.c:4143-4181` |
| 切换覆盖自定义算法的警告 | `src/common/rand/rand.h:26-35` |
| NIST KAT 确定性 DRBG | `src/common/rand/rand_nist.c:32,62-103`；注册点 `tests/test_helpers.c:35` |
| 自定义回调吞掉驱动错误码的实例 | `zephyr/samples/KEMs/src/main.c:24-28,185` |
| 低质熵源下 API 照常成功的反证 | `tests/fuzz_test_kem.c:36-40,57` |
| `OQS_init` 不含 RNG 初始化/自检 | `src/common/common.c:237-241` |
