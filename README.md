# Bitwarden Hello Bridge（实验性）

这是一个只面向 Windows 的轻量原型，用来让 Bitwarden 浏览器扩展在完整桌面客户端未运行时，通过 Windows Hello 解锁。

它直接复用 `clients-main/apps/desktop/desktop_native/biometric`，因此与本源码快照中的以下内容保持一致：

- Windows Credential Manager 目标 `BitwardenBiometricsV2/<userId>`；
- Windows Hello `KeyCredentialManager` 签名挑战；
- 持久化凭据 V1/V2 解封格式及 V1 到 V2 的延迟迁移。

bridge 进程第一次解锁某个账号时没有桌面端已缓存的临时密钥，必须调用 Windows Hello 签名 API。Windows 11 24H2 及更新系统上，项目使用 `RequestSignForWindowAsync` 将该提示绑定到认证开始时的浏览器前台窗口；旧系统才回退到 Bitwarden 上游的不可靠聚焦兼容逻辑。首次成功后，上游模块会在进程内保存 DPAPI 保护的临时密钥，后续解锁使用同样能绑定前台窗口的验证 API。

浏览器通信同时支持新版 **SDK IPC**（Noise 加密通道 + CBOR RPC：`DiscoverRequest`、`GetBiometricsStatus`、`UnlockBiometrics`、`AuthenticateBiometrics`，兼容 `2026.11.1` 及以上浏览器扩展以及开启 `biometrics-sdk-ipc` 的环境）和旧版协议（Chrome/Firefox Native Messaging、RSA-OAEP-SHA1 会话协商 + AES-256-CBC/HMAC-SHA256，兼容旧版本扩展）。

## 安全边界

- 原型不会保存、记录或在命令行显示解封后的 UserKey。
- UserKey 只在一次请求期间存在于进程内存中，发送给扩展前通过会话密钥加密。
- 安装脚本复制官方 manifest 的 `allowed_origins`/`allowed_extensions`，不会放宽可调用扩展列表。
- 此项目链接 GPL-3.0 的 Bitwarden 桌面原生代码，因此本项目也标记为 GPL-3.0-only。

## 构建和测试

在本目录运行：

```powershell
cargo test
cargo build --release
```

输出文件：

```text
target\release\bitwarden-hello-bridge.exe
```

## 首次注册

必须在最终使用的 Windows 用户、电脑和 Bitwarden 账号上完成：

1. 启动官方 Bitwarden 桌面端，并登录实际使用的账号（官方云或自建服务均可）。
2. 启用 Windows Hello，并关闭“应用重启时要求主密码”。
3. 完全退出、重新启动桌面端，确认该账号能在没有先输入主密码的情况下通过 Hello 解锁。
4. 找到该账号的 Bitwarden `userId`，运行只读探测：

   ```powershell
   .\target\release\bitwarden-hello-bridge.exe probe <user-id>
   ```

   预期 `windowsHelloAvailable` 和 `persistentCredentialPresent` 都为 `true`。

5. 验证新 EXE 能复用桌面端创建的 Windows Hello 凭据：

   ```powershell
   .\target\release\bitwarden-hello-bridge.exe test-unlock <user-id>
   ```

   该命令会弹出 Windows Hello，只报告恢复到的密钥长度，不显示密钥。

## 注册到一个浏览器

先关闭 Bitwarden 桌面端。以下命令只替换所选浏览器的 `com.8bit.bitwarden` 注册，并保存原注册值以便恢复：

```powershell
powershell -ExecutionPolicy Bypass -File .\manage-native-host.ps1 Install Chrome
```

可选浏览器为 `Chrome`、`Edge`、`Brave`、`Firefox`。安装后完全退出并重新启动浏览器。

查看状态：

```powershell
powershell -ExecutionPolicy Bypass -File .\manage-native-host.ps1 Status Chrome
```

恢复官方桌面端代理：

```powershell
powershell -ExecutionPolicy Bypass -File .\manage-native-host.ps1 Uninstall Chrome
```

以后如果再次启动桌面客户端，它可能重新写入 native-host 注册；完成桌面端操作并退出后，再执行一次 `Install` 即可修复注册。

## 当前限制

- 没有实现桌面端登录、同步、托盘、自动更新、共享解锁（Shared Unlock）或设置界面。
- 旧版扩展（`2026.8.0` ~ `2026.11.0`）可能同时打开旧协议和 SDK IPC 两条连接；`2026.11.1` 及以上扩展只建立一条 SDK IPC 连接。
- 当前系统是否配置了 Windows Hello、以及是否已有实际账号的持久化凭据，仍需通过上述两个探测命令确认。

