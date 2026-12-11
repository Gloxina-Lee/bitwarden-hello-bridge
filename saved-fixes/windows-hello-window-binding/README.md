# Windows Hello 窗口绑定修复备份

备份日期：2026-12-11  
Bitwarden clients 上游：https://github.com/bitwarden/clients.git  
基准提交：`18917c0e7b189e7231d073c6b28e4a3de3d212cb`（`browser-v2026.11.1` / `desktop-v2026.11.1`）

## 用途

这里保存的是已经实际验证可用的两个完整文件。修复通过 Windows 11 的窗口感知签名接口 `RequestSignForWindowAsync`，把 Windows Hello 对话框绑定到发起解锁的浏览器窗口；在接口不可用时仍会回退到 Bitwarden 原有的聚焦方案。

## 文件对应关系

- `clients-main/apps/desktop/desktop_native/biometric/Cargo.toml`
  → 原位置：`../../clients-main/apps/desktop/desktop_native/biometric/Cargo.toml`
- `clients-main/apps/desktop/desktop_native/biometric/src/windows.rs`
  → 原位置：`../../clients-main/apps/desktop/desktop_native/biometric/src/windows.rs`

备份目录内部保留了从 `clients-main` 开始的原始目录结构，恢复时覆盖外层仓库中同路径的文件即可。

## 更新 Bitwarden 时的注意事项

如果 `clients-main` 仍接近上述基准提交，可以直接对照或覆盖这两个文件。

如果 Bitwarden 已切换到 SDK IPC，或者这些文件有明显改动，请不要直接用旧文件覆盖新版；应当以这里的实现作为参考，把窗口句柄传递和 `RequestSignForWindowAsync` 调用迁移到新的代码路径。

外层仓库中的桥接代码、`Cargo.lock`、README 等修改仍由外层 Git 正常保存；这里仅用于保存无法直接由外层 Git 提交的子模块工作区修改。
