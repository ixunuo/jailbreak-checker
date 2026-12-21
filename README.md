# JailbreakChecker 越狱检测

模拟普通 App 的检测视角，判断当前 iOS 设备是否存在越狱风险，并对每项命中给出**证据**和**原因**。

## 检测项

1. URL Scheme（cydia/sileo/zbra/filza/dopamine/palera1n 等）
2. 特征文件：rootful（Cydia/MobileSubstrate/sshd/apt）+ rootless（/var/jb、ElleKit、Sileo）
3. `/var/mobile/Library/Preferences` 与 `/var/root/Library/Preferences` 下已知越狱 plist 清单
4. cfprefsd 偏好域探针
5. 沙盒外写入测试
6. fork() 测试
7. dyld 已加载镜像中的注入框架（Substrate/Substitute/ElleKit/Frida/Shadow 等）
8. DYLD_INSERT_LIBRARIES 环境变量
9. 符号链接（/var/jb、/Applications）
10. 根文件系统可写（SSV 解除）
11. 本机开放端口（22/44/27042/4444）
12. 隐藏插件 ObjC 类（Shadow/Liberty/Choicy 等）
13. 调试器附加（P_TRACED）

结论分级：确凿 / 高 / 中 / 低，并给出风险分与完整报告复制。

## 编译

GitHub Actions（macos-14）自动编译未签名 IPA 并发布到 Releases。
本地：`brew install xcodegen && xcodegen generate` 后用 Xcode 打开。

## 安装

下载 Release 里的 `JailbreakChecker.ipa`，用 SideStore / AltStore 自签安装。

## 局限

- 装了隐藏插件（Shadow 等）时，检测信号会被过滤，可能测不出——这正是它测的：普通 App 能不能看出来。
- 历史越狱残留（plist、日志）可能造成误报，报告中已标注为中/低风险。
- 沙盒会拒绝部分路径探测，未命中不等于不存在。
