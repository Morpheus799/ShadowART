# ShadowART

Android 15 GKI 6.6 与 Android 16 GKI 6.12（ARM64）被动透明 Execute-Only 影子页内核模块与 KernelSU 管理模块。

ShadowART 在不修改 LSPosed、Dobby 等用户态 Hook 框架二进制的前提下，对受保护动态库（默认 `libart.so`）建立同虚拟地址双物理页视图，app读取的时候返回原厂libart.so，真正被Zygisk模块写入执行的是shadow页。

## 安装与使用

发布页按设备当前内核系列（`uname -r`）分别提供两个安装包：

- `ShadowART-<version>-android15-6.6.zip`：适用于 GKI 6.6（`6.6.x`，含升级至 Android 16 但保留 6.6 内核的设备），内置 `4k` 与 `16k` 两种页大小变体。
- `ShadowART-<version>-android16-6.12.zip`：适用于 GKI 6.12（`6.12.x`），内置 `4k` 与 `16k` 两种页大小变体。

1. 在 KernelSU 管理器中刷入与设备内核系列匹配的压缩包并重启设备（若内核系列不匹配，安装脚本会中止并提示）。
2. 打开 KernelSU 管理器中的 `ShadowART` WebUI 配置作用域与策略。

## 编译与打包

```bash
# 以目标 GKI 内核树（android15-6.6 或 android16-6.12）分别编译 4KB 与 16KB 变体并放入 build/<kmi>/
mkdir -p build/android15-6.6
make -C /path/to/out-gki-4k M=$(pwd)/kernel ARCH=arm64 LLVM=1 LLVM_IAS=1 modules
llvm-strip --strip-debug kernel/shadowart.ko
llvm-objcopy --remove-section=.BTF --remove-section=.BTF.base kernel/shadowart.ko
cp kernel/shadowart.ko build/android15-6.6/shadowart_4k.ko

make -C /path/to/out-gki-16k M=$(pwd)/kernel ARCH=arm64 LLVM=1 LLVM_IAS=1 clean modules
llvm-strip --strip-debug kernel/shadowart.ko
llvm-objcopy --remove-section=.BTF --remove-section=.BTF.base kernel/shadowart.ko
cp kernel/shadowart.ko build/android15-6.6/shadowart_16k.ko

# 校验 ELF/ABI、Shell/JS 语法、同步 VERSION 并打包至 dist/ShadowART-<version>-<kmi>.zip
python3 scripts/pack_module.py --kmi android15-6.6 --ko-dir build/android15-6.6 --out-dir dist
python3 scripts/pack_module.py --kmi android16-6.12 --ko-dir build/android16-6.12 --out-dir dist
```

- 更多架构与实测记录见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 参考项目

- [KernelSU](https://github.com/tiann/KernelSU)（GKI LKM 构建基线、`ksud insmod` 符号重定位与模块规范）
- [Ylarod/ddk](https://github.com/Ylarod/ddk)（Android GKI 内核模块编译容器与工具链）
- [LSPosed](https://github.com/LSPosed/LSPosed) / [LSPlant](https://github.com/LSPosed/LSPlant)（Android ART Hook 生命周期参考）
- [Dobby](https://github.com/jmpews/Dobby)（ARM64 inline hook 跳转桩与回归测试依赖）
- [stealth-core](https://github.com/1013503897/stealth-core) / [Vector](https://github.com/1013503897/Vector)（ARM64 页表隔离相关研究参考）
