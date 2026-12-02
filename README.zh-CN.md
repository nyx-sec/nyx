<div align="center">
  <img src="assets/nyx-readme-header.png" alt="NYX" width="640"/>

**Nyx Scanner 是用 Rust 编写的开源、本地优先的静态应用安全测试（SAST）扫描器，支持多种语言的跨文件污点分析。**

[![crates.io](https://img.shields.io/crates/v/nyx-scanner.svg)](https://crates.io/crates/nyx-scanner)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)](https://www.rust-lang.org)
[![CI](https://img.shields.io/github/actions/workflow/status/nyx-sec/nyx/ci.yml?branch=master)](https://github.com/nyx-sec/nyx/actions)
[![Docs](https://img.shields.io/badge/docs-nyxsec.dev%2Fdocs%2Fnyx-blue)](https://nyxsec.dev/docs/nyx/)

[English](./README.md) · 简体中文 · [语言指南](docs/languages.md) · [隐私与安全](docs/privacy.md)
</div>

<p align="center"><img src="assets/screenshots/demo.gif" alt="审查者在 Nyx 中追踪从请求参数到 readFile 的数据流，查看源码，并将这条告警标记为调查中。" width="900"/></p>

## Nyx 能发现哪些问题

- **跨文件的 SQL 注入。** 请求处理函数把搜索词传给另一个文件中的数据库函数。Nyx 跟踪这个值，指出它在哪里被拼进 SQL 语句。
- **缺少资源归属校验。** 处理函数按请求中的文档 ID 更新记录。如果这条路径上缺少对当前用户编辑权限的校验，Nyx 就会给出告警。
- **资源管理错误。** 错误处理分支已经关闭了文件，随后又进入公共清理逻辑，再次关闭同一文件。Nyx 可以标出第二次关闭的位置。

你也可以用自定义规则描述项目自己的函数。例如，如果项目封装了 HTML 转义函数，可以用规则告诉 Nyx，该函数的返回值已经过 HTML 输出所需的转义。[检测器指南](docs/detectors.md) · [自定义规则示例](docs/configuration.md#custom-rules-for-a-nodejs-project)

## 快速开始

可以为 Linux、macOS 或 Windows 下载[预编译版本](https://github.com/nyx-sec/nyx/releases)，也可以通过 Cargo 安装已发布的版本。[从源码构建](docs/installation.md#build-from-source)

```sh
cargo install --locked nyx-scanner
```

安装后，在仓库根目录选择以下任一种方式开始扫描。

### 在终端扫描

```sh
nyx scan . --no-verify
```

这条命令运行静态检查，并在终端列出发现的问题及其代码位置。`--no-verify` 表示本次扫描跳过动态验证。

### 在浏览器中扫描

```sh
nyx serve .
```

默认情况下，Nyx 会在浏览器中打开本地界面 `http://127.0.0.1:9700`。点击 **Start scan**，核对目标后开始扫描。打开一条告警，即可查看相关源码，沿着数据流追踪一个值的来源和去向。[浏览器界面指南](docs/serve.md)

## 如何判读告警

**严重程度**表示问题可能造成的影响，**置信度**表示静态证据的充分程度。对于符合验证条件的告警，动态验证结果说明 Nyx 在沙箱中实际观察到了什么。

| 验证结果 | 含义 |
| --- | --- |
| `Confirmed` | 在本次测试条件下，Nyx 观察到了告警描述的行为。 |
| `PartiallyConfirmed` | 执行过程到达了告警指出的操作。实际影响仍需审查。 |
| `NotConfirmed` | 检查已完成，但未观察到告警描述的行为。关闭告警前，仍应审查静态证据。 |
| `Inconclusive` | 检查未能得出可靠结论。具体原因可能是构建失败或超时。 |
| `Unsupported` | Nyx 跳过了这条告警的动态验证。结果中会注明原因。 |

你可以在界面中记录处理结论和备注。默认启用审查状态同步，Nyx 会将这些记录写入仓库的 `.nyx/triage.json`。提交这个文件即可与团队共享审查结果。

## 在 CI 中使用

<p align="center"><img src="assets/screenshots/cli-scan.gif" alt="在终端中运行 Nyx 扫描 ledger-service，查看告警及其所在文件和行号。" width="820"/></p>

在本地审查时可以直接查看终端输出，脚本可以读取 JSON，代码扫描平台可以导入 SARIF。下面的命令会写入一份 SARIF 报告。如果存在处于活动状态的 High 级告警，退出码为 1。

```sh
nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
```

[GitHub Code Scanning 工作流示例](docs/output.md#github-code-scanning-integration) · [命令行参考](docs/cli.md) · [输出格式](docs/output.md)

## Nyx 如何分析代码

一次完整的静态扫描分为两轮。第一轮并行解析文件，为每个函数生成摘要，记录函数读取哪些值、返回什么，以及把哪些值传给了其他函数。第二轮利用这些摘要跨文件跟踪数据流，按调用关系确定分析顺序，没有相互依赖的文件可以并行处理。

例如，`api.py` 和 `jobs.py` 都调用了 `storage.py` 中的一个函数。第一轮可以同时为这三个文件生成摘要。第二轮先分析 `storage.py` 中的函数，再并行检查它的两个调用方。

```mermaid
---
config:
  flowchart:
    nodeSpacing: 20
    rankSpacing: 30
    padding: 12
    subGraphTitleMargin:
      top: 4
      bottom: 14
---
flowchart TB
    accTitle: 两轮扫描中可以并行处理的工作
    accDescr: 第一轮分别提取三个文件的函数摘要。第二轮先分析共用的辅助函数，再并行检查两个调用方。
    subgraph pass1["第一轮 · 并行提取摘要"]
        readApi["api.py"]
        readDb["storage.py"]
        readJob["jobs.py"]
    end
    readApi --> callGraph["构建调用图"]
    readDb --> callGraph
    readJob --> callGraph
    subgraph pass2["第二轮 · 先分析被调用方"]
        helper["storage.py"] --> api["api.py"]
        helper --> job["jobs.py"]
    end
    callGraph --> pass2
    api --> findings["为发现的问题排序"]
    job --> findings
```

对于相互递归的函数，Nyx 会反复更新摘要，直到摘要不再变化或达到迭代次数上限。

### 修改代码后重新扫描

Nyx 在第一次扫描时建立本地 SQLite 索引。再次扫描时，如果文件内容、分析设置和上次分析所依赖的跨文件信息都没有变化，就可以复用该文件的结果。

以上图为例，在 `storage.py` 末尾添加一行注释后，两个调用方通常都能复用已有结果。如果修改的是函数逻辑，例如开始把某个参数传给数据库查询，Nyx 就会重新检查依赖这部分摘要的调用方，即使调用方的源码没有改动。运行 `nyx index status .` 可查看数据库在本机数据目录中的路径。使用 `--index off` 可以单次跳过索引，使用 `--index rebuild` 可以重建索引。

## 语言支持

以下级别反映各语言的静态分析覆盖情况。

| 支持级别 | 语言 |
| --- | --- |
| 稳定 | Python、JavaScript、TypeScript、Go、Java、PHP、Ruby、Rust |
| 预览 | C、C++ |

Nyx 可以在同一种受支持的语言内跟踪函数调用。涉及跨语言调用、运行时反射或多层指针别名时，分析得到的路径可能不完整。测试集将已公开安全公告中的问题代码和修复版本配对，检查相应规则能否在原版中标出相关操作，以及在修复后是否还会对同一位置给出告警。[各语言覆盖范围与局限](docs/language-maturity.md) · [基准测试结果](tests/benchmark/RESULTS.md) · [CVE 测试用例](tests/benchmark/cve_corpus/)

## 项目信息

[安装](docs/installation.md) · [配置](docs/configuration.md) · [浏览器界面](docs/serve.md) · [贡献指南](CONTRIBUTING.md) · [安全政策](SECURITY.md) · [更新日志](CHANGELOG.md)

<details>
<summary>开发过程中的 AI 使用情况</summary>

核心分析引擎主要由开发者手工编写。项目在部分重构、样板代码、前端、文档和测试用例的编写中使用了 AI 辅助。维护者会在合并前审查改动并核查测试用例。

</details>

Nyx 采用 GNU 通用公共许可证第 3 版或更高版本。启用可选的 `smt` 功能后，分发时应附上随软件提供的 Z3 库的 MIT 许可证。[许可证](LICENSE) · [第三方许可声明](THIRDPARTY-LICENSES.html)
