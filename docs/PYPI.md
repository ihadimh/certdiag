# PyPI 发布

当前包名：`certdiag`。

已发布：**2.9.2** — https://pypi.org/project/certdiag/2.9.2/

```bash
pip install certdiag
```

## 1. 本地构建

```powershell
python -m pip install build twine
python -m build
python -m twine check dist/*
```

产物：

- `dist/certdiag-<版本>-py3-none-any.whl`
- `dist/certdiag-<版本>.tar.gz`

安装验收：

```powershell
python -m venv .venv-pypi
.\.venv-pypi\Scripts\python.exe -m pip install dist\certdiag-<版本>-py3-none-any.whl
.\.venv-pypi\Scripts\certdiag.exe --version
.\.venv-pypi\Scripts\certdiag.exe C:\Windows\System32\cmd.exe --offline --no-probe
```

## 2. 上传（已完成的首次发布）

首次发布 2.7.2、修复版 2.7.3、嵌套签名版 2.8.0、根白名单版 2.9.0、扩展名/路径清理版 2.9.1、Action/批处理/目录超时修复版 2.9.2 已完成。后续版本需要 PyPI token 或 Trusted Publishing。

需要二选一：

### 方案 A：API token（最快）

1. 在 PyPI 账户里创建 API token，scope 选 `certdiag`（第一次可先用“整个账户”的 token，上传后改成项目 token）
2. 不要把 token 写进仓库或命令历史；用环境变量：

```powershell
$env:TWINE_USERNAME = "__token__"
$env:TWINE_PASSWORD = "<pypi-token>"
python -m twine upload dist/*
Remove-Item Env:TWINE_PASSWORD
```

### 方案 B：GitHub Actions Trusted Publishing（推荐长期）

1. 在 PyPI 的 `certdiag` 项目（或 pending publisher）里配置：
   - Owner：`ihadimh`
   - Repository：`certdiag`
   - Workflow：`publish-pypi.yml`
   - Environment：`pypi`
2. 在 GitHub 仓库里创建 Environment `pypi`（可加 required reviewers）。
3. 手动运行 **publish-pypi** workflow。该 workflow 不在 Release 时自动触发，避免重复上传和未配置 publisher 时的红叉。

workflow 使用 `pypa/gh-action-pypi-publish` 和 OIDC，不需要把 token 存进 GitHub Secrets。

## 3. 发布前检查

- [ ] `pyproject.toml` 的版本与 `certdiag.__version__` 一致
- [ ] `README.pypi.md` 没有相对链接（PyPI 上会坏）
- [ ] `python -m build` + `twine check` 通过
- [ ] wheel 里包含 `certdiag/*.py`、`LICENSE`、`entry_points.txt`
- [ ] 干净 venv 里 `certdiag --version` 和单文件诊断可用
- [ ] 版本号没有在 PyPI 上出现过（PyPI 不允许覆盖）
- [ ] 发布说明与 GitHub Release 一致

## 4. 常见错误

| 错误 | 处理 |
|---|---|
| `File already exists` | PyPI 不允许覆盖同版本；升版本号 |
| `Invalid or non-existent authentication information` | token 用户名必须是 `__token__` |
| README 渲染失败 | 本地 `twine check`，修 Markdown/相对链接 |
| 包名被占用 | 检查 `https://pypi.org/project/certdiag/`；当前可用 |
| Windows 上装完不能跑 | 正常：Authenticode 诊断仅 Windows；Linux 只能用 `verify-manifest --hash-only` |

## 5. 版本策略

- PyPI 首次发布：`2.7.2`
- 后续修复：patch（`2.7.3`）
- 新能力/行为变化：minor（`2.8.0`）
- 不要为了“占名字”发空包；第一次就发可用的 wheel/sdist

