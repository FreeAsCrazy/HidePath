# 需要AI Agent适配，使用此代码视为手机自杀，一切责任自己承担，直接叫AI Agent分析代码并说明如何适配，如何使用

## HidePath
### 作用
> KernelPatch KPM，按 UID 和绝对路径隐藏路径及其子树；通过 syscall、VFS、readdir 拦截，规则仅驻内存，APatch里加载.kpm→通过 /proc/HidePath 控制
---

- 加载后自动永久隐藏自身 `/proc/HidePath`（仅 UID `>= 10000`，路径跟随 `HIDEPATH_NAME`），并安装预设规则 `/proc/KernelSpoof`
- `/proc/HidePath` 不受 `del` 影响；`/proc/KernelSpoof` 可被 `del *`、`del * <path>` 或 `del` 删除，使用 `rest` 重新加载
- 控制方式有两种
>1. APatch内直接输入控制命令
>2. /proc/HidePath提供给shell控制

### 命令

```text
add <caller> <path>  添加路径规则
del                  删除所有普通规则
del *                删除所有 * 规则
del <uid>            删除该 UID 的显式规则
del * <path>         删除指定 * 规则
del <uid> <path>     删除指定 UID 规则
rest                 重新安装预设规则
status               显示状态
list                 列出所有普通规则
list *               只列出 * 规则
list <uid>           列出该 UID 的显式规则和适用的 * 规则
```
- 只有 `add` 命令后需要跟 `<caller> <path>`；`del`、`list` 的参数可选
- 规则隐藏路径及其整个子树；路径必须是规范绝对路径
- `*` 与显式 UID 规则不能在同一路径共存，后添加的规则覆盖先添加的规则
#### APatch内直接输入控制命令过于简单，只说/proc/HidePath控制方式例子
```sh
# 查看状态
su -c 'echo status > /proc/HidePath; cat /proc/HidePath'
# 添加规则
su -c 'echo "add * /path" > /proc/HidePath; cat /proc/HidePath'
# 查看规则
su -c 'echo list > /proc/HidePath; cat /proc/HidePath'
# 删除规则
su -c 'echo "del *" > /proc/HidePath'
# 重新安装预设
su -c 'echo rest > /proc/HidePath'
```

## 构建
termux里执行termux-build.sh，自动生成HidePath_0.1.kpm

## 工作流构建
1. 登录 → `Fork` → `Actions` →`Build KPM`→ `Run workflow` →`Run workflow`→ 在页面底部下载 `HidePath-kpm`
2. 解压下载的 zip，得到 `HidePath_0.1.kpm`

> [!NOTE]
> 本人有文件洁癖，此HidePath拉的屎只有/proc/HidePath，正常卸载会自动删除
