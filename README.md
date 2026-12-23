# airport-hub

自建免费节点聚合仓库骨架：抓取公开免费节点源 → 用 mihomo 做**真实转发测活** → 输出 [dongchengjie/airport](https://github.com/dongchengjie/airport) 风格的完整 Clash Meta 订阅（含 DNS、分流规则、5 个标准分组），每 6 小时由 GitHub Actions 自动更新。

> ⚠️ 免责声明：所有节点均源自互联网公开资源，仅作学习交流。免费节点等同于陌生第三方中继，**切勿通过其传输任何敏感信息**。

## 订阅链接（推送到 GitHub 后生效）

| 文件 | raw | jsDelivr 镜像 |
|---|---|---|
| 全量实测 | `https://raw.githubusercontent.com/<user>/airport-hub/main/subs/merged/tested_within.yaml` | `https://fastly.jsdelivr.net/gh/<user>/airport-hub@main/subs/merged/tested_within.yaml` |
| 按协议拆分 | `.../tested_within_<vmess\|vless\|trojan\|ss\|hysteria2\|...>.yaml` | 同目录 |

## 使用

1. 推送到你的 GitHub 仓库并在 Settings → Actions 允许写权限（workflow 已声明 `contents: write`）。
2. 按需编辑 `config.yaml` 的 `sources`（支持 txt 链接列表 / yaml 配置 / base64 订阅）。
3. `template.yaml` 是输出配置模板（DNS、geodata、sniffer、rules），可自由替换。

## 本地运行

```bash
pip install -r requirements.txt
# 下载对应平台的 mihomo: https://github.com/MetaCubeX/mihomo/releases
python3 aggregate.py --dry-run      # 只聚合+去重，验证解析
python3 aggregate.py --sample 100   # 小样本走完整测活流程
python3 aggregate.py                # 全量
```

## 接入 OpenClash

- 订阅地址填上表链接，User-Agent 选 `clash.meta/1.19.20`（静态文件不影响内容，仅声明客户端）。
- 关闭「在线订阅转换」——输出已是完整 Meta 配置。
- 若与路由器 DNS 冲突，在 OpenClash 覆写里关闭订阅自带 DNS 或开启「绕过中国大陆 IP」等自有设置。

## 目录结构

```
aggregate.py              聚合 + 测活 + 生成订阅
config.yaml               源列表与测活参数
template.yaml             mihomo 配置模板（dns/geox/sniffer/rules）
subs/merged/              产出目录（由 CI 提交）
.github/workflows/update.yml  每 6 小时自动运行
```
