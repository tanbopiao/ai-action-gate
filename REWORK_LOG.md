# REWORK LOG · 回炉记录（ai-action-gate）

> 自验层三件之三。失败必留痕、下次不踩：任何一次 verify FAIL 或线上缺陷，修复后在此追加一条回炉记录（只追加，不改写历史）。
> 记录脱敏：不含凭据、不含内部台账原始数据，只留失败模式与改进判据。

## 记录格式

```
### [日期] 一句话标题
- 现象：FAIL 项 / 缺陷表现（贴 verify 输出关键行）
- 根因：失败模式归类（环境 / 结构 / 逻辑 / 依赖 / 判据本身有误）
- 回炉动作：改了什么
- 判据增量：VERIFY.md 新增或修订了哪条，防止同类失败再次漏网
```

## 回炉记录

### [2026-12-07] verify 脚本首跑两处 FAIL 当场回炉
- 现象：`V3 FAIL ImportError: Start directory is not importable`；`V5 FAIL TypeError: append() missing 2 required positional arguments`
- 根因：逻辑（自验脚本自身缺陷）——V3 用 TestLoader API 直调，与 README 对外验收命令（`python3 -m unittest discover -s tests`）不一致；V5 按想象的 `append(event)` 签名写探针，未核对 `audit.py` 实际签名 `append(action_ref, actor, decision, detail)`
- 回炉动作：V3 改为子进程执行 README 同款命令并解析用例数；V5 探针改为真实签名三参调用
- 判据增量：VERIFY.md V3 明确「按 README 验收命令」口径，保证外部用户跑的就是我们验的
- 复核：复跑 `python3 verify.py` 五项全 PASS（见 VERIFY.md 修订记录）

## 修订记录

- 2026-12-07 v1.0：初版，随自验层打样批装入。
