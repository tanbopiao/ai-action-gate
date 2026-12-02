# -*- coding: utf-8 -*-
"""数据接入适配器（模块四）：只读采集、凭据隔离、缓存 TTL、降级原则（M1）。"""

import time
from typing import Optional


class AssetContextAdapter:
    """资产上下文适配器：本地缓存 + TTL；缓存过期未刷新按 fail-closed 处理。"""

    def __init__(self, ttl_seconds: int = 300):
        self.ttl = ttl_seconds
        self._cache = {}
        self._cache_time = {}
        self._backend = None  # 生产环境接 CMDB API；凭据独立存放，不进代码库

    def attach_backend(self, backend):
        self._backend = backend

    def get_asset_tier(self, asset_id: str) -> Optional[str]:
        """返回资产等级；不可达/缺失返回 None（调用方按最高等级处理）。"""
        now = time.time()
        if asset_id in self._cache and now - self._cache_time[asset_id] < self.ttl:
            return self._cache[asset_id]
        if self._backend is None:
            return None  # 数据源不可达 → 降级
        try:
            tier = self._backend.get_asset_tier(asset_id)
        except Exception:
            return None
        if tier is None:
            return None
        self._cache[asset_id] = tier
        self._cache_time[asset_id] = now
        return tier

    def get_tier_source(self, asset_id: str) -> Optional[str]:
        """返回等级依据来源（如身份编码）；后端不支持时返回 None（v0.9）。"""
        if self._backend is None:
            return None
        getter = getattr(self._backend, "get_tier_source", None)
        if getter is None:
            return None
        try:
            return getter(asset_id)
        except Exception:
            return None


class EventContextAdapter:
    """事件上下文适配器：拉原始告警链；不可达返回 None（缺上下文不允许自动放行）。"""

    def __init__(self):
        self._backend = None

    def attach_backend(self, backend):
        self._backend = backend

    def get_alert_chain(self, alert_id: str):
        if self._backend is None:
            return None
        try:
            return self._backend.get_alert_chain(alert_id)
        except Exception:
            return None


# ---- 参考对接算子（v0.6 第一阶段）：超时 / 重试 / 降级 + mock 示例 ----

class ResilientBackend:
    """弹性后端包装算子：给任意后端加超时预算、有限重试与降级。

    - timeout_s：单次调用时间预算；由被包装后端配合实现（本包装用时间戳
      计量，超时即视为本次失败，不再等待）。
    - max_retries：失败后的额外重试次数（指数退避）。
    - 全部尝试失败 → 返回 None（降级），调用方按 fail-closed 处理。
    凭据不经过本算子传递：后端自行从独立凭据存储读取（M1 凭据隔离）。
    """

    def __init__(self, base, max_retries: int = 2, backoff_s: float = 0.05,
                 timeout_s: float = 2.0):
        self._base = base
        self.max_retries = max_retries
        self.backoff_s = backoff_s
        self.timeout_s = timeout_s

    def _call(self, method: str, arg: str):
        deadline = time.time() + self.timeout_s
        last_err = None
        for attempt in range(self.max_retries + 1):
            try:
                result = getattr(self._base, method)(arg)
                if time.time() > deadline:
                    return None  # 超时预算耗尽 → 降级
                return result
            except Exception as exc:  # 重试后仍失败 → 降级
                last_err = exc
                if attempt < self.max_retries:
                    time.sleep(self.backoff_s * (2 ** attempt))
        return None

    def get_asset_tier(self, asset_id: str):
        return self._call("get_asset_tier", asset_id)

    def get_alert_chain(self, alert_id: str):
        return self._call("get_alert_chain", alert_id)


class MockCmdbBackend:
    """CMDB 参考对接算子（mock 示例）：生产环境替换为真实 CMDB API 客户端，
    凭据从独立存储读取，不进代码库。"""

    def __init__(self, tiers: Optional[dict] = None, fail: bool = False):
        self._tiers = tiers or {}
        self._fail = fail

    def get_asset_tier(self, asset_id: str):
        if self._fail:
            raise ConnectionError("cmdb unavailable")
        return self._tiers.get(asset_id)


class IdentityRegistryBackend:
    """身份登记表对接算子（v0.9）：资产等级由身份编码登记表给出，
    不依赖外部资产系统实时查询；等级来源可追溯至身份编码。

    tiers 结构：{asset_id: {"tier": "core"|"general", "identity_code": "1.2.156..."}}
    未登记资产返回 None（调用方按最高等级 fail-closed 处理）。
    """

    def __init__(self, tiers: Optional[dict] = None):
        self._tiers = tiers or {}

    def get_asset_tier(self, asset_id: str):
        entry = self._tiers.get(asset_id)
        return entry["tier"] if entry else None

    def get_tier_source(self, asset_id: str):
        entry = self._tiers.get(asset_id)
        return entry["identity_code"] if entry else None


class MockAlertChainBackend:
    """告警链参考对接算子（mock 示例）：生产环境替换为 SIEM/告警平台客户端。"""

    def __init__(self, chains: Optional[dict] = None, fail: bool = False):
        self._chains = chains or {}
        self._fail = fail

    def get_alert_chain(self, alert_id: str):
        if self._fail:
            raise ConnectionError("alert platform unavailable")
        return self._chains.get(alert_id)
