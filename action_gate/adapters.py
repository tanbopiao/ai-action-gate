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
