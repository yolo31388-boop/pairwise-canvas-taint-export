"""画布污染与导出回退：纯函数式的加载 / 校验 / 导出管线模拟。

对应用户可感知的六个环节：

1. ``cvn_cors_attribute``     资源按跨域属性加载（CORS 属性，凭据与匿名两种模式）
2. ``cvn_header_invalidate``  缓存按响应头失效（只把带\"可用跨域头\"的响应视为新鲜）
3. ``cvn_isolate_instance``   导出按独立实例（导出不污染展示用画布）
4. ``cvn_precheck_capability``状态按能力预检（先探针再导出）
5. ``cvn_fallback_hint``      失败按可回退提示（可操作的兜底建议而非\"失败\"）
6. ``cvn_reuse_release``      画布按复用释放（批量导出复用 / 释放画布）

其余函数把上述能力组合成可重放的流水线：加载 → 构建 → 渲染 → 校验 →
指标 → 审计 → 回退 → 确定性 → 重放。

所有入口都是纯函数：不依赖浏览器、网络或时钟，相同输入永远得到相同输出，
方便在 Python 侧复现前端\"画布被污染导致导出失败\"的一整条因果链。
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

# --------------------------------------------------------------------------
# 基础枚举（用字符串常量表达，便于序列化与审计）
# --------------------------------------------------------------------------

CORS_MODES = ("anonymous", "use-credentials")
SAME_ORIGIN = "same-origin"
CROSS_ORIGIN = "cross-origin"

CANVAS_OK = "ok"
CANVAS_TAINTED = "tainted"


# --------------------------------------------------------------------------
# 1. 资源按跨域属性加载
# --------------------------------------------------------------------------


def _as_mapping(value: Any) -> Mapping[str, Any]:
    """把输入宽松地解释成字典；标量/None 交给调用方决定默认值。"""
    return value if isinstance(value, Mapping) else {}


def _origin(value: Any) -> str | None:
    """从完整 URL 中取出 ``scheme://host``，取不到返回 None。"""
    text = str(value or "").strip()
    if not text or "://" not in text:
        return None
    parsed = urllib.parse.urlparse(text)
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _classify(url: str, page_origin: str | None) -> str:
    """资源是否同源：相对路径 / data / blob / 无 origin 一律按同源处理。

    协议相对地址（``//cdn.example.com/a.png``）按页面协议补全后再比较主机，
    不能被误判为同源。
    """

    lowered = url.strip().lower()
    if lowered.startswith(("data:", "blob:")):
        return SAME_ORIGIN
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme and not parsed.netloc:
        return SAME_ORIGIN
    if not parsed.scheme and parsed.netloc:
        # 协议相对：沿用页面协议（未知时按 https）再判断。
        scheme = _origin(page_origin).split("://")[0] if _origin(page_origin) else "https"
        resource_origin = f"{scheme}://{parsed.netloc}".lower()
    else:
        resource_origin = _origin(url)
    if resource_origin is None:
        return SAME_ORIGIN
    if page_origin is None:
        return CROSS_ORIGIN
    return SAME_ORIGIN if resource_origin == page_origin else CROSS_ORIGIN


def _canonical_cors(token: Any) -> str | None:
    text = str(token).strip().lower()
    if text in ("anonymous", "anon", "cors"):
        return "anonymous"
    if text in ("use-credentials", "credentials", "include"):
        return "use-credentials"
    return None


def cvn_cors_attribute(*args: Any) -> dict[str, Any]:
    """决定资源应以哪种 ``crossOrigin`` 属性加载。

    支持两种调用形态：

    * ``cvn_cors_attribute({"url": ..., "page_origin": ..., "purpose": ...})``
    * ``cvn_cors_attribute(url, page_origin)``

    展示与导出共用同一张图时：展示可以带凭据，但导出必须走 ``anonymous``；
    带凭据的响应不能被标记为\"可用于导出\"，否则画布校验不通过。
    """

    params = args[0] if args and isinstance(args[0], Mapping) else {}
    url = str(params.get("url") or (args[0] if args else "") or "")
    page_origin = _origin(params.get("page_origin") or (args[1] if len(args) > 1 else None))
    purpose = str(params.get("purpose") or "export").strip().lower()
    if purpose not in ("display", "export"):
        purpose = "export"
    requested = params.get("crossorigin")

    origin_kind = _classify(url, page_origin)
    canonical = _canonical_cors(requested) if requested is not None else None

    if origin_kind == SAME_ORIGIN:
        attribute = canonical or "anonymous"
        allowed = True
        reason = "同源资源，不受跨域限制"
    else:
        # 展示允许带凭据；导出只接受匿名跨域请求，带凭据会让画布污染。
        attribute = canonical or ("use-credentials" if purpose == "display" else "anonymous")
        allowed = not (purpose == "export" and attribute == "use-credentials")
        if not allowed:
            reason = "导出必须使用 anonymous，带凭据响应无法通过画布校验"
        elif purpose == "display" and attribute == "use-credentials":
            reason = "展示可带凭据，但该响应不能用于导出"
        else:
            reason = "跨域资源以匿名 CORS 模式加载"

    return {
        "url": url,
        "origin": origin_kind,
        "page_origin": page_origin,
        "purpose": purpose,
        "attribute": attribute,
        "cross_origin": attribute,
        "allowed": allowed,
        "exportable": origin_kind == SAME_ORIGIN or attribute in ("anonymous", None),
        "reason": reason,
    }


# --------------------------------------------------------------------------
# 2. 缓存按响应头失效
# --------------------------------------------------------------------------


def _header(headers: Mapping[str, Any], name: str) -> Any:
    lowered = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lowered:
            return value
    return None


def _parse_cache_control(value: Any) -> dict[str, Any]:
    text = str(value or "").lower()
    parts = [p.strip() for p in text.split(",") if p.strip()]
    flags = {p for p in parts if "=" not in p}
    directives = {}
    for part in parts:
        if "=" in part:
            key, _, val = part.partition("=")
            directives[key.strip()] = val.strip()
    return {"flags": flags, "directives": directives}


def cvn_header_invalidate(*args: Any) -> dict[str, Any]:
    """按响应头判断旧缓存是否还能复用。

    服务端补了跨域头之后，旧缓存如果仍是 ``304`` / 无 ``Vary: Origin`` /
    带 ``immutable``，浏览器会继续交付没有跨域头的旧响应，导入的图像仍然
    是\"不可用响应\"。因此只有同时满足\"来自跨域请求且确实带了允许跨域头\"、
    \"缓存策略允许重新校验\"的条目才算新鲜，否则必须失效。
    """

    params = args[0] if args and isinstance(args[0], Mapping) else {}
    supplied_headers = params.get("headers")
    has_header_info = isinstance(supplied_headers, Mapping) and bool(supplied_headers)
    headers = supplied_headers
    if not isinstance(headers, Mapping):
        headers = {}
        if params and not set(params).issubset(
            {"url", "page_origin", "status", "age", "not_modified", "cache", "cached"}
        ):
            # 允许直接把响应头字典当作第一个参数传入。
            headers = params
            has_header_info = bool(params)
    url = str(params.get("url") or "")
    page_origin = _origin(params.get("page_origin"))

    if not url and not has_header_info:
        # 完全没有响应信息：不能凭空判旧缓存失效。
        return {
            "fresh": True,
            "invalidate": False,
            "action": "reuse",
            "issues": [],
            "has_cors_header": False,
            "vary_origin": False,
            "immutable": False,
            "status": params.get("status"),
            "cache_control": [],
            "suggestion": "没有响应头信息，保持缓存",
        }

    origin_kind = _classify(url, page_origin) if url else CROSS_ORIGIN

    allow_origin = _header(headers, "access-control-allow-origin")
    allow_credentials = str(_header(headers, "access-control-allow-credentials") or "").lower()
    vary = [v.strip().lower() for v in str(_header(headers, "vary") or "").split(",") if v.strip()]
    cache_control = _parse_cache_control(_header(headers, "cache-control"))
    status = params.get("status")
    age = params.get("age")

    if status is None:
        status = 304 if params.get("not_modified") else 200
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 200

    flags = cache_control["flags"]
    has_cors_header = allow_origin is not None and str(allow_origin).strip() != ""
    credentials_ok = allow_credentials != "true"
    cors_complete = has_cors_header and credentials_ok
    vary_origin = "origin" in vary
    immutable = "immutable" in flags
    revalidatable = not {"no-store", "immutable"} & flags
    not_modified = status == 304 and isinstance(age, (int, float)) and age > 0

    if origin_kind == CROSS_ORIGIN:
        issues: list[str] = []
        if not has_cors_header:
            issues.append("缺少 Access-Control-Allow-Origin")
        if not credentials_ok:
            issues.append("跨域响应带凭据，canvas 仍会被污染")
        if vary_origin is False:
            issues.append("缺少 Vary: Origin，缓存可能命中无跨域头的旧条目")
        if immutable:
            issues.append("Cache-Control: immutable，旧条目不会被重新校验")
        if not_modified:
            issues.append("304 命中且 Age>0，确认命中了旧缓存")
        if not revalidatable:
            issues.append("缓存策略禁止重新校验")
        fresh = cors_complete and vary_origin and revalidatable and not immutable and not not_modified
        if status >= 400:
            issues.append(f"HTTP {status}：响应本身不可用")
            fresh = False
    else:
        issues = []
        if {"no-store"} & flags:
            issues.append("no-store：不缓存")
        fresh = not issues
        if not revalidatable:
            fresh = False

    invalidate = not fresh
    if invalidate:
        action = "invalidate-and-revalidate"
        suggestion = "修改缓存键或使用 ?v=xxx / 强制刷新，让请求重新携带跨域头"
    else:
        action = "reuse"
        suggestion = "缓存条目带有完整跨域头，可以复用"

    return {
        "fresh": fresh,
        "invalidate": invalidate,
        "action": action,
        "issues": issues,
        "has_cors_header": has_cors_header,
        "vary_origin": vary_origin,
        "immutable": immutable,
        "status": status,
        "cache_control": sorted(flags),
        "suggestion": suggestion,
    }


# --------------------------------------------------------------------------
# 3. 导出按独立实例
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CanvasInstance:
    """一个可被污染、可被释放的画布实例。"""

    id: str
    purpose: str = "export"
    width: int = 0
    height: int = 0
    tainted: bool = False
    released: bool = False
    shared: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "purpose": self.purpose,
            "width": self.width,
            "height": self.height,
            "tainted": self.tainted,
            "released": self.released,
            "shared": self.shared,
        }


def _coerce_instance(value: Any, fallback_id: str, purpose: str = "export") -> CanvasInstance:
    if isinstance(value, CanvasInstance):
        return value
    if isinstance(value, Mapping):
        return CanvasInstance(
            id=str(value.get("id") or fallback_id),
            purpose=str(value.get("purpose") or purpose),
            width=int(value.get("width") or 0),
            height=int(value.get("height") or 0),
            tainted=bool(value.get("tainted")),
            released=bool(value.get("released")),
            shared=bool(value.get("shared")),
        )
    return CanvasInstance(id=fallback_id, purpose=purpose)


def cvn_isolate_instance(*args: Any) -> dict[str, Any]:
    """导出使用独立实例：展示用画布即使被污染，也不能影响导出。

    传入的 ``export`` 若与展示画布同 id，会被纠正为独立实例；
    ``reuse_display_pixels`` 只有在展示画布干净时才成立。
    """

    params = args[0] if args and isinstance(args[0], Mapping) else {}
    display = _coerce_instance(params.get("display"), "display", "display")
    export_raw = params.get("export")
    export_id = str(params.get("export_id") or f"{display.id}:export")

    if isinstance(export_raw, (CanvasInstance, Mapping)):
        candidate = _coerce_instance(export_raw, export_id, "export")
    else:
        candidate = CanvasInstance(
            id=export_id,
            purpose="export",
            width=display.width,
            height=display.height,
        )

    same = candidate.id == display.id
    if same:
        # 同一个 id 意味着导出会继承展示画布的污染，强制换成独立实例。
        export = CanvasInstance(
            id=export_id if export_id != display.id else f"{display.id}:export",
            purpose="export",
            width=display.width,
            height=display.height,
        )
    else:
        export = candidate

    isolated = export.id != display.id
    reuse_display_pixels = bool(params.get("reuse_display_pixels", False))
    display_pollution_blocks_export = display.tainted and reuse_display_pixels

    if display_pollution_blocks_export:
        strategy = "refetch"
        reason = "复用展示画布会继承污染，已改为从干净源重新加载"
    elif reuse_display_pixels:
        strategy = "copy-from-display"
        reason = "展示画布未污染，导出画布独立创建后可复制像素"
    else:
        strategy = "fresh-draw"
        reason = "导出画布独立创建，不继承展示画布的污染状态"

    can_export = isolated and not export.tainted

    return {
        "isolated": isolated,
        "display": display.as_dict(),
        "export": export.as_dict(),
        "same_instance": not isolated,
        "corrected": same,
        "strategy": strategy,
        "can_export": can_export,
        "reason": reason,
    }


# --------------------------------------------------------------------------
# 4. 状态按能力预检
# --------------------------------------------------------------------------


def _probe_checks(params: Mapping[str, Any]) -> dict[str, Any]:
    probe = params.get("probe")
    if isinstance(probe, Mapping):
        return dict(probe)
    tainted = params.get("tainted")
    if tainted is None:
        tainted = params.get("canvas_tainted", False)
    return {
        "canvas_context": params.get("has_context", True),
        "to_blob": params.get("supports_to_blob", True),
        "cors_ok": params.get("cors_ok", not bool(tainted)),
        "tainted": bool(tainted),
    }


def cvn_precheck_capability(*args: Any) -> dict[str, Any]:
    """导出前先做能力预检：拿 1x1 探针画布实际调用一次导出。

    这样异常发生在\"预检\"阶段，能在 UI 上给出提示，而不是等到下载阶段
    才抛出、让用户以为已经保存。
    """

    params = args[0] if args and isinstance(args[0], Mapping) else {}
    checks = _probe_checks(params)

    context_ok = bool(checks.get("canvas_context", True))
    to_blob_ok = bool(checks.get("to_blob", True))
    cors_ok = bool(checks.get("cors_ok", not bool(checks.get("tainted"))))
    tainted = bool(checks.get("tainted"))

    blockers: list[str] = []
    if not context_ok:
        blockers.append("canvas-context-unavailable")
    if not to_blob_ok:
        blockers.append("to-blob-unsupported")
    if tainted or not cors_ok:
        blockers.append("canvas-tainted")

    can_export = not blockers
    if can_export:
        decision = "proceed"
        stage = "precheck"
    elif "canvas-tainted" in blockers:
        decision = "fallback"
        stage = "precheck"
    else:
        decision = "fail-fast"
        stage = "precheck"

    return {
        "ok": can_export,
        "can_export": can_export,
        "decision": decision,
        "stage": stage,
        "blockers": blockers,
        "probe": {"width": 1, "height": 1, "invoked": True},
        "checks": {
            "canvas_context": context_ok,
            "to_blob": to_blob_ok,
            "cors_ok": cors_ok,
            "tainted": tainted,
        },
    }


# --------------------------------------------------------------------------
# 5. 失败按可回退提示
# --------------------------------------------------------------------------

_FALLBACK_ACTIONS = {
    "canvas-tainted": {
        "action": "export-locally",
        "title": "无法直接导出这张图片",
        "message": "图片来自其他域且未能通过跨域校验。可先保存到本地，再从本地重新导出。",
        "steps": ["右键图片选择“图片另存为”", "把本地图片拖回页面", "再次点击导出"],
    },
    "cors-missing": {
        "action": "retry-anonymous",
        "title": "图片加载不完整",
        "message": "这张图片没有携带跨域许可，暂时无法合成导出。",
        "steps": ["点击“重试（无凭据）”", "或直接在本地保存后重新上传"],
    },
    "cache-stale": {
        "action": "force-revalidate",
        "title": "图片仍是旧缓存",
        "message": "服务端已补上跨域头，但浏览器还在用旧缓存，导出拿不到可用响应。",
        "steps": ["点击“强制刷新图片”", "或在图片地址后追加 ?v=时间戳 后重试"],
    },
    "to-blob-unsupported": {
        "action": "use-server-export",
        "title": "当前浏览器不支持该导出方式",
        "message": "可以改用服务端生成图片，或换用较新的浏览器。",
        "steps": ["点击“由服务器导出”", "或升级浏览器后重试"],
    },
    "canvas-context-unavailable": {
        "action": "reduce-size",
        "title": "画布初始化失败",
        "message": "画布尺寸可能超出浏览器限制，可以缩小图片后再试。",
        "steps": ["降低批量导出的图片尺寸", "关闭其他占用显存的页面后重试"],
    },
    "quota-exceeded": {
        "action": "release-and-retry",
        "title": "连续导出过多",
        "message": "已释放部分画布，稍等片刻后可以继续导出。",
        "steps": ["等待几秒后重试", "或分批导出"],
    },
}


def cvn_fallback_hint(*args: Any) -> dict[str, Any]:
    """把失败原因翻译成可回退、用户看得懂并可以操作的提示。"""

    params = args[0] if args and isinstance(args[0], Mapping) else {}
    code = str(params.get("code") or params.get("reason") or "canvas-tainted").strip().lower()
    error = str(params.get("error") or "")
    if not code and "tainted" in error.lower():
        code = "canvas-tainted"

    if code in ("tainted", "security-error", "securityerror"):
        code = "canvas-tainted"
    elif code in ("cors", "cross-origin", "network"):
        code = "cors-missing"

    template = _FALLBACK_ACTIONS.get(
        code,
        {
            "action": "retry",
            "title": "导出暂未成功",
            "message": "这次没有保存成功，可以重试或改为下载原图。",
            "steps": ["点击“重试”", "或右键保存原图"],
        },
    )

    retryable = code in (
        "quota-exceeded",
        "cors-missing",
        "cache-stale",
        "canvas-context-unavailable",
    )
    saved = False  # 关键点：失败时绝不能提示\"已保存\"。

    message = template["message"]
    if params.get("attempts") and int(params["attempts"]) > 1:
        message = f"{message}（已尝试 {int(params['attempts'])} 次）"

    return {
        "code": code,
        "action": template["action"],
        "title": template["title"],
        "message": message,
        "steps": list(template["steps"]),
        "retryable": retryable,
        "saved": saved,
        "recoverable": True,
        "display": "banner",
    }


# --------------------------------------------------------------------------
# 6. 画布按复用释放
# --------------------------------------------------------------------------


@dataclass
class CanvasPool:
    """最小的画布池：复用空闲画布，按上限释放多余实例。"""

    capacity: int = 2
    arbitrary_max_size: bool = True
    canvases: list[CanvasInstance] = field(default_factory=list)
    created: int = 0
    reused: int = 0
    released_count: int = 0
    peak: int = 0

    def acquire(self, idx: int, width: int = 0, height: int = 0) -> tuple[CanvasInstance, bool]:
        """取一块画布：优先复用已释放的空闲实例，没有才新建。"""

        free = next(
            (c for c in self.canvases if c.released and not c.tainted and not c.shared),
            None,
        )
        if free is not None and (free.width or 0) >= width and (free.height or 0) >= height:
            pooled = CanvasInstance(
                id=free.id,
                purpose=free.purpose,
                width=free.width or width,
                height=free.height or height,
                tainted=False,
                released=False,
                shared=free.shared,
            )
            self.canvases[self.canvases.index(free)] = pooled
            self.reused += 1
            self.peak = max(self.peak, self.live)
            return pooled, True

        canvas = CanvasInstance(id=f"export-{idx}", purpose="export", width=width, height=height)
        self.canvases.append(canvas)
        self.created += 1
        # 超过容量上限时释放已经用完的最老实例，避免只增不减。
        if self.live > self.capacity:
            self.release_oldest()
        self.peak = max(self.peak, self.live)
        return canvas, False

    def release(self, canvas: CanvasInstance) -> None:
        for index, existing in enumerate(self.canvases):
            if existing.id == canvas.id and not existing.released:
                self.canvases[index] = CanvasInstance(
                    id=existing.id,
                    purpose=existing.purpose,
                    width=existing.width,
                    height=existing.height,
                    tainted=existing.tainted,
                    released=True,
                    shared=existing.shared,
                )
                self.released_count += 1
                return

    def release_oldest(self) -> CanvasInstance | None:
        for canvas in self.canvases:
            if not canvas.released and not canvas.shared:
                self.release(canvas)
                return canvas
        return None

    def release_all(self) -> list[str]:
        ids = [c.id for c in self.canvases if not c.released]
        for canvas in list(self.canvases):
            if not canvas.released:
                self.release(canvas)
        return ids

    @property
    def live(self) -> int:
        return sum(1 for c in self.canvases if not c.released)

    def snapshot(self) -> list[dict[str, Any]]:
        return [c.as_dict() for c in self.canvases]


def cvn_reuse_release(*args: Any) -> dict[str, Any]:
    """批量导出时复用画布、导出后释放，避免内存持续上涨。

    ``batching`` 为真时走池化路径：并发上限内复用同一批画布；
    ``batching`` 为假（或 ``fresh_each`` 为真）时模拟\"每张图都新建\"，
    用 ``single_canvas_size`` 估算峰值内存，内存随批量线性上升。
    """

    params = args[0] if args and isinstance(args[0], Mapping) else {}
    if args and args[0] is not None and not isinstance(args[0], Mapping) and len(args) > 1:
        params = {"count": args[0], "concurrency": args[1]}

    count = params.get("count", params.get("items", 1))
    if isinstance(count, (list, tuple)):
        count = len(count)
    try:
        count = max(int(count), 1)
    except (TypeError, ValueError):
        count = 1

    concurrency = params.get("concurrency", params.get("batch_size", params.get("capacity", 2)))
    try:
        concurrency = max(int(concurrency), 1)
    except (TypeError, ValueError):
        concurrency = 1

    single_canvas_size = params.get("single_canvas_size", params.get("size", 0))
    try:
        single_canvas_size = max(int(single_canvas_size), 0)
    except (TypeError, ValueError):
        single_canvas_size = 0

    batching = bool(params.get("batching", params.get("reuse", True)))
    fresh_each = bool(params.get("fresh_each", not batching))
    release = bool(params.get("release", True))

    # 走池化路径时真正驱动一次 CanvasPool：按并发上限分批导出，批内复用。
    pool = CanvasPool(capacity=concurrency)
    pooled_mode = not (fresh_each or not batching)
    if pooled_mode and release:
        batch = min(concurrency, count)
        for start in range(0, count, batch):
            in_flight = []
            for index in range(start, min(start + batch, count)):
                canvas, _ = pool.acquire(index)
                in_flight.append(canvas)
            for canvas in in_flight:
                pool.release(canvas)

    if fresh_each or not batching:
        created = count
        reused = 0
        # 不释放时所有画布同时存活：内存随批量线性上涨直至崩溃。
        peak_live = 1 if release else count
        peak_memory = peak_live * single_canvas_size
        released = count if release else 0
        leak = 0 if release else count
        notes = "每张图新建画布，内存随批量线性增长"
        if not release:
            notes += "，且未释放"
        strategy = "new-per-item"
        within_capacity = release
        memory_bounded = release
    elif not release:
        # 不释放就无从复用：每个条目都占一块新画布，池化失去意义。
        created = count
        reused = 0
        peak_live = count
        peak_memory = count * single_canvas_size
        released = 0
        leak = count
        within_capacity = False
        memory_bounded = False
        strategy = "pooled"
        notes = "池化已配置但从不释放，画布只增不减，内存仍会涨到崩溃"
    else:
        strategy = "pooled"
        created = pool.created
        reused = pool.reused
        # 并发上限内同时存活的画布数就是内存峰值。
        peak_live = min(concurrency, count)
        peak_memory = peak_live * single_canvas_size
        released = created
        leak = 0
        within_capacity = True
        memory_bounded = True
        notes = "批量导出复用有限的画布，并在用完后释放"

    return {
        "strategy": strategy,
        "batching": strategy == "pooled",
        "count": count,
        "concurrency": concurrency,
        "peak_live": peak_live,
        "peak_memory": peak_memory,
        "created": created,
        "reused": reused,
        "released": released,
        "leaked": leak,
        "within_capacity": within_capacity,
        "memory_bounded": memory_bounded,
        "notes": notes,
    }


# --------------------------------------------------------------------------
# 流水线：加载 → 构建 → 渲染 → 校验 → 指标 → 审计 → 回退
# --------------------------------------------------------------------------


def _default_spec(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "__dict__") and not isinstance(value, type):
        return dict(vars(value))
    return {"id": value}


def load_canvastaint(*args: Any) -> dict[str, Any]:
    """加载阶段：读取每张图应有的 CORS 属性与缓存状态。"""

    spec = _default_spec(args[0] if args else {})
    items = spec.get("images") or spec.get("items")
    if items is None:
        items = [spec]
    if isinstance(items, str):
        items = [{"url": items}]
    if not isinstance(items, (list, tuple)):
        items = [items]

    page_origin = spec.get("page_origin")
    purpose = spec.get("purpose", "export")

    loaded = []
    for index, item in enumerate(items):
        entry = item if isinstance(item, Mapping) else {"url": str(item)}
        decision = cvn_cors_attribute(
            {
                "url": entry.get("url"),
                "page_origin": entry.get("page_origin", page_origin),
                "purpose": entry.get("purpose", purpose),
                "crossorigin": entry.get("crossorigin"),
            }
        )
        cache = cvn_header_invalidate(
            {
                "headers": entry.get("headers", {}),
                "url": entry.get("url"),
                "page_origin": entry.get("page_origin", page_origin),
                "status": entry.get("status"),
                "age": entry.get("age"),
            }
        )
        loaded.append(
            {
                "index": index,
                "id": entry.get("id", f"image-{index}"),
                "url": decision["url"],
                "cross_origin": decision["cross_origin"],
                "origin": decision["origin"],
                "cache_fresh": cache["fresh"],
                "invalidate": cache["invalidate"],
                "issues": cache["issues"],
                "exportable": decision["exportable"] and cache["fresh"],
            }
        )

    return {
        "count": len(loaded),
        "images": loaded,
        "page_origin": _origin(page_origin),
        "all_exportable": all(i["exportable"] for i in loaded),
    }


def _loaded_images(spec: Mapping[str, Any]) -> list[dict[str, Any]]:
    """取出"已加载"的图片列表；原始图片规格会先走一遍加载阶段。"""

    loaded = spec.get("loaded")
    if isinstance(loaded, Mapping):
        images = loaded.get("images")
        if isinstance(images, (list, tuple)):
            return list(images)

    images = spec.get("images")
    if isinstance(images, (list, tuple)) and images:
        if all(isinstance(i, Mapping) and "exportable" in i for i in images):
            return list(images)
        return list(load_canvastaint(spec)["images"])

    if isinstance(images, str):
        return list(load_canvastaint(spec)["images"])

    return list(load_canvastaint(spec)["images"])


def build_canvastaint(*args: Any) -> dict[str, Any]:
    """构建阶段：为可导出资源规划画布实例（展示/导出分离）。"""

    spec = _default_spec(args[0] if args else {})
    loaded = _loaded_images(spec)

    reuse = bool(spec.get("reuse", True))
    canvases = []
    for index, image in enumerate(loaded):
        if not image.get("exportable", True):
            continue
        isolation = cvn_isolate_instance(
            {
                "display": {
                    "id": f"{image.get('id', index)}:display",
                    "purpose": "display",
                    "width": image.get("width", 0),
                    "height": image.get("height", 0),
                    "tainted": image.get("display_tainted", False),
                },
                "export_id": f"{image.get('id', index)}:export",
                "reuse_display_pixels": bool(spec.get("reuse_display_pixels", False)),
            }
        )
        canvases.append(
            {
                "image": image.get("id", f"image-{index}"),
                "display_id": isolation["display"]["id"],
                "export_id": isolation["export"]["id"],
                "isolated": isolation["isolated"],
                "strategy": isolation["strategy"],
            }
        )

    pool = None
    if reuse:
        pool = {
            "capacity": max(int(spec.get("concurrency", 2) or 2), 1),
            "reused_across": len(canvases) > 1,
        }

    return {
        "canvases": canvases,
        "count": len(canvases),
        "pool": pool,
        "skipped": len(loaded) - len(canvases),
        "isolated": all(c["isolated"] for c in canvases),
    }


def render_canvastaint(*args: Any) -> dict[str, Any]:
    """渲染阶段：模拟把资源画进画布，记录哪个画布被污染。"""

    spec = _default_spec(args[0] if args else {})
    build = spec.get("build")
    if build is None:
        build = build_canvastaint(spec)

    taint_display = bool(spec.get("taint_display", spec.get("display_tainted", False)))
    taint_export = bool(spec.get("taint_export", spec.get("export_tainted", False)))
    credentials_in_export = bool(spec.get("credentials_in_export", False))

    states = []
    for entry in build.get("canvases", []):
        export_tainted = taint_export or credentials_in_export
        states.append(
            {
                "image": entry.get("image"),
                "display": CANVAS_TAINTED if taint_display else CANVAS_OK,
                "export": CANVAS_TAINTED if export_tainted else CANVAS_OK,
                "isolated": entry.get("isolated", True),
                "cross_origin": spec.get("cross_origin", "anonymous"),
            }
        )

    return {
        "states": states,
        "display_tainted": taint_display,
        "export_tainted": any(s["export"] == CANVAS_TAINTED for s in states),
        "any_tainted": taint_display or any(s["export"] == CANVAS_TAINTED for s in states),
        "render_count": len(states),
    }


def validate_canvastaint(*args: Any) -> dict[str, Any]:
    """校验阶段：在真正导出前检查画布是否可导出。"""

    spec = _default_spec(args[0] if args else {})
    render = spec.get("render")
    if render is None:
        render = render_canvastaint(spec)

    precheck = cvn_precheck_capability(spec)
    states = render.get("states", [])
    loaded = spec.get("loaded") or (
        load_canvastaint(spec) if spec.get("images") is not None else None
    )

    tainted_export = any(s.get("export") == CANVAS_TAINTED for s in states)
    display_only_tainted = render.get("display_tainted") and not tainted_export

    unexportable = []
    if loaded:
        unexportable = [i for i in loaded.get("images", []) if not i.get("exportable")]

    checks = {
        "precheck_ok": precheck["can_export"],
        "export_canvas_clean": not tainted_export,
        "isolated": all(s.get("isolated", True) for s in states) if states else True,
        "display_does_not_affect_export": display_only_tainted or not render.get("display_tainted"),
        "all_resources_exportable": not unexportable,
    }

    ok = (
        checks["precheck_ok"]
        and checks["export_canvas_clean"]
        and checks["isolated"]
        and checks["all_resources_exportable"]
    )
    blockers = list(precheck["blockers"])
    if tainted_export and "canvas-tainted" not in blockers:
        blockers.append("canvas-tainted")
    if unexportable:
        # 区分"资源本身无跨域许可"与"命中了没有跨域头的旧缓存"。
        missing_header = any(
            "缺少 Access-Control-Allow-Origin" in "; ".join(i.get("issues", [])) for i in unexportable
        )
        blockers.append("cors-missing" if missing_header else "cache-stale")
        blockers = list(dict.fromkeys(blockers))

    stage = "export" if ok else "precheck"
    return {
        "ok": ok,
        "exportable": ok,
        "stage": stage,
        "blockers": blockers,
        "checks": checks,
        "precheck": precheck,
        "display_only_tainted": bool(display_only_tainted),
        "unexportable": [i.get("id") for i in unexportable],
    }


def metrics_canvastaint(*args: Any) -> dict[str, Any]:
    """指标阶段：给出可观测的计数器，便于发现\"导出到一半才失败\"。"""

    spec = _default_spec(args[0] if args else {})
    loaded = spec.get("loaded") or load_canvastaint(spec)
    build = spec.get("build") or build_canvastaint({**spec, "images": loaded.get("images", [])})
    render = spec.get("render") or render_canvastaint({**spec, "build": build})
    validation = spec.get("validate") or validate_canvastaint({**spec, "render": render})
    pool = cvn_reuse_release(
        {
            "count": build.get("count", 0) or len(build.get("canvases", [])),
            "concurrency": spec.get("concurrency", 2),
            "batching": spec.get("batching", True),
            "single_canvas_size": spec.get("single_canvas_size", 0),
            "release": spec.get("release", True),
        }
    )

    total = loaded.get("count", 0)
    exportable = sum(1 for i in loaded.get("images", []) if i.get("exportable"))
    attempts = total if validation.get("ok") else total
    return {
        "loaded": total,
        "exportable": exportable,
        "invalidated_cache": sum(1 for i in loaded.get("images", []) if i.get("invalidate")),
        "canvases": build.get("count", 0),
        "render_errors": sum(1 for s in render.get("states", []) if s.get("export") == CANVAS_TAINTED),
        "precheck_failures": 0 if validation.get("ok") else 1,
        "export_attempts": attempts,
        "export_success": exportable if validation.get("ok") else 0,
        "export_failed": max(total - exportable, 1) if not validation.get("ok") and total else total - exportable,
        "peak_canvases": pool["peak_live"],
        "pool": pool,
    }


def audit_canvastaint(*args: Any) -> dict[str, Any]:
    """审计阶段：把六个环节串成带结论的事件列表。"""

    spec = _default_spec(args[0] if args else {})
    loaded = spec.get("loaded") or load_canvastaint(spec)
    build = spec.get("build") or build_canvastaint({**spec, "images": loaded.get("images", [])})
    render = spec.get("render") or render_canvastaint({**spec, "build": build})
    validation = spec.get("validate") or validate_canvastaint({**spec, "render": render})

    events: list[dict[str, Any]] = []
    for image in loaded.get("images", []):
        events.append(
            {
                "step": "load",
                "image": image.get("id"),
                "ok": image.get("exportable", False),
                "cross_origin": image.get("cross_origin"),
                "cache_fresh": image.get("cache_fresh"),
                "detail": "; ".join(image.get("issues", [])) or "ok",
            }
        )
    events.append(
        {
            "step": "build",
            "ok": build.get("isolated", False),
            "detail": f"{build.get('count', 0)} 个独立导出画布",
        }
    )
    events.append(
        {
            "step": "render",
            "ok": not render.get("export_tainted", False),
            "detail": "导出画布被污染" if render.get("export_tainted") else "导出画布干净",
        }
    )
    events.append(
        {
            "step": "precheck",
            "ok": validation.get("precheck", {}).get("can_export", False),
            "detail": ", ".join(validation.get("blockers", [])) or "通过",
        }
    )
    events.append({"step": "validate", "ok": validation.get("ok", False), "detail": "导出前校验"})
    events.append(
        {
            "step": "fallback",
            "ok": validation.get("ok", False),
            "detail": "无需回退" if validation.get("ok") else "给出可回退提示",
        }
    )

    ok = all(event["ok"] for event in events)
    return {
        "ok": ok,
        "events": events,
        "failed_steps": [e["step"] for e in events if not e["ok"]],
        "summary": "全链路通过" if ok else "存在阻断项",
    }


def fallback_canvastaint(*args: Any) -> dict[str, Any]:
    """回退阶段：失败时返回提示 + 是否可重试，绝不声称已保存。"""

    spec = _default_spec(args[0] if args else {})
    validation = spec.get("validate") or validate_canvastaint(spec)
    if validation.get("ok"):
        return {
            "needed": False,
            "hint": None,
            "recoverable": True,
            "saved": False,
            "message": "导出成功",
        }

    blockers = validation.get("blockers") or ["canvas-tainted"]
    hint = cvn_fallback_hint({"code": blockers[0], "attempts": spec.get("attempts")})
    return {
        "needed": True,
        "hint": hint,
        "recoverable": hint["recoverable"],
        "retryable": hint["retryable"],
        "saved": False,
        "message": hint["message"],
    }


def determinism_canvastaint(*args: Any) -> dict[str, Any]:
    """确定性：同一输入多次执行，结果完全一致。"""

    spec = _default_spec(args[0] if args else {})
    runs = [replay_canvastaint(spec) for _ in range(3)]

    def fingerprint(run: Mapping[str, Any]) -> str:
        payload = {
            "load": run["load"]["count"],
            "build": run["build"]["count"],
            "validate": run["validate"]["ok"],
            "metrics": run["metrics"]["export_success"],
            "audit": run["audit"]["ok"],
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False)

    prints = [fingerprint(run) for run in runs]
    return {
        "deterministic": len(set(prints)) == 1,
        "runs": len(runs),
        "fingerprint": prints[0],
        "stable": len(set(prints)) == 1,
    }


def replay_canvastaint(*args: Any) -> dict[str, Any]:
    """重放：按固定顺序跑完整条管线，便于复现问题与回归测试。"""

    spec = _default_spec(args[0] if args else {})
    loaded = load_canvastaint(spec)
    build = build_canvastaint({**spec, "images": loaded["images"]})
    render = render_canvastaint({**spec, "build": build})
    validation = validate_canvastaint({**spec, "render": render})
    metrics = metrics_canvastaint(
        {**spec, "loaded": loaded, "build": build, "render": render, "validate": validation}
    )
    audit = audit_canvastaint(
        {**spec, "loaded": loaded, "build": build, "render": render, "validate": validation}
    )
    fallback = fallback_canvastaint({**spec, "validate": validation})
    return {
        "load": loaded,
        "build": build,
        "render": render,
        "validate": validation,
        "metrics": metrics,
        "audit": audit,
        "fallback": fallback,
        "ok": validation["ok"],
    }
