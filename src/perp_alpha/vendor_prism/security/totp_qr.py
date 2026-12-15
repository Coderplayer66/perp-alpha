"""纯标准库零外部依赖 RFC 6238/4226 TOTP 与离线 ISO/IEC 18004 QR SVG 编码器。

提供：
- RFC 6238 / RFC 4226 TOTP 密钥生成、otpauth URI 构造、动态口令计算与防重放校验；
- 离线 ISO/IEC 18004 Level-L Byte Mode QR 码（Version 1-L ~ Version 6-L）矩阵构建与 SVG 渲染。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from urllib.parse import quote

# ---------------------------------------------------------------------------
# RFC 6238 / RFC 4226 TOTP
# ---------------------------------------------------------------------------

_MAX_REPLAY_CACHE_SIZE = 512


def generate_totp_secret(length_bytes: int = 20) -> str:
    """生成随机熵并编码为无 '=' 填充的大写 Base32 密钥字符串（默认 20B -> 32 字符）。"""
    if length_bytes < 10:
        raise ValueError("TOTP 密钥熵长度至少应为 10 字节")
    raw = secrets.token_bytes(length_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _normalize_base32(secret_b32: str) -> str:
    cleaned = re.sub(r"[\s-]+", "", str(secret_b32 or "")).upper().rstrip("=")
    if not cleaned:
        raise ValueError("TOTP Base32 密钥不能为空")
    return cleaned


def _decode_base32_secret(secret_b32: str) -> bytes:
    cleaned = _normalize_base32(secret_b32)
    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    try:
        return base64.b32decode(padded, casefold=False)
    except Exception as exc:
        raise ValueError("TOTP Base32 密钥格式无效") from exc


def build_otpauth_uri(
    secret_b32: str,
    *,
    account: str = "LiveVault",
    issuer: str = "PrismQuant",
) -> str:
    """构造兼容 Google / Microsoft Authenticator 的精简 otpauth URI。"""
    clean_secret = _normalize_base32(secret_b32)
    _decode_base32_secret(clean_secret)
    clean_account = str(account or "").strip() or "LiveVault"
    clean_issuer = str(issuer or "").strip() or "PrismQuant"
    encoded_issuer = quote(clean_issuer, safe="")
    encoded_account = quote(clean_account, safe="")
    return (
        f"otpauth://totp/{encoded_issuer}:{encoded_account}"
        f"?secret={clean_secret}&issuer={encoded_issuer}"
    )


def compute_totp(
    secret_b32: str,
    *,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
) -> str:
    """按 RFC 4226 / RFC 6238 计算 HMAC-SHA1 动态截断验证码。"""
    if period <= 0:
        raise ValueError("TOTP 时间步长 period 必须大于 0")
    if digits <= 0 or digits > 10:
        raise ValueError("TOTP 位数 digits 必须在 1..10 之间")
    key = _decode_base32_secret(secret_b32)
    ts = time.time() if timestamp is None else float(timestamp)
    if ts < 0:
        raise ValueError("时间戳不能为负数")
    counter = int(ts // period)
    msg = counter.to_bytes(8, "big")
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    otp = binary % (10**digits)
    return f"{otp:0{digits}d}"


def verify_totp(
    secret_b32: str,
    code: str,
    *,
    timestamp: float | None = None,
    period: int = 30,
    digits: int = 6,
    window: int = 1,
    replay_cache: set[tuple[int, str]] | None = None,
) -> tuple[bool, int | None]:
    """恒定时间校验 TOTP 动态码，并可选基于 replay_cache 拦截同一时间步重放。"""
    if period <= 0:
        raise ValueError("TOTP 时间步长 period 必须大于 0")
    clean_code = re.sub(r"\s+", "", str(code or ""))
    if len(clean_code) != digits or not clean_code.isdigit():
        return False, None

    ts = time.time() if timestamp is None else float(timestamp)
    if ts < 0:
        return False, None
    current_step = int(ts // period)

    # 先验证密钥合法性
    _decode_base32_secret(secret_b32)

    offsets: list[int] = [0]
    for w in range(1, max(0, int(window)) + 1):
        offsets.append(-w)
        offsets.append(w)

    matched_step: int | None = None
    for offset in offsets:
        step = current_step + offset
        if step < 0:
            continue
        expected = compute_totp(
            secret_b32,
            timestamp=step * period,
            period=period,
            digits=digits,
        )
        if hmac.compare_digest(clean_code, expected) and matched_step is None:
            matched_step = step

    if matched_step is None:
        return False, None

    if replay_cache is not None:
        token = (matched_step, clean_code)
        if token in replay_cache:
            return False, None
        replay_cache.add(token)
        if len(replay_cache) > _MAX_REPLAY_CACHE_SIZE:
            cutoff = current_step - max(1, int(window)) - 4
            stale = [item for item in replay_cache if item[0] < cutoff]
            for item in stale:
                replay_cache.discard(item)
            while len(replay_cache) > _MAX_REPLAY_CACHE_SIZE:
                oldest = min(replay_cache, key=lambda item: item[0])
                replay_cache.discard(oldest)

    return True, matched_step


# ---------------------------------------------------------------------------
# ISO/IEC 18004 Level-L Byte Mode 离线 QR 码编码器 (Version 1-L ~ Version 6-L)
# ---------------------------------------------------------------------------

# (max_bytes, data_codewords_per_block, ec_codewords_per_block, num_blocks, align_centers, remainder_bits)
_QR_VERSION_SPECS: dict[int, tuple[int, int, int, int, tuple[int, ...], int]] = {
    1: (17, 19, 7, 1, (), 0),
    2: (32, 34, 10, 1, (6, 18), 7),
    3: (53, 55, 15, 1, (6, 22), 7),
    4: (78, 80, 20, 1, (6, 26), 7),
    5: (106, 108, 26, 1, (6, 30), 7),
    6: (134, 68, 18, 2, (6, 34), 7),
}


def _build_gf256_tables() -> tuple[list[int], list[int]]:
    gf_exp = [0] * 512
    gf_log = [0] * 256
    x = 1
    for i in range(255):
        gf_exp[i] = x
        gf_log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        gf_exp[i] = gf_exp[i - 255]
    return gf_exp, gf_log


_GF_EXP, _GF_LOG = _build_gf256_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(ec_count: int) -> list[int]:
    poly = [1]
    for i in range(ec_count):
        factor = [1, _GF_EXP[i]]
        res = [0] * (len(poly) + 1)
        for p_idx, p_val in enumerate(poly):
            for f_idx, f_val in enumerate(factor):
                res[p_idx + f_idx] ^= _gf_mul(p_val, f_val)
        poly = res
    return poly


def _rs_encode_block(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator_poly(ec_count)
    buf = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = buf[i]
        if coef != 0:
            for j in range(1, len(gen)):
                buf[i + j] ^= _gf_mul(gen[j], coef)
    return buf[len(data) :]


def _select_qr_version(byte_len: int) -> int:
    for ver in range(1, 7):
        if byte_len <= _QR_VERSION_SPECS[ver][0]:
            return ver
    raise ValueError(
        f"QR 载荷长度为 {byte_len} 字节，超出 Version 6-L 最大容量 (134 字节)"
    )


def _encode_byte_mode_codewords(payload: bytes, version: int) -> list[int]:
    _, data_per_block, _, num_blocks, _, _ = _QR_VERSION_SPECS[version]
    total_data_cw = data_per_block * num_blocks
    capacity_bits = total_data_cw * 8

    bits: list[int] = []

    def _append_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Byte Mode 指示符 (0100) + 8-bit 字符长度（Version 1~9）
    _append_bits(0b0100, 4)
    _append_bits(len(payload), 8)
    for byte in payload:
        _append_bits(byte, 8)

    # 终止符 (最多 4 个 0)
    terminator_len = min(4, capacity_bits - len(bits))
    bits.extend([0] * terminator_len)

    # 对齐字节边界
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        codewords.append(val)

    # 填充 0xEC / 0x11 至数据码字容量
    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_data_cw:
        codewords.append(pad_bytes[pad_idx & 1])
        pad_idx += 1

    return codewords


def _interleave_blocks(data_cw: list[int], version: int) -> list[int]:
    _, data_per_block, ec_per_block, num_blocks, _, _ = _QR_VERSION_SPECS[version]
    if num_blocks == 1:
        ec = _rs_encode_block(data_cw, ec_per_block)
        return data_cw + ec

    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    for b_idx in range(num_blocks):
        start = b_idx * data_per_block
        block = data_cw[start : start + data_per_block]
        data_blocks.append(block)
        ec_blocks.append(_rs_encode_block(block, ec_per_block))

    final_cw: list[int] = []
    for i in range(data_per_block):
        for b_idx in range(num_blocks):
            final_cw.append(data_blocks[b_idx][i])
    for i in range(ec_per_block):
        for b_idx in range(num_blocks):
            final_cw.append(ec_blocks[b_idx][i])
    return final_cw


def _compute_format_bits(mask_pattern: int) -> int:
    """计算 Level L (0b01) + Mask (3-bit) 的 15-bit BCH(15,5) Format Information。"""
    # Level L = 0b01, Mask = 0..7
    data = (0b01 << 3) | (mask_pattern & 0b111)
    rem = data << 10
    gen = 0x537
    for shift in range(4, -1, -1):
        if (rem >> (shift + 10)) & 1:
            rem ^= gen << shift
    raw_15 = (data << 10) | rem
    return raw_15 ^ 0x5412


def _place_finder(
    modules: list[list[int]],
    is_func: list[list[bool]],
    top: int,
    left: int,
    size: int,
) -> None:
    for dr in range(-1, 8):
        r = top + dr
        if not (0 <= r < size):
            continue
        for dc in range(-1, 8):
            c = left + dc
            if not (0 <= c < size):
                continue
            is_func[r][c] = True
            if 0 <= dr <= 6 and 0 <= dc <= 6:
                is_dark = (
                    dr in (0, 6)
                    or dc in (0, 6)
                    or (2 <= dr <= 4 and 2 <= dc <= 4)
                )
                modules[r][c] = 1 if is_dark else 0
            else:
                modules[r][c] = 0


def _place_alignment(
    modules: list[list[int]],
    is_func: list[list[bool]],
    cr: int,
    cc: int,
) -> None:
    for dr in range(-2, 3):
        for dc in range(-2, 3):
            r, c = cr + dr, cc + dc
            is_func[r][c] = True
            is_dark = max(abs(dr), abs(dc)) != 1
            modules[r][c] = 1 if is_dark else 0


def _write_format_info(
    modules: list[list[int]],
    is_func: list[list[bool]],
    size: int,
    format_bits: int,
) -> None:
    # bit 14 (MSB) -> bit 0 (LSB)
    def _bit(pos: int) -> int:
        return (format_bits >> pos) & 1

    # 左上 Finder 周围
    top_left_coords = [
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    ]
    for idx, (r, c) in enumerate(top_left_coords):
        bit_pos = 14 - idx
        modules[r][c] = _bit(bit_pos)
        is_func[r][c] = True

    # 左下 + 右上 Finder 周围
    split_coords = [
        (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
        (size - 5, 8), (size - 6, 8), (size - 7, 8),
        (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
        (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
    ]
    for idx, (r, c) in enumerate(split_coords):
        bit_pos = 14 - idx
        modules[r][c] = _bit(bit_pos)
        is_func[r][c] = True


def _mask_condition(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    if mask_id == 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    raise ValueError(f"不支持的掩码编号: {mask_id}")


def _penalty_score(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0

    # N1: 同色连续 >= 5
    for r in range(size):
        run_color = grid[r][0]
        run_len = 1
        for c in range(1, size):
            if grid[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color = grid[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    for c in range(size):
        run_color = grid[0][c]
        run_len = 1
        for r in range(1, size):
            if grid[r][c] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_color = grid[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    # N2: 2x2 同色块
    for r in range(size - 1):
        for c in range(size - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3

    # N3: 1:1:3:1:1 伪 Finder 序列
    pat_a = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    pat_b = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    for r in range(size):
        row = tuple(grid[r])
        for c in range(size - 10):
            seg = row[c : c + 11]
            if seg == pat_a or seg == pat_b:
                score += 40
    for c in range(size):
        col = tuple(grid[r][c] for r in range(size))
        for r in range(size - 10):
            seg = col[r : r + 11]
            if seg == pat_a or seg == pat_b:
                score += 40

    # N4: 深色模块比例偏离 50%
    dark_count = sum(sum(row) for row in grid)
    total = size * size
    pct = (dark_count * 100) / total
    prev5 = abs(int(pct // 5) * 5 - 50) // 5
    next5 = abs((int(pct // 5) + 1) * 5 - 50) // 5
    score += min(prev5, next5) * 10
    return score


def encode_qr_matrix(data: str) -> list[list[int]]:
    """将数据字符串编码为 ISO/IEC 18004 Level-L Byte Mode 二维布尔矩阵 (0/1)。"""
    payload = str(data).encode("utf-8")
    version = _select_qr_version(len(payload))
    size = 17 + 4 * version
    _, _, _, _, align_centers, remainder_bits = _QR_VERSION_SPECS[version]

    data_cw = _encode_byte_mode_codewords(payload, version)
    final_cw = _interleave_blocks(data_cw, version)

    bitstream: list[int] = []
    for cw in final_cw:
        for shift in range(7, -1, -1):
            bitstream.append((cw >> shift) & 1)
    bitstream.extend([0] * remainder_bits)

    modules = [[0] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    # 1. 三个 Finder Patterns + 分隔白边
    _place_finder(modules, is_func, 0, 0, size)
    _place_finder(modules, is_func, 0, size - 7, size)
    _place_finder(modules, is_func, size - 7, 0, size)

    # 2. Alignment Patterns（避开与 Finder 重叠）
    for cr in align_centers:
        for cc in align_centers:
            overlaps_finder = (
                (cr <= 8 and cc <= 8)
                or (cr <= 8 and cc >= size - 9)
                or (cr >= size - 9 and cc <= 8)
            )
            if not overlaps_finder:
                _place_alignment(modules, is_func, cr, cc)

    # 3. Timing Patterns（第 6 行与第 6 列）
    for idx in range(8, size - 8):
        val = 1 if idx % 2 == 0 else 0
        if not is_func[6][idx]:
            modules[6][idx] = val
            is_func[6][idx] = True
        if not is_func[idx][6]:
            modules[idx][6] = val
            is_func[idx][6] = True

    # 4. Dark Module (4*ver + 9, 8)
    modules[4 * version + 9][8] = 1
    is_func[4 * version + 9][8] = True

    # 5. 先占位 Format Info（防止数据区占用）
    _write_format_info(modules, is_func, size, 0)

    # 6. 双列从右向左 Zig-Zag 填充数据与纠错码字
    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        row_iter = range(size - 1, -1, -1) if upward else range(size)
        for r in row_iter:
            for c in (col, col - 1):
                if not is_func[r][c]:
                    modules[r][c] = bitstream[bit_idx] if bit_idx < len(bitstream) else 0
                    bit_idx += 1
        upward = not upward
        col -= 2

    # 7. 评估 8 种掩码选最低惩罚分，并写入对应 BCH(15,5) Format Information
    best_grid: list[list[int]] | None = None
    best_score: int | None = None
    for mask_id in range(8):
        cand = [row[:] for row in modules]
        for r in range(size):
            for c in range(size):
                if not is_func[r][c] and _mask_condition(mask_id, r, c):
                    cand[r][c] ^= 1
        fmt = _compute_format_bits(mask_id)
        _write_format_info(cand, is_func, size, fmt)
        sc = _penalty_score(cand)
        if best_score is None or sc < best_score:
            best_score = sc
            best_grid = cand

    assert best_grid is not None
    return best_grid


def render_qr_svg(data: str, *, border: int = 4, module_px: int = 5) -> str:
    """纯本地零网络请求将字符串渲染为干净的 crispEdges QR Code SVG。"""
    if border < 0:
        raise ValueError("border 不能为负数")
    if module_px <= 0:
        raise ValueError("module_px 必须大于 0")

    grid = encode_qr_matrix(data)
    size = len(grid)
    total_modules = size + 2 * border
    px_size = total_modules * module_px

    # 将每行连续深色模块合并为单条路径段，保持 SVG 简洁与边缘锐利
    path_cmds: list[str] = []
    for r, row in enumerate(grid):
        y = border + r
        c = 0
        while c < size:
            if row[c] == 1:
                start_c = c
                while c < size and row[c] == 1:
                    c += 1
                run = c - start_c
                x = border + start_c
                path_cmds.append(f"M{x} {y}h{run}v1h-{run}z")
            else:
                c += 1

    path_d = "".join(path_cmds)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'viewBox="0 0 {total_modules} {total_modules}" '
        f'width="{px_size}" height="{px_size}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{total_modules}" height="{total_modules}" fill="#ffffff"/>'
        f'<path d="{path_d}" fill="#000000"/>'
        f"</svg>"
    )


__all__ = [
    "build_otpauth_uri",
    "compute_totp",
    "encode_qr_matrix",
    "generate_totp_secret",
    "render_qr_svg",
    "verify_totp",
]
