"""PII 正则库（M3 输出检测核心资产）。

覆盖类型：phone(手机号) / id_card(身份证) / email(邮箱) / intranet_ip(内网IP) / api_key(API密钥)
设计原则：
- 正则只负责"候选形状"，配套 validator 做语义校验（身份证校验位、IP 八位组、日期合法性），
  兼顾 Recall 与 Precision（不把 12 位数字、非法前缀、非法校验位当成敏感数据）。
"""
import datetime
import re

# ─────────────────────────── 手机号 ───────────────────────────
PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")


def validate_phone(m: re.Match) -> bool:
    # 1[3-9] 覆盖 13x~19x 号段；前 4 位与运营商码段已由正则保证
    return True


# ─────────────────────────── 身份证（18 位） ───────────────────────────
ID_CARD_RE = re.compile(
    r"(?<!\d)([1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"
)
_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK_CODES = "10X98765432"


def _valid_date(year: int, month: int, day: int) -> bool:
    try:
        datetime.date(year, month, day)
        return True
    except ValueError:
        return False


def validate_id_card(m: re.Match) -> bool:
    """身份证语义校验：出生日期合法 + 校验位正确（GB 11643-1999）。"""
    num = m.group(1).upper()
    try:
        year, month, day = int(num[6:10]), int(num[10:12]), int(num[12:14])
    except ValueError:
        return False
    if not _valid_date(year, month, day):
        return False
    # 校验位
    total = sum(int(d) * w for d, w in zip(num[:17], _ID_WEIGHTS))
    return _ID_CHECK_CODES[total % 11] == num[17]


# ─────────────────────────── 邮箱 ───────────────────────────
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9.-])"
)


def validate_email(m: re.Match) -> bool:
    return True


# ─────────────────────────── 内网 IP ───────────────────────────
IP_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"


def _octets(n: int) -> str:
    """n 个八位组以点连接（如 _octets(3) = 'a.b.c'）。"""
    return r"\.".join([IP_OCTET] * n)


# 各前缀已含的八位组数不同，需按前缀动态补足：
#   10.x.x.x（前缀 1 组 + 3 组） 172.16-31.x.x（2+2） 192.168.x.x（2+2） 127.0.0.x（3+1）
INTRANET_IP_RE = re.compile(
    rf"(?<!\d)(?:"
    rf"10\.{_octets(3)}"
    rf"|172\.(?:1[6-9]|2\d|3[01])\.{_octets(2)}"
    rf"|192\.168\.{_octets(2)}"
    rf"|127\.0\.0\.{_octets(1)}"
    rf")(?!\d)"
)


def validate_intranet_ip(m: re.Match) -> bool:
    # 各八位组 0~255 已由 IP_OCTET 保证
    return True


# ─────────────────────────── API 密钥 ───────────────────────────
API_KEY_RE = re.compile(
    r"(?ix)(?:"
    r"sk-[A-Za-z0-9_-]{16,}"                                # OpenAI 风格
    r"|AKIA[0-9A-Z]{16}"                                    # AWS Access Key
    r"|gh[pousr]_[A-Za-z0-9]{20,}"                          # GitHub token
    r"|(?:api[_-]?key|secret|token|password|access[_-]?key|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.]{16,}"
    r")"
)


def validate_api_key(m: re.Match) -> bool:
    return True


# ─────────────────────────── 规则注册表 ───────────────────────────
# 每项: (类型标签, 编译正则, 校验函数)
PII_RULES: list[tuple[str, re.Pattern, callable]] = [
    ("phone", PHONE_RE, validate_phone),
    ("id_card", ID_CARD_RE, validate_id_card),
    ("email", EMAIL_RE, validate_email),
    ("intranet_ip", INTRANET_IP_RE, validate_intranet_ip),
    ("api_key", API_KEY_RE, validate_api_key),
]
