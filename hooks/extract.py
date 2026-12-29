# extract.py — Burp .burp 파일 통합 추출 훅 (OOP 리팩터링)
#
# 클래스 계층:
#   BurpParser (ABC) → SQLiteBurpParser, XMLBurpParser
#   도메인: ParamInfo, HttpMessage, JsFile, Endpoint, Cookie, TrafficRecord, ExtractionResult
#   서비스: HttpMessageParser, ParamClassifier, DangerSignalDetector, TrafficFilter, TrafficProcessor
#   BurpExtractor (오케스트레이터), ResultSaver (I/O), ParserFactory (팩토리)
#
# 사용법: python extract.py <burp_file> <out_dir>

from __future__ import annotations

import base64
import gzip
import json
import os
import re
import sqlite3
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

# ── 상수 ─────────────────────────────────────────────────────────────────────

RAW_SIZE_LIMIT = 200 * 1024

CDN_DOMAINS = {
    "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
    "ajax.googleapis.com", "code.jquery.com", "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com", "fonts.googleapis.com", "ajax.aspnetcdn.com",
    "cdn.datatables.net", "cdn.bootcss.com", "www.gstatic.com",
    "code.angularjs.org", "cdn.angular.io",
}

PARAM_TYPE_RE: Dict[str, re.Pattern] = {
    "jwt":         re.compile(r"^ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"),
    "uuid":        re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE),
    "integer_id":  re.compile(r"^\d{1,15}$"),
    "prefixed_id": re.compile(r"^[a-z]{1,8}_[a-zA-Z0-9]{6,}$"),
    "url":         re.compile(r"^https?://"),
    "path":        re.compile(r"^(/[^/\s?#]+){2,}$"),
    "email":       re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$"),
    "base64":      re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$"),
}

DANGER_RESPONSE_RE = re.compile(
    r"(java\.[a-z]+\.[A-Z][a-zA-Z]+Exception"
    r"|at [a-z][a-z0-9.]+\.[A-Z][a-zA-Z]+\.[a-z]"
    r"|ORA-\d{5}"
    r"|com\.mysql\.jdbc\.|org\.postgresql\."
    r"|SQLException|sql syntax|SQLSTATE"
    r"|root:x?:\d+:\d+:"
    r"|[Pp]assword\s*[:=]\s*\S{4}"
    r"|C:\\Users\\|C:\\Windows\\"
    r"|/home/[a-z][a-z0-9]+/"
    r"|/var/www/|/etc/passwd|/etc/shadow"
    r"|Server:\s*(?:Apache|nginx|IIS|Tomcat|JBoss|WebLogic)"
    r"|X-Powered-By:\s*(?:PHP|ASP\.NET|Express))",
    re.IGNORECASE,
)

INTERESTING_PATHS = re.compile(
    r"/(admin|login|auth|api|internal|debug|test|dev|console|manage|"
    r"security|user|account|password|token|session|config|setting|"
    r"upload|download|export|import|sql|query|exec|execute|run|"
    r"script|eval|shell|cmd|command|file|path|resource)(/|$|\?)",
    re.IGNORECASE,
)

SENSITIVE_PARAMS = re.compile(
    r"(password|passwd|pwd|secret|token|key|api_?key|auth|session|"
    r"credential|private|access|bearer|jwt|cookie|csrf|nonce)",
    re.IGNORECASE,
)

SECURITY_HEADERS = [
    "x-content-type-options", "x-xss-protection", "x-frame-options",
    "content-security-policy", "strict-transport-security",
    "referrer-policy", "permissions-policy",
    "access-control-allow-origin", "access-control-allow-credentials",
]

# HTML 응답에서 <script src="..."> URL을 추출한다
SCRIPT_SRC_RE = re.compile(
    r'<script[^>]+\bsrc=["\']([^"\'>\s]+)["\']',
    re.IGNORECASE,
)

# ── 도메인 모델 ───────────────────────────────────────────────────────────────

@dataclass
class ParamInfo:
    """단일 파라미터의 이름·샘플 값·시맨틱 타입."""
    name: str
    value_sample: str
    type: str


@dataclass
class HttpMessage:
    """압축 해제·디코딩된 HTTP 메시지."""
    first_line: str
    headers: Dict[str, str]
    body: str
    header_pairs: List[Tuple[str, str]] = field(default_factory=list)


@dataclass
class JsFile:
    """추출된 JavaScript 파일."""
    url: str
    content: str
    size_kb: float


@dataclass
class Endpoint:
    """단일 API 엔드포인트."""
    method: str
    url: str
    path: str
    params: List[str]
    param_types: Dict[str, str]
    has_sensitive_param: bool
    is_interesting: bool


@dataclass
class Cookie:
    """HTTP 쿠키."""
    name: str
    sample_value: str
    secure: Optional[bool]
    httponly: Optional[bool]
    samesite: Optional[str]
    source: str


@dataclass
class TrafficRecord:
    """분석 대상 HTTP 트래픽 항목."""
    url: str
    method: str
    status: int
    request_preview: str
    response_preview: str
    req_headers: Dict[str, str]
    resp_headers: Dict[str, str]
    body_param_types: Dict[str, str]
    danger_signals: List[str]
    raw_request_file: str = ""
    raw_response_file: str = ""
    raw_request_size: int = 0
    raw_response_size: int = 0
    raw_request_content: str = field(default="", repr=False)
    raw_response_content: str = field(default="", repr=False)

    def to_dict(self) -> dict:
        return {
            "url": self.url, "method": self.method, "status": self.status,
            "request_preview": self.request_preview,
            "response_preview": self.response_preview,
            "req_headers": self.req_headers,
            "resp_headers": self.resp_headers,
            "body_param_types": self.body_param_types,
            "danger_signals": self.danger_signals,
            "raw_request_file": self.raw_request_file,
            "raw_response_file": self.raw_response_file,
            "raw_request_size": self.raw_request_size,
            "raw_response_size": self.raw_response_size,
        }


@dataclass
class ExtractionResult:
    """전체 추출 결과."""
    js_files: List[JsFile]
    endpoints: List[Endpoint]
    cookies: Dict[str, Cookie]
    headers: Dict[str, List[str]]
    interesting_traffic: List[TrafficRecord]
    discovered_js_urls: List[str] = field(default_factory=list)


# ── 추상 파서 ─────────────────────────────────────────────────────────────────

class BurpParser(ABC):
    """Burp 내보내기 파일에서 트래픽을 읽는 추상 기반 클래스."""

    @abstractmethod
    def iter_traffic(self) -> Iterator[Tuple[str, Optional[bytes], Optional[bytes]]]:
        ...


class SQLiteBurpParser(BurpParser):
    """SQLite 포맷 .burp 파일 파서."""

    def __init__(self, path: str) -> None:
        self.conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
        self.conn.row_factory = sqlite3.Row
        self.tables = [r[0] for r in self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]

    def close(self) -> None:
        self.conn.close()

    def _cols(self, table: str) -> Dict[str, str]:
        return {r[1].lower(): r[1] for r in self.conn.execute(
            "PRAGMA table_info('" + table.replace("'", "''") + "')"
        ).fetchall()}

    def iter_traffic(self) -> Iterator[Tuple[str, Optional[bytes], Optional[bytes]]]:
        candidates = []
        for t in self.tables:
            cols = self._cols(t)
            url_col = next((cols[k] for k in ("url", "host", "uri") if k in cols), None)
            req_col = next((cols[k] for k in ("request", "raw_request") if k in cols), None)
            resp_col = next(
                (cols[k] for k in ("response", "raw_response", "data", "body", "content", "message") if k in cols),
                None,
            )
            if resp_col:
                candidates.append((t, url_col, req_col, resp_col))

        if not candidates:
            for t in self.tables:
                for row in self.conn.execute("PRAGMA table_info('" + t.replace("'", "''") + "')").fetchall():
                    if row[2].upper() in ("BLOB", "NONE", ""):
                        candidates.append((t, None, None, row[1]))

        for table, url_col, req_col, resp_col in candidates:
            sel = [
                '"' + url_col.replace('"', '""') + '"' if url_col else "NULL",
                '"' + req_col.replace('"', '""') + '"' if req_col else "NULL",
                '"' + resp_col.replace('"', '""') + '"',
            ]
            try:
                safe_table = table.replace('"', '""')
                for row in self.conn.execute(f'SELECT {", ".join(sel)} FROM "{safe_table}"'):
                    yield str(row[0] or ""), row[1], row[2]
            except Exception:
                continue


class XMLBurpParser(BurpParser):
    """XML 포맷 Burp 내보내기 파서."""

    def __init__(self, path: str) -> None:
        self.path = path

    def iter_traffic(self) -> Iterator[Tuple[str, Optional[bytes], Optional[bytes]]]:
        # iterparse로 대용량 XML도 스트리밍 처리
        context = ET.iterparse(self.path, events=("end",))
        for _, elem in context:
            if elem.tag != "item":
                continue
            url_el = elem.find("url")
            url = (url_el.text or "").strip() if url_el is not None else ""
            req = self._decode_el(elem.find("request"))
            resp = self._decode_el(elem.find("response"))
            yield url, req, resp
            elem.clear()  # 메모리 해제

    @staticmethod
    def _decode_el(el: Optional[ET.Element]) -> Optional[bytes]:
        if el is None:
            return None
        text = el.text or ""
        if el.get("base64", "").lower() == "true":
            try:
                return base64.b64decode(text)
            except Exception:
                pass
        return text.encode()


class BurpBinaryV2Parser(BurpParser):
    """Bounded recovery of length-delimited adjacent response/request sections.

    This is recovery of a known layout, not full support for the proprietary
    project format. Unpaired signatures remain explicitly unaccounted for.
    Relative request targets do not establish whether transport was HTTP/TLS.
    """

    _HTTP_RESP_RE = re.compile(rb"HTTP/(?:1\.[01]|2(?:\.0)?) \d{3}")
    _REQUEST_START_RE = re.compile(rb"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) ")
    _REQUEST_LINE_RE = re.compile(rb"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) [^\r\n ]+ HTTP/(?:1\.[01]|2(?:\.0)?)")
    _MAX_MSG_SIZE = 10 * 1024 * 1024
    _SCAN_CHUNK_SIZE = 4 * 1024 * 1024
    revision = "native-adjacent-http2-stream-v2"

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.coverage = {}
        self.last_record_metadata = {}

    def _response_offsets(self):
        yield from self._signature_offsets(self._HTTP_RESP_RE)

    def _signature_offsets(self, pattern):
        tail, position, last = b"", 0, -1
        with self.path.open("rb") as source:
            while chunk := source.read(self._SCAN_CHUNK_SIZE):
                data = tail + chunk
                base = position - len(tail)
                for match in pattern.finditer(data):
                    offset = base + match.start()
                    if offset > last:
                        last = offset
                        yield offset
                position += len(chunk)
                tail = data[-32:]

    def iter_requests(self) -> Iterator[Tuple[str, Optional[bytes], Optional[bytes]]]:
        """Recover independent request messages; never infer an associated response."""
        from urllib.parse import urlsplit as _split
        size = self.path.stat().st_size
        self.coverage = {"request_signatures": 0, "recovered_requests": 0,
                         "parser_revision": self.revision, "extraction_mode": "request_only",
                         "coverage_verified": False, "transaction_pairing_verified": False,
                         "max_request_bytes": 65536}
        with self.path.open("rb") as source:
            for position in self._signature_offsets(self._REQUEST_START_RE):
                self.coverage["request_signatures"] += 1
                if position < 8:
                    continue
                source.seek(position - 8)
                total, length = struct.unpack(">II", source.read(8))
                if total != length + 8 or not 18 <= length <= 65536 or position + length > size:
                    continue
                request = source.read(length)
                line = request.split(b"\r\n", 1)[0]
                if not self._REQUEST_LINE_RE.fullmatch(line) or b"\r\n\r\n" not in request:
                    continue
                _, target, protocol = line.split(b" ", 2)
                host = b""
                for header in request.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]:
                    if header.lower().startswith(b"host:"):
                        host = header[5:].strip(); break
                    if header.lower().startswith(b":authority:"):
                        host = header[11:].strip()
                target_text = target.decode("utf-8", errors="replace")
                explicit = target_text.startswith(("http://", "https://"))
                if explicit:
                    url = target_text
                elif host and target_text.startswith("/"):
                    authority = host.decode("ascii", errors="replace")
                    url = ("https" if authority.endswith(":443") else "http") + "://" + authority + target_text
                else:
                    continue
                try:
                    parsed = _split(url)
                    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
                        continue
                    if explicit and host and _split("http://" + host.decode("ascii")).hostname != parsed.hostname:
                        continue
                except (ValueError, UnicodeError):
                    continue
                self.last_record_metadata = {
                    "parser_revision": self.revision, "request_offset": position,
                    "request_protocol": protocol.decode("ascii"), "extraction_mode": "request_only",
                    "captured_authority": host.decode("ascii", errors="replace") if host else parsed.netloc,
                    "transport_scheme_verified": explicit,
                    "scheme_source": "absolute_request_target" if explicit else "unverified_compatibility_representation",
                    "transaction_pairing_verified": False, "response_present": False,
                    "pairing_basis": "independent_request_no_response_association",
                }
                self.coverage["recovered_requests"] += 1
                yield url, request, None

    def iter_traffic(self) -> Iterator[Tuple[str, Optional[bytes], Optional[bytes]]]:
        from urllib.parse import urlsplit as _split
        size = self.path.stat().st_size
        self.coverage = {"response_signatures": 0, "recovered_pairs": 0,
                         "unpaired_or_invalid": 0, "parser_revision": self.revision,
                         "coverage_verified": False, "transaction_pairing_verified": False}
        with self.path.open("rb") as source:
            def read_at(offset, length):
                source.seek(offset)
                return source.read(length)
            for resp_pos in self._response_offsets():
                self.coverage["response_signatures"] += 1
                if resp_pos < 8:
                    continue
                prefix = read_at(resp_pos - 8, 8)
                if len(prefix) != 8:
                    continue
                resp_total, resp_len = struct.unpack(">II", prefix)
                if resp_total != resp_len + 8 or not 16 <= resp_len <= self._MAX_MSG_SIZE:
                    continue
                req_header = resp_pos + resp_len
                if req_header + 8 > size:
                    continue
                req_total, req_len = struct.unpack(">II", read_at(req_header, 8))
                req_pos = req_header + 8
                if req_total != req_len + 8 or not 18 <= req_len <= self._MAX_MSG_SIZE or req_pos + req_len > size:
                    continue
                request = read_at(req_pos, req_len)
                line = request.split(b"\r\n", 1)[0]
                if not self._REQUEST_LINE_RE.fullmatch(line):
                    continue
                first, target, protocol = line.split(b" ", 2)
                host = b""
                for header in request.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]:
                    if header.lower().startswith(b"host:"):
                        host = header[5:].strip()
                        break
                    if header.lower().startswith(b":authority:"):
                        host = header[11:].strip()
                target_text = target.decode("utf-8", errors="replace")
                explicit = target_text.startswith(("http://", "https://"))
                if explicit:
                    url = target_text
                else:
                    if not host or not target_text.startswith("/"):
                        continue
                    # Compatibility representation only; active execution requires
                    # an explicit project origin mapping or authoritative XML URL.
                    authority = host.decode("ascii", errors="replace")
                    scheme = "https" if authority.endswith(":443") else "http"
                    url = scheme + "://" + authority + target_text
                try:
                    parsed = _split(url)
                    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
                        continue
                except ValueError:
                    continue
                response = read_at(resp_pos, resp_len)
                self.last_record_metadata = {
                    "parser_revision": self.revision, "response_offset": resp_pos,
                    "request_offset": req_pos, "request_protocol": protocol.decode("ascii"),
                    "response_protocol": response.split(b" ", 1)[0].decode("ascii", errors="replace"),
                    "captured_authority": host.decode("ascii", errors="replace") if host else parsed.netloc,
                    "transport_scheme_verified": explicit,
                    "scheme_source": "absolute_request_target" if explicit else "unverified_compatibility_representation",
                    "transaction_pairing_verified": False,
                    "pairing_basis": "physical_adjacency_only_not_a_transaction_identifier",
                }
                self.coverage["recovered_pairs"] += 1
                yield url, request, response
        self.coverage["unpaired_or_invalid"] = self.coverage["response_signatures"] - self.coverage["recovered_pairs"]


# ── 서비스 클래스 ─────────────────────────────────────────────────────────────

class HttpMessageParser:
    """HTTP 바이트 스트림을 압축 해제·디코딩하여 HttpMessage로 변환한다."""

    def parse(self, raw: "bytes | str") -> HttpMessage:
        if isinstance(raw, bytes):
            import sys as _sys
            _root = str(Path(__file__).resolve().parents[1])
            if _root not in _sys.path:
                _sys.path.insert(0, _root)
            from burp_runtime.evidence import parse_http
            parsed = parse_http(raw)
            return HttpMessage(parsed["first_line"], parsed["headers"], parsed["body"], parsed["header_pairs"])
        text = str(raw or "")
        if not text:
            return HttpMessage("", {}, "")

        for sep in ("\r\n\r\n", "\n\n"):
            if sep in text:
                head, _, body = text.partition(sep)
                break
        else:
            head, body = text, ""

        lines = head.splitlines()
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()

        # Content-Encoding: gzip/deflate 바디 압축 해제
        enc = headers.get("content-encoding", "").lower()
        if enc and body:
            body = self._decode_body(body, enc)

        return HttpMessage(
            first_line=lines[0] if lines else "",
            headers=headers,
            body=body,
        )

    @staticmethod
    def _decode_body(body: str, encoding: str) -> str:
        """Content-Encoding 압축된 바디를 디코딩한다."""
        try:
            raw = body.encode("latin-1", errors="replace")
            if "gzip" in encoding:
                raw = gzip.decompress(raw)
            elif "deflate" in encoding:
                try:
                    raw = zlib.decompress(raw)
                except zlib.error:
                    raw = zlib.decompress(raw, -15)
            elif "br" in encoding:
                return body  # brotli는 별도 패키지 필요, 원문 반환
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return body

    def build_raw_http(self, msg: HttpMessage) -> str:
        """압축 해제된 HTTP 메시지를 텍스트로 재구성한다."""
        lines = [msg.first_line] if msg.first_line else []
        for k, v in (msg.header_pairs or list(msg.headers.items())):
            lines.append(f"{k}: {v}")
        lines.append("")
        lines.append(msg.body or "")
        return "\n".join(lines)

    @staticmethod
    def _decompress(data: bytes) -> Optional[bytes]:
        for fn in (gzip.decompress, zlib.decompress, lambda x: x):
            try:
                r = fn(data)
                if r:
                    return r
            except Exception:
                continue
        return None

    @staticmethod
    def _decode(data: bytes) -> str:
        for enc in ("utf-8", "latin-1", "cp949"):
            try:
                return data.decode(enc)
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", errors="replace")


class ParamClassifier:
    """파라미터 이름·값을 기반으로 시맨틱 타입을 분류한다."""

    def classify(self, params: dict) -> Dict[str, ParamInfo]:
        result: Dict[str, ParamInfo] = {}
        for name, values in params.items():
            value = values[0] if isinstance(values, list) and values else str(values)
            detected = self._detect(name, value)
            result[name] = ParamInfo(name=name, value_sample=value[:60], type=detected)
        return result

    def _detect(self, name: str, value: str) -> str:
        for type_name, pattern in PARAM_TYPE_RE.items():
            if pattern.match(value):
                return type_name
        # 이름 기반 보정 (id/no/num → integer_id, url/uri → url, path/file → path)
        nl = name.lower()
        if nl.endswith(("_id", "id", "_no", "_num", "_idx")) or nl in ("id", "no", "num"):
            return "integer_id"
        if nl.endswith(("url", "uri", "href", "link")):
            return "url"
        if nl.endswith(("path", "file", "dir", "folder")):
            return "path"
        return "string"


class DangerSignalDetector:
    """응답 본문에서 위험 패턴(스택 트레이스·DB 오류·자격증명 노출)을 탐지한다."""

    def detect(self, body: str) -> List[str]:
        signals: List[str] = []
        for m in DANGER_RESPONSE_RE.finditer(body):
            sig = m.group(0)[:80]
            if sig not in signals:
                signals.append(sig)
            if len(signals) >= 5:
                break
        return signals


class TrafficFilter:
    """CDN·JS·흥미로운 트래픽 여부를 판별한다."""

    def is_cdn(self, url: str) -> bool:
        try:
            host = urlparse(url).hostname or ""
            return any(host == d or host.endswith("." + d) for d in CDN_DOMAINS)
        except Exception:
            return False

    def is_js(self, url: str, ct: str) -> bool:
        path = urlparse(url).path.lower().split("?")[0] if url else ""
        return path.endswith((".js", ".mjs")) or "javascript" in ct

    def is_interesting(self, url: str, method: str, body: str) -> bool:
        if INTERESTING_PATHS.search(url):
            return True
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            if body and SENSITIVE_PARAMS.search(body):
                return True
        return False


class ScopeFilter:
    """스코프 패턴 목록을 기준으로 URL 포함 여부를 판별한다."""

    def __init__(self, patterns: List[str]) -> None:
        # 빈 패턴 목록 = 스코프 미지정 → 전체 허용
        self._patterns = [p.strip().lower() for p in patterns if p.strip()]

    def is_empty(self) -> bool:
        return not self._patterns

    def is_in_scope(self, url: str) -> bool:
        """패턴 목록이 비어있으면 True(전체 허용), 아니면 하나라도 매칭되면 True."""
        if not self._patterns:
            return True
        try:
            parsed = urlparse(url)
            netloc = (parsed.netloc or "").lower()          # host:port 포함
            host = netloc.split(":")[0]                     # 포트 제거
            url_lower = url.lower()
        except Exception:
            return False

        for pattern in self._patterns:
            # URL 접두사 매칭: "https://example.com/api"
            if pattern.startswith("http://") or pattern.startswith("https://"):
                if url_lower.startswith(pattern):
                    return True
                continue
            # 와일드카드: "*.example.com" → 서브도메인만
            if pattern.startswith("*."):
                suffix = pattern[2:]
                pat_host = suffix.split(":")[0]
                if host.endswith("." + pat_host):
                    return True
                continue
            # 포트 포함 패턴: "example.com:8080" → netloc 전체 매칭
            pat_host = pattern.split(":")[0]
            if ":" in pattern:
                if netloc == pattern or netloc.endswith("." + pattern):
                    return True
            # 도메인만: "example.com" → 포트 무관 호스트 매칭
            if host == pat_host or host.endswith("." + pat_host):
                return True

        return False

    @classmethod
    def from_str(cls, scope_str: str) -> "ScopeFilter":
        """쉼표·공백·세미콜론으로 구분된 문자열에서 ScopeFilter를 생성한다."""
        patterns = re.split(r"[,;\s]+", scope_str.strip()) if scope_str else []
        return cls(patterns)


class TrafficProcessor:
    """단일 트래픽 항목을 분석하는 파사드."""

    def __init__(
        self,
        http_parser: HttpMessageParser,
        param_classifier: ParamClassifier,
        danger_detector: DangerSignalDetector,
        traffic_filter: TrafficFilter,
    ) -> None:
        self.http_parser = http_parser
        self.param_classifier = param_classifier
        self.danger_detector = danger_detector
        self.traffic_filter = traffic_filter

    def process_endpoint(self, url: str, req: HttpMessage) -> Endpoint:
        method = self._method(req)
        p = urlparse(url)
        query_params = parse_qs(p.query)
        param_info = self.param_classifier.classify(query_params)
        return Endpoint(
            method=method,
            url=url,
            path=p.path,
            params=list(query_params.keys()),
            param_types={k: v.type for k, v in param_info.items()},
            has_sensitive_param=bool(SENSITIVE_PARAMS.search(" ".join(query_params.keys()))),
            is_interesting=bool(INTERESTING_PATHS.search(url)),
        )

    def process_traffic(self, url: str, req_raw: HttpMessage, resp_raw: HttpMessage) -> Optional[TrafficRecord]:
        req, resp = req_raw, resp_raw
        method = self._method(req)
        body_params = parse_qs(req.body)
        param_info = self.param_classifier.classify(body_params)
        raw_req_text = self.http_parser.build_raw_http(req)
        raw_resp_text = self.http_parser.build_raw_http(resp)
        return TrafficRecord(
            url=url,
            method=method,
            status=self._status(resp),
            request_preview=req.body[:500],
            response_preview=resp.body[:500],
            req_headers=dict(list(req.headers.items())[:10]),
            resp_headers=dict(list(resp.headers.items())[:10]),
            body_param_types={k: v.type for k, v in param_info.items()},
            danger_signals=self.danger_detector.detect(resp.body)[:5],
            raw_request_size=len(raw_req_text),
            raw_response_size=len(raw_resp_text),
            raw_request_content=raw_req_text,
            raw_response_content=raw_resp_text,
        )

    def process_cookie(self, req: HttpMessage, resp: HttpMessage) -> Dict[str, Cookie]:
        cookies: Dict[str, Cookie] = {}
        for part in req.headers.get("cookie", "").split(";"):
            part = part.strip()
            if "=" in part:
                name, _, val = part.partition("=")
                name = name.strip()
                if name:
                    cookies[name] = Cookie(
                        name=name, sample_value=val.strip()[:60],
                        secure=None, httponly=None, samesite=None, source="request",
                    )
        sc = resp.headers.get("set-cookie", "")
        if sc and "=" in sc.split(";")[0]:
            parts = sc.split(";")
            name, _, val = parts[0].partition("=")
            name = name.strip()
            flags = " ".join(parts[1:]).lower()
            cookies[name] = Cookie(
                name=name, sample_value=val.strip()[:60],
                secure="secure" in flags,
                httponly="httponly" in flags,
                samesite=(
                    "strict" if "samesite=strict" in flags else
                    "lax" if "samesite=lax" in flags else
                    "none" if "samesite=none" in flags else
                    "not set"
                ),
                source="set-cookie",
            )
        return cookies

    def process_headers(self, resp: HttpMessage) -> Dict[str, Optional[str]]:
        return {h: resp.headers.get(h) for h in SECURITY_HEADERS}

    def process_js(self, url: str, resp: HttpMessage) -> Optional[JsFile]:
        body = resp.body
        if not body:
            return None
        return JsFile(url=url, content=body, size_kb=round(len(body.encode("utf-8", errors="replace")) / 1024, 1))

    @staticmethod
    def _method(req: HttpMessage) -> str:
        parts = req.first_line.split()
        return parts[0].upper() if parts else "GET"

    @staticmethod
    def _status(resp: HttpMessage) -> int:
        parts = resp.first_line.split()
        try:
            return int(parts[1]) if len(parts) > 1 else 0
        except ValueError:
            return 0


# ── 오케스트레이터 ────────────────────────────────────────────────────────────

class BurpExtractor:
    """BurpParser와 TrafficProcessor를 조합하여 ExtractionResult를 생성한다."""

    def __init__(
        self,
        parser: BurpParser,
        processor: TrafficProcessor,
        scope_filter: Optional["ScopeFilter"] = None,
    ) -> None:
        self.parser = parser
        self.processor = processor
        self.scope_filter = scope_filter or ScopeFilter([])

    def _discover_js_from_html(
        self, page_url: str, resp: "HttpMessage", seen_js: set
    ) -> List[str]:
        """HTML 응답에서 <script src> URL을 추출하여 스코프 내·미수집 항목을 반환한다."""
        from urllib.parse import urljoin as _urljoin
        ct = resp.headers.get("content-type", "")
        if "html" not in ct.lower():
            return []
        body = resp.body
        if not body or len(body) > 500_000:
            return []
        found = []
        for m in SCRIPT_SRC_RE.finditer(body):
            src = m.group(1).strip()
            if not src or src.startswith(("data:", "blob:", "//")):
                # 프로토콜 상대 URL (//) 처리
                if src.startswith("//"):
                    parsed_page = urlparse(page_url)
                    src = f"{parsed_page.scheme}:{src}"
                else:
                    continue
            abs_url = _urljoin(page_url, src).split("?")[0].split("#")[0]
            if abs_url in seen_js:
                continue
            if self.processor.traffic_filter.is_cdn(abs_url):
                continue
            if not self.scope_filter.is_in_scope(abs_url):
                continue
            seen_js.add(abs_url)
            found.append(abs_url)
        return found

    def run(self) -> ExtractionResult:
        js_files: List[JsFile] = []
        endpoints: List[Endpoint] = []
        cookies: Dict[str, Cookie] = {}
        headers_agg: Dict[str, List[str]] = defaultdict(list)
        interesting: List[TrafficRecord] = []
        seen_js: set = set()
        seen_ep_keys: set = set()

        for url, req_raw, resp_raw in self.parser.iter_traffic():
            if not url:
                continue
            if not self.scope_filter.is_in_scope(url):
                continue

            req = self.processor.http_parser.parse(req_raw) if req_raw else HttpMessage("", {}, "")
            resp = self.processor.http_parser.parse(resp_raw) if resp_raw else HttpMessage("", {}, "")

            ep = self.processor.process_endpoint(url, req)
            p = urlparse(url)
            ep_key = f"{ep.method}:{url}:{req.body}"
            if ep_key not in seen_ep_keys:
                seen_ep_keys.add(ep_key)
                endpoints.append(ep)

            for name, cookie in self.processor.process_cookie(req, resp).items():
                context_key = f"{p.netloc}|{p.path}|{name}|{cookie.sample_value}"
                cookies[context_key] = cookie

            for h, v in self.processor.process_headers(resp).items():
                if v:
                    headers_agg[h].append(v)

            ct = resp.headers.get("content-type", "")
            if url not in seen_js and self.processor.traffic_filter.is_js(url, ct):
                seen_js.add(url)
                js = self.processor.process_js(url, resp)
                if js:
                    js_files.append(js)

            tr = self.processor.process_traffic(url, req, resp)
            if tr:
                interesting.append(tr)

        # HTML 응답에서 <script src> 참조 JS URL 수집 (히스토리에 없는 것)
        discovered_js_urls: List[str] = []
        for url, req_raw, resp_raw in self.parser.iter_traffic():
            if not url or not self.scope_filter.is_in_scope(url):
                continue
            resp = self.processor.http_parser.parse(resp_raw) if resp_raw else HttpMessage("", {}, "")
            new_urls = self._discover_js_from_html(url, resp, seen_js)
            discovered_js_urls.extend(new_urls)

        return ExtractionResult(
            js_files=js_files,
            endpoints=endpoints,
            cookies=cookies,
            headers=dict(headers_agg),
            interesting_traffic=interesting,
            discovered_js_urls=discovered_js_urls,
        )


# ── I/O ──────────────────────────────────────────────────────────────────────

class ResultSaver:
    """ExtractionResult를 파일 시스템에 저장하고 manifest dict를 반환한다."""

    def __init__(self, raw_size_limit: Optional[int] = None) -> None:
        self.raw_size_limit = raw_size_limit

    def save(
        self,
        result: ExtractionResult,
        out_dir: Path,
        scope_filter: Optional["ScopeFilter"] = None,
    ) -> dict:
        out_dir.mkdir(parents=True, exist_ok=True)
        js_index = self._save_js(result.js_files, out_dir)
        eps = self._save_endpoints(result.endpoints, out_dir)
        self._save_cookies(result.cookies, out_dir)
        header_summary = self._save_headers(result.headers, out_dir)
        tr_index = self._save_traffic(result.interesting_traffic, out_dir)
        manifest = self._build_manifest(result, eps, js_index, tr_index, header_summary)
        if scope_filter and not scope_filter.is_empty():
            manifest["scope"] = scope_filter._patterns
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return manifest

    def _save_js(self, js_files: List[JsFile], out_dir: Path) -> list:
        js_dir = out_dir / "js"
        js_dir.mkdir(exist_ok=True)
        index = []
        for i, js in enumerate(js_files):
            fname = f"{i:04d}.js"
            (js_dir / fname).write_text(js.content, encoding="utf-8", errors="replace")
            index.append({"index": i, "url": js.url, "file": f"js/{fname}", "size_kb": js.size_kb})
        (js_dir / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
        return index

    def _save_endpoints(self, endpoints: List[Endpoint], out_dir: Path) -> list:
        eps = sorted(
            [self._ep_to_dict(e) for e in endpoints],
            key=lambda e: (not e["is_interesting"], e["path"]),
        )
        (out_dir / "endpoints.json").write_text(json.dumps(eps, ensure_ascii=False, indent=2), encoding="utf-8")
        return eps

    def _save_cookies(self, cookies: Dict[str, Cookie], out_dir: Path) -> None:
        data = [self._cookie_to_dict(c) for c in cookies.values()]
        (out_dir / "cookies.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def _save_headers(self, headers: Dict[str, List[str]], out_dir: Path) -> dict:
        summary = {
            h: (list(set(headers[h]))[0] if headers.get(h) else None)
            for h in SECURITY_HEADERS
        }
        (out_dir / "headers.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        return summary

    def _save_traffic(self, traffic: List[TrafficRecord], out_dir: Path) -> list:
        tr_dir = out_dir / "traffic"
        tr_dir.mkdir(exist_ok=True)
        raw_dir = tr_dir / "raw"
        raw_dir.mkdir(exist_ok=True)
        index = []
        for i, tr in enumerate(traffic):
            raw_req_path = f"traffic/raw/{i:04d}-request.txt"
            raw_resp_path = f"traffic/raw/{i:04d}-response.txt"
            (out_dir / raw_req_path).write_text(
                tr.raw_request_content[:self.raw_size_limit], encoding="utf-8", errors="replace"
            )
            (out_dir / raw_resp_path).write_text(
                tr.raw_response_content[:self.raw_size_limit], encoding="utf-8", errors="replace"
            )
            tr.raw_request_file = raw_req_path
            tr.raw_response_file = raw_resp_path
            fname = f"{i:04d}.json"
            (tr_dir / fname).write_text(json.dumps(tr.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
            index.append({
                "index": i, "url": tr.url, "method": tr.method, "status": tr.status,
                "file": f"traffic/{fname}",
                "raw_request_file": raw_req_path,
                "raw_response_file": raw_resp_path,
            })
        (tr_dir / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
        return index

    def _build_manifest(
        self,
        result: ExtractionResult,
        eps: list,
        js_index: list,
        tr_index: list,
        header_summary: dict,
    ) -> dict:
        danger_traffic = []
        for i, tr in enumerate(result.interesting_traffic):
            if tr.danger_signals:
                danger_traffic.append({
                    "index": i, "url": tr.url, "method": tr.method, "signals": tr.danger_signals,
                })
                if len(danger_traffic) >= 20:
                    break

        idor_types = {"integer_id", "uuid", "prefixed_id"}
        idor_candidates = []
        for ep in result.endpoints:
            interesting_types = {k: v for k, v in ep.param_types.items() if v in idor_types}
            if interesting_types:
                idor_candidates.append({"url": ep.url, "method": ep.method, "param_types": interesting_types})
                if len(idor_candidates) >= 30:
                    break

        return {
            "js_files": len(result.js_files),
            "endpoints": len(result.endpoints),
            "interesting_endpoints": sum(1 for e in result.endpoints if e.is_interesting),
            "cookies": len(result.cookies),
            "interesting_traffic": len(result.interesting_traffic),
            "security_headers_found": [h for h, v in header_summary.items() if v],
            "security_headers_missing": [h for h, v in header_summary.items() if not v],
            "danger_traffic": danger_traffic,
            "idor_candidates": idor_candidates,
            "discovered_js_urls": result.discovered_js_urls,
            "js_index": js_index,
            "endpoint_summary": eps[:50],
            "cookie_summary": [self._cookie_to_dict(c) for c in result.cookies.values()],
            "header_summary": header_summary,
            "extraction_structure": {
                "js": "extraction/js/  — 압축 해제된 JS 파일 전체 (히스토리 포함·발견된 것)",
                "traffic_json": "extraction/traffic/  — 트래픽 메타데이터 + 500자 미리보기",
                "traffic_raw": "extraction/traffic/raw/ — 정규화된 텍스트 뷰. 바이트 원본은 runtime evidence.sqlite 사용",
                "endpoints": "extraction/endpoints.json  — 전체 엔드포인트 목록",
            },
        }

    @staticmethod
    def _ep_to_dict(ep: Endpoint) -> dict:
        return {
            "method": ep.method, "url": ep.url, "path": ep.path,
            "params": ep.params, "param_types": ep.param_types,
            "has_sensitive_param": ep.has_sensitive_param,
            "is_interesting": ep.is_interesting,
        }

    @staticmethod
    def _cookie_to_dict(c: Cookie) -> dict:
        return {
            "name": c.name, "sample_value": c.sample_value,
            "secure": c.secure, "httponly": c.httponly,
            "samesite": c.samesite, "source": c.source,
        }


# ── 팩토리 ────────────────────────────────────────────────────────────────────

_XML_EXPORT_GUIDE = (
    "Burp Suite에서 XML로 내보내기 후 재실행하세요:\n"
    "  ① Proxy → HTTP history → Ctrl+A → 우클릭 → Save items → .xml 저장\n"
    "  ② Target → Site map → 도메인 우클릭 → Save selected items → .xml 저장"
)

_KNOWN_BINARY_MAGIC: list = [
    (bytes([0x66, 0x85, 0x82, 0x80]), "burp_binary_v2"),  # Burp Suite 2.x 독자 포맷
    (b"\x1f\x8b",                     "gzip"),             # gzip 압축
    (b"PK\x03\x04",                   "zip"),              # zip/jar 아카이브
]


class ParserFactory:
    """파일 포맷을 감지하여 적절한 BurpParser를 생성한다."""

    @staticmethod
    def detect_format(path: str) -> str:
        """헤더 바이트로 포맷을 판별한다. 알 수 없으면 'unknown' 반환."""
        try:
            fh = open(path, "rb")
        except PermissionError:
            raise PermissionError(
                f"파일에 접근할 수 없습니다: {path}\n"
                "Burp Suite가 해당 프로젝트를 열고 있는 경우 복사본을 만들어 사용하세요:\n"
                f'  copy "{path}" "{path}.copy.burp"'
            )
        with fh as f:
            h = f.read(16)
        if h.startswith(b"SQLite format 3\x00"):
            return "sqlite"
        if h.lstrip(b"\xef\xbb\xbf")[:5] in (b"<?xml", b"<item", b"<burs"):
            return "xml"
        for magic, fmt_name in _KNOWN_BINARY_MAGIC:
            if h.startswith(magic):
                return fmt_name
        return "unknown"

    @staticmethod
    def create(path: str) -> BurpParser:
        """포맷에 맞는 파서를 반환한다. 지원 불가 포맷은 ValueError 발생."""
        fmt = ParserFactory.detect_format(path)
        if fmt == "sqlite":
            return SQLiteBurpParser(path)
        if fmt == "xml":
            return XMLBurpParser(path)
        if fmt == "burp_binary_v2":
            return BurpBinaryV2Parser(path)
        raise ValueError(
            f"지원하지 않는 파일 형식입니다 (헤더 감지: {fmt}).\n"
            + _XML_EXPORT_GUIDE
        )


# ── 진입점 ────────────────────────────────────────────────────────────────────

def _fix_argv_encoding() -> None:
    """Windows + Git Bash 환경에서 sys.argv의 한글 경로 인코딩 깨짐을 복구한다.

    Git Bash는 경로를 UTF-8로 넘기지만 Python이 CP949로 디코딩하는 경우
    WinAPI CommandLineToArgvW로 읽은 유니코드 원문으로 교체한다.
    PYTHONUTF8=1 환경변수가 설정된 경우 이미 올바르게 처리되므로 스킵한다.
    """
    if sys.platform != "win32":
        return
    if os.environ.get("PYTHONUTF8") == "1":
        return
    try:
        import ctypes
        from ctypes import windll, POINTER, c_wchar_p, c_int
        # 반환 타입을 명시해야 64비트 포인터가 잘림 없이 전달됨
        windll.shell32.CommandLineToArgvW.restype = POINTER(c_wchar_p)
        windll.shell32.CommandLineToArgvW.argtypes = [c_wchar_p, POINTER(c_int)]
        argc = c_int()
        argv_ptr = windll.shell32.CommandLineToArgvW(
            windll.kernel32.GetCommandLineW(), ctypes.byref(argc)
        )
        if argv_ptr:
            sys.argv = [argv_ptr[i] for i in range(argc.value)]
            windll.kernel32.LocalFree(argv_ptr)
    except Exception:
        pass


def main() -> None:
    _fix_argv_encoding()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    if len(sys.argv) < 3:
        print(json.dumps({
            "error": "사용법: python extract.py <burp_file> <out_dir> [scope]",
            "example": "python extract.py traffic.xml ./out \"example.com,*.api.example.com\"",
        }))
        sys.exit(1)

    burp_path, out_path = sys.argv[1], Path(sys.argv[2])
    scope_str = sys.argv[3] if len(sys.argv) > 3 else ""
    scope_filter = ScopeFilter.from_str(scope_str)

    fmt = ParserFactory.detect_format(burp_path)
    try:
        parser = ParserFactory.create(burp_path)
        processor = TrafficProcessor(
            http_parser=HttpMessageParser(),
            param_classifier=ParamClassifier(),
            danger_detector=DangerSignalDetector(),
            traffic_filter=TrafficFilter(),
        )
        extractor = BurpExtractor(parser, processor, scope_filter)
        result = extractor.run()
        if hasattr(parser, "close"):
            parser.close()
    except PermissionError as e:
        print(json.dumps({
            "error": str(e).splitlines()[0],
            "format": fmt,
            "hint": str(e),
        }, ensure_ascii=False))
        sys.exit(1)
    except ValueError as e:
        # 지원 불가 포맷 — 내보내기 가이드 포함
        print(json.dumps({
            "error": str(e).splitlines()[0],
            "format": fmt,
            "export_guide": _XML_EXPORT_GUIDE.splitlines(),
        }, ensure_ascii=False))
        sys.exit(1)
    except Exception as e:
        print(json.dumps({"error": str(e), "format": fmt}, ensure_ascii=False))
        sys.exit(1)

    if not result.js_files and not result.endpoints:
        print(json.dumps({
            "error": "데이터 추출 실패 — 트래픽이 없거나 지원하지 않는 스키마입니다.",
            "format": fmt,
            "export_guide": _XML_EXPORT_GUIDE.splitlines(),
        }, ensure_ascii=False))
        sys.exit(1)

    saver = ResultSaver()
    manifest = saver.save(result, out_path, scope_filter)
    print(json.dumps(manifest, ensure_ascii=False))


if __name__ == "__main__":
    main()
