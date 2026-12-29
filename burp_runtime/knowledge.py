"""Reviewed reasoning templates, not an exploit collection or execution library."""
from __future__ import annotations

import json
from pathlib import Path
from .policy import PolicyError


SEEDS = [
    ("file-access", "파일·객체 접근 경계", ["download", "export", "file", "path"],
     "테스트 파일/객체의 내용과 허용된 접근 주체가 알려져 있어야 한다.",
     "같은 테스트 객체의 정상 접근·경계 밖 접근을 대조하고 반환 내용의 객체 일치를 확인한다.",
     "일반 오류 페이지·정상적으로 공개된 파일·캐시·객체 식별 오류를 구별한다."),
    ("sqli", "SQL 해석 영향", ["sql", "query", "search", "filter", "SQLSTATE", "SQLException"],
     "관찰된 입력 경로와 반복 가능한 정상 응답이 필요하다.",
     "입력 해석에 따른 응답 차이를 정상 대조군과 반복 비교하고 SQL 해석과의 연결을 입증한다.",
     "문법 검증 오류·정상 필터 동작·캐시·불안정한 데이터로 인한 차이를 배제한다."),
    ("xxe", "XML 외부 엔티티 처리", ["xml", "soap", "DOCTYPE", "entity"],
     "XML 처리 경로와 내용이 알려진 무해한 서버 측 canary가 필요하다. 외부 콜백은 금지한다.",
     "허용된 canary 내용이 엔티티 해석 결과로 응답에 나타나는지를 정상 XML과 대조한다.",
     "입력 반사·일반 XML 오류·내부 엔티티 치환만으로 XXE를 확정하지 않는다."),
    ("xss", "브라우저 출력 문맥", ["html", "script", "innerHTML", "document.write"],
     "입력에서 브라우저 sink까지의 연결과 영향을 받는 실행 주체를 알아야 한다.",
     "응답·DOM 문맥과 허용된 무해한 표식의 실행을 연결하고 브라우저 재현을 확인한다.",
     "단순 문자열 반사·HTML 삽입·자기 콘솔 실행과 실제 스크립트 실행을 구별한다."),
    ("idor", "객체 소유·인가 관계", ["user", "account", "object", "member", "tenant"],
     "테스트 객체의 소유자와 요청 계정의 권한이 알려져 있어야 한다.",
     "허용되지 않은 주체가 같은 테스트 객체의 보호된 내용을 읽는지를 대조한다.",
     "공개 객체·같은 계정 소유 객체·응답 크기 유사성·추정한 타인 ID는 확정 근거가 아니다."),
    ("auth", "인증 상태 전이", ["login", "oauth", "token", "mfa", "session"],
     "로그인 전후·추가 인증 전후의 상태와 보호된 읽기 기능이 필요하다.",
     "필요한 인증 단계를 충족하지 않은 상태로 보호된 읽기 기능에 접근되는지 확인한다.",
     "토큰·쿠키 발급만으로 완전한 인증 성공을 추정하지 않는다."),
    ("ssrf", "서버 측 자원 요청", ["url", "webhook", "fetch", "proxy", "remote"],
     "서버 측 요청임을 구별할 근거와 프로젝트 내 허용된 테스트 자원이 필요하다.",
     "콜백 없이 응답에 나타나는 지정 테스트 자원의 내용과 서버 측 처리의 연결을 검증한다.",
     "클라이언트 직접 요청·입력 반사·단순 URL 검증 오류와 구별한다. blind 경로는 미확인이다."),
    ("redirect", "리다이렉트 신뢰 경계", ["redirect", "returnurl", "next", "location"],
     "리다이렉트 응답과 후속 기능이 신뢰하는 URL의 관계가 필요하다.",
     "이동 대상의 제어와 다음 기능의 전제조건을 따로 확인한다. 자동 이동은 하지 않는다.",
     "단독 이동 가능성을 인증·정보 유출 체인으로 확대하지 않는다."),
    ("cors", "브라우저의 교차 출처 읽기", ["access-control-allow-origin", "cors", "origin"],
     "보호된 읽기 응답과 실제 브라우저의 자격증명·출처 조건이 필요하다.",
     "허용되지 않은 출처의 브라우저가 보호된 응답을 읽을 수 있는지 입증한다.",
     "헤더 반사·와일드카드만으로 credentialed 읽기를 확정하지 않는다."),
    ("csrf", "요청 주체와 의도 결합", ["csrf", "xsrf", "samesite", "referer"],
     "민감한 상태 변경 기능의 의미가 필요하다.",
     "이 프로젝트는 상태 변경을 제외하므로 정적 분석과 미확인 후보 기록까지만 수행한다.",
     "토큰 부재만으로 CSRF를 확정하지 않는다."),
    ("ssti", "서버 템플릿 평가", ["template", "render", "view", "jinja", "freemarker"],
     "사용자 입력이 서버 템플릿으로 평가될 수 있는 경로가 필요하다.",
     "허용된 무해한 평가 표식과 대조 입력으로 서버 평가와 단순 반사를 구별한다.",
     "클라이언트 템플릿 평가·정상 치환 기능을 서버 코드 실행으로 확대하지 않는다."),
    ("deserialization", "역직렬화 신뢰 경계", ["serialize", "objectinput", "pickle", "yaml"],
     "입력 형식과 서버 측 역직렬화 처리에 대한 근거가 필요하다.",
     "읽기 범위의 처리 차이와 정적 단서를 기록한다. gadget·명령 실행·파일 쓰기는 실행하지 않는다.",
     "형식 오류·클래스 이름·스택만으로 코드 실행을 확정하지 않는다."),
    ("business", "업무 상태·권한 불변식", ["approval", "workflow", "status", "permission", "role"],
     "업무 단계, 계정의 역할, 기대되는 권한 규칙이 필요하다.",
     "기록에서 읽기 경계의 불일치를 검증한다. 승인·수정·결제 등의 상태 변경은 제외한다.",
     "업무 규칙을 모르거나 필요한 역할 계정이 없으면 미확인으로 남긴다."),
    ("graphql", "GraphQL 읽기 인가", ["graphql", "query", "operationName"],
     "관찰된 읽기 operation과 객체 권한 관계가 필요하다.",
     "작고 제한된 기존 읽기 operation의 인가 차이를 확인한다.",
     "mutation·batch·재귀/고비용 쿼리를 제외한다. introspection만으로 고위험을 확정하지 않는다."),
    ("secret", "자격증명·정보 노출", ["secret", "password", "apikey", "stack", "exception"],
     "노출 위치, 정보의 용도, 공개가 허용되는지에 대한 근거가 필요하다.",
     "민감도·도달 가능성을 기록하며 발견한 자격증명으로 임의 외부 서비스에 로그인하지 않는다.",
     "공개용 키·샘플·비활성 값과 구별한다."),
    ("cache", "캐시 키와 응답 격리", ["cache", "vary", "x-cache", "age"],
     "공유 캐시의 존재와 응답의 주체·변동 요인이 필요하다.",
     "기록과 격리된 테스트 키의 읽기 결과를 분석한다. 공유 캐시 오염·무효화는 제외한다.",
     "개인 캐시·브라우저 캐시·정상 공유 콘텐츠와 구별한다."),
    ("header", "요청·응답 헤더 신뢰", ["host", "forwarded", "location", "header"],
     "헤더가 보안에 민감한 기능에 사용되는 경로가 필요하다.",
     "허용된 읽기 기능에서 신뢰 경계 영향을 구별한다. 원시 요청 분할은 실행하지 않는다.",
     "헤더 반사만으로 계정 탈취·캐시 오염을 확정하지 않는다."),
    ("rce", "서버 코드 실행 후보", ["exec", "command", "shell", "runtime", "eval"],
     "입력에서 실행 sink까지의 연결이 필요하다.",
     "명령 실행은 현재 허용 효과 밖이다. 정적 근거와 선행 취약점까지만 기록한다.",
     "에러·버전·역직렬화 후보를 RCE 성공으로 표현하지 않는다."),
]


def seeds():
    return [{"id": "pattern:" + family, "family": family, "title": title,
             "signals": signals, "prerequisites": [pre], "proof": [proof],
             "refutations": [refute], "chain_inputs": [], "chain_outputs": [],
             "sources": [], "license": "project-authored", "kind": "reasoning_pattern",
             "verified_exploit": False} for family, title, signals, pre, proof, refute in SEEDS]


def entries(store):
    bundled = json.loads((Path(__file__).resolve().parents[1] / "knowledge" / "cve-seeds.json").read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in seeds() + bundled + store.all("knowledge")}
    return list(by_id.values())


def search(store, query="", family=None):
    words = query.lower().split()
    ranked = []
    for item in entries(store):
        if family and item["family"] != family:
            continue
        text = str(item).lower()
        score = sum(word in text for word in words)
        if not words or score:
            ranked.append((score, item))
    return [item for _, item in sorted(ranked, key=lambda x: (-x[0], x[1]["id"]))[:30]]


def add(store, entry):
    required = {"id", "family", "title", "prerequisites", "proof", "refutations", "sources", "license"}
    if not required <= entry.keys() or not entry["sources"] or not entry["license"]:
        raise PolicyError("Knowledge requires provenance, license, prerequisites, proof and refutations")
    if not entry["id"].startswith(("CVE-", "case:")):
        raise PolicyError("Imported IDs must start with CVE- or case:")
    if entry["family"] not in {s[0] for s in SEEDS}:
        raise PolicyError("Unknown family")
    store.put("knowledge", entry["id"], entry)
    store.audit("knowledge_imported", {"id": entry["id"]})
    return entry
