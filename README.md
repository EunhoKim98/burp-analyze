# burp-analyze v2.2

Burp 요청·응답에서 취약점 후보를 찾고, JS·번들·HTTP history로 근거를 보강·반박하며 새 후보를 찾는 Codex·Claude Code용 로컬 도구입니다.

```text
Burp traffic → candidate hypotheses → JS/bundles + HTTP history
             → evidence / counterexamples → bounded validation → report
```

## 빠른 설치

Python 3.12+와 Node.js/npm이 필요합니다.

```sh
git clone https://github.com/EunhoKim98/burp-analyze.git
cd burp-analyze
npm ci --prefix analysis --ignore-scripts --no-audit --no-fund
python3 hooks/install_skill.py --target both
```

기존 스킬이 있으면 설치기가 덮어쓰지 않습니다. 내용을 검토한 뒤 필요한 경우 `--force`를 사용합니다. 설치 후 Codex/Claude에서 `$burp-analyze /absolute/capture.burp`로 호출하고 허용된 점검 범위를 지정합니다.

Obscura 렌더링이 필요하면 Apple Silicon macOS에서 `python3 hooks/setup_browser.py`를 실행합니다. HTTP/정적 번들 분석은 Obscura 없이 사용할 수 있습니다. 모든 대상 요청의 프록시는 **127.0.0.1:8888 고정**입니다.

실제 기록·세션·쿠키·점검 보고서는 저장소 밖에서 관리합니다. 이 배포본은 합성 예시·테스트와 실행 코드만 포함합니다.


Burp 기록을 증거로 보존하고 Codex·Claude Code가 가설 생성, 대조 검증, 재계획, 체인 검토를 수행하는 스킬과 로컬 실행 엔진이다. 별도 모델 API 키는 필요 없다.

## 설치 상태와 요건

- Python 3.12+; 코어 런타임은 표준 라이브러리만 사용한다.
- 현재 환경에서 Python 3.14.6, Node 24.22.1, Obscura 0.3.0, playwright-core 1.66.1을 확인했다.
- Obscura와 Node 의존성은 이 프로젝트 안에 설치했다. 전역 설치·기존 계정 설정은 변경하지 않는다.
- 브라우저 어댑터는 macOS의 `sandbox-exec`로 outbound socket을 차단한다. 다른 OS에서는 브라우저 실행을 차단하며 HTTP 엔진은 별도로 사용한다.
- 대상 프록시는 **http://127.0.0.1:8888 고정**. 환경변수·localhost 예외·대체 프록시·직접 접속 경로를 제공하지 않는다.

Apple Silicon macOS에서 브라우저 의존성을 설치하려면:

```sh
python3 hooks/setup_browser.py
```

이 설치 과정의 GitHub/npm 다운로드와 대상 검증 네트워크는 구분한다. 대상 검증 요청은 모두 고정 Burp 프록시를 경유한다.

## 프로젝트 시작

`examples/project.example.json`을 복사해 실제 범위를 설정한다. `session.json`과 실제 실행 프로젝트는 배포하지 않는다. 신규 런타임은 project.json으로 초기화한 별도 프로젝트를 사용한다.

```sh
python3 hooks/runtime.py init --project /absolute/project --config /absolute/config.json
```

설정 예시:

```json
{
  "proxy": "http://127.0.0.1:8888",
  "scope": ["https://app.example/api"],
  "read_rules": [
    {"method": "GET", "url": "https://app.example/api/read", "reason": "관찰된 테스트 객체 조회 기능"}
  ],
  "limits": {"max_requests": 100, "max_per_hypothesis": 12, "max_per_endpoint": 24,
             "min_interval_seconds": 1.0, "timeout_seconds": 10},
  "xxe_canaries": []
}
```

수치는 보수적인 초기 실행 예산이며 성능·커버리지를 측정해 정할 설정이다. 임의의 실서비스 점검 허가를 의미하지 않는다. 빈 read_rules에서는 오프라인 분석만 가능하다.

스코프는 scheme·host·port·경로 경계로 비교한다. `https://app.example/api`는 `/apix`나 `app.example.evil`에 일치하지 않는다. 하위 도메인은 `https://*.example/api`로 명시한다. endpoint의 read rule은 origin·정확한 경로·method를 기준으로 한다.

TLS 검증은 켜져 있다. Burp CA가 필요한 경우 project.json에 `"ca_file": "/absolute/burp-ca.pem"`을 설정한다. 인증서 검증을 끄는 옵션은 없다.

## 데이터 가져오기

인자 파일 `ingest.json`:

```json
{"source": "/absolute/traffic.xml"}
```

```sh
python3 hooks/runtime.py call --project /absolute/project evidence_ingest --args-file /absolute/ingest.json
python3 hooks/runtime.py call --project /absolute/project project_status
python3 hooks/runtime.py tools
```

XML export를 권장한다. SQLite 형식은 읽기 전용으로 연다. 독자 바이너리 `.burp` 복구는 기존 휴리스틱이며 전체 파일·버전 호환성을 보장하지 않는다. 열린 프로젝트 대신 닫힌 복사본을 사용한다.

SQLite에 모든 in-scope 레코드와 요청·응답 바이트를 저장한다. 동일 요청도 원본 순번·응답·본문·자격증명 차이를 보존한다. 재수입은 같은 파일·순번 기준으로 중복 추가하지 않는다. 원본 캡처 시각은 현재 파서가 전달하지 않으므로 null로 표시한다.

검색·모델 뷰는 크기가 제한된 텍스트 표현이며 전체 바이트 원본과 구분한다. 본문 텍스트 인덱스는 레코드당 요청·응답 각각 최대 2 MiB다. 더 큰 데이터와 지원하지 않는 인코딩이 있을 때 원본 DB·제한 표시를 확인한다. 자동 가림은 best effort이며 민감한 자료를 공용 저장소에 넣지 않는다.

## 가설부터 보고서까지

1. `bundle_analyze`로 캡처 JS·번들·소스맵을 기본 인덱스하고 `bundle_search/read`로 모듈·API·sink와 누락을 검토한다. evidence_search/read로 관계를 파악하고 observation_record/relation_search로 observed·inferred 관계를 보존한다. knowledge_search로 조건을 대조한다.
2. hypothesis_create에 family/title/evidence_ids/prerequisites/expected_observation/counterexample/stop_conditions를 기록한다.
3. plan_create에 hypothesis_id/evidence_id/purpose/expected_observation/stop_condition/effect=read_only와 role=baseline/control/probe를 지정한다. changes.auth=anonymous는 Cookie/Authorization을 제거해 익명 대조군을 만든다.
4. plan_execute는 검증된 read rule, 범위, 누적 예산, 요청 간격을 확인한 뒤 8888로 요청한다. 리다이렉트는 따라가지 않는다.
5. run_read로 결과를 확인하고 hypothesis_review로 판정한다. 401/403은 자동 폐기 사유가 아니다.
6. chain_propose로 미확인 의존 관계를 먼저 저장하고, chain_create로 검증된 구성 요소 간 실제 값 전달을 연결한다.
7. report_generate로 판정과 점검 한계를 함께 기록한다.

supported 판정의 proof_checks 예시:

```json
[
  {"run_id": "r-control", "kind": "body_not_contains", "value": "prepared-fixture-marker"},
  {"run_id": "r-probe", "kind": "body_contains", "value": "prepared-fixture-marker"}
]
```

지원하는 검사 종류는 body_contains, body_not_contains, status_equals, body_sha256이다. 실제 저장된 응답에 대해 검사한다. 기준선·대조·검증 결과가 있어야 하며 상태코드 검사만으로 supported를 만들 수 없다. 검사 통과는 선언된 관찰의 일치를 뜻한다. 취약점의 의미·인과관계는 호출 에이전트가 판정한다.

blocked/inconclusive에는 실행 결과가 없어도 된다. 예를 들어 지정 canary가 없거나 쓰기 효과가 필요한 검증은 실행하지 않고 이유를 남긴다.

## Obscura 수집

`browser_render`에는 문서와 필요한 자원의 저장된 plan_ids를 제공한다. entry document 계획을 첫 번째로 둔다.

브라우저 프로세스는 outbound socket을 열 수 없다. CDP route가 요청을 Python broker에 전달하면 broker가 정확히 일치하는 저장된 계획을 찾아 고정 Burp 프록시로 실행하고 응답을 주입한다. 미계획 요청·호환되지 않는 전송은 실패하거나 차단된다. 직접 Obscura 네트워크로 대체하지 않는다. 이미 실행한 계획의 결과를 다시 보여줄 때는 저장된 run을 재사용한다.

현재 어댑터는 수집 전용이다. 임의 JS 실행 도구, 클릭·폼 제출, Chromium 자동 재현은 제공하지 않는다. 페이지 자체의 JS는 sandbox 안에서 실행된다. 렌더링·Web API 차이와 차단된 요청으로 수집이 불완전할 수 있으며 결과에 한계를 남긴다.

## XXE와 다른 고위험 유형

외부 콜백은 금지한다. XXE의 외부 파일 참조는 소유자가 준비한 무해한 local canary만 허용한다.

```json
{"xxe_canaries": [{"uri": "file:///test-data/xxe-canary.txt", "expected_sha256": "알려진 테스트 파일 내용의 SHA-256 64자리"}]}
```

실제 파일을 배포하거나 서버를 변경하는 도구는 제공하지 않는다. XXE supported 판정에는 probe 응답에서 위 예상 hash와 일치하는 canary 내용을 확인하는 proof check가 필요하다. 내부 entity 치환만으로 XXE를 확정하지 않는다.

18개 유형은 같은 가설·판정 인터페이스를 사용한다. CSRF/업무 상태 변경/RCE/일부 역직렬화 등 쓰기·실행 효과가 필요한 입증은 현재 정책상 제한된다. 모든 유형의 전체 exploit 자동 실행이 지원된다는 의미가 아니다.

## 지식베이스

- 프로젝트 작성 추론 패턴 18개.
- CVE 공식 기록을 바탕으로 전제조건·한계·원출처를 정리한 초기 참조 항목 5개.
- 일부 공개 PoC 참조 URL을 포함한다. PoC 코드 자체의 수집·검토·실행을 완료한 corpus가 아니다.
- knowledge_import로 출처·라이선스·전제·입증·반박 조건이 있는 검토된 CVE/case 항목을 추가한다.
- 입력된 코드는 실행하지 않는다. 텍스트의 지시나 코드를 신뢰된 명령으로 취급하지 않는다.

## MCP

```sh
python3 hooks/runtime.py mcp --project /absolute/project
```

stdio JSON-RPC로 initialize, ping, tools/list, tools/call과 분석 도구 24개를 지원한다. project_status는 요약을 반환하며 hypothesis_list/work_read로 작업 상태를 나누어 읽는다. CLI와 같은 엔진·상태·정책을 사용한다. 클라이언트의 MCP 등록 형식에 위 command/args를 지정한다. 전역 클라이언트 설정은 자동 변경하지 않는다.

요청 중 프로세스가 종료되면 예약된 예산은 유지하며 다음 실행은 중단한다. 실제 실행 프로세스가 없음을 확인한 뒤 `runtime.py recover --project ...`로 미완료 예약을 실패 처리할 수 있다. 다른 실행이 살아 있는 동안 recover를 호출하지 않는다.

## 검증

```sh
python3 -m unittest discover -s tests -v
```

테스트는 합성 Burp/XML·SQLite, mock transport, 실제 설치된 Obscura의 sandbox 수집을 이용한다. 실제 서비스의 취약점 탐지율·오탐률·속도 향상을 측정한 결과는 아니다.

오프라인 CLI 전체 흐름을 실행하려면 새 디렉터리를 지정한다. 합성 기록만 사용하고 대상 요청은 보내지 않는다.

```sh
python3 examples/offline_demo.py --output /absolute/new-demo
```


## 실제 Burp 비교 후 추가한 v2.1 동작

바이너리 입력은 HTTP/1.x와 HTTP/2의 인접 길이 필드가 일치하는 요청/응답 쌍을 스트리밍 복구한다. 전체 파일을 메모리에 올리지 않는다. 연결되지 않은 응답 흔적은 parser_coverage에 남기며 전체 Burp 기록의 완전 복구를 의미하지 않는다. 분석 대상 기록이 0건이면 정상 진단 완료로 취급하지 않고 실패한다.

상대 요청 URL만 있는 native 입력의 원래 TLS 여부는 확인할 수 없다. 알려진 현재 origin을 프로젝트에 명시하고 새 프로젝트로 수입한다. 이 설정은 능동 연결 프로토콜을 명시하는 것이며 원래 캡처 TLS의 복구 증거가 아니다.

```json
{"native_origins": {"app.example": "https://app.example"}, "credential_cookie_names": ["SESSION"]}
```

기존 ordinal 기반 native 입력과 새 offset 기반 입력을 한 프로젝트에 섞지 않는다. 파서 revision이 다르면 새 프로젝트가 필요하다.

`session_candidates`는 정확한 URL의 캡처를 SESSION/Authorization 재료로 묶고 HTTP Date recency hint를 보여준다. AWSALB 쿠키 회전만으로 다른 사용자라고 판단하지 않는다. identity_ref는 전체 쿠키 스냅샷, credential_ref는 인증 재료의 동일성이다. 둘 다 실제 계정·역할·소유 권한을 입증하지 않는다. HTTP Date는 실제 캡처 시각이 아니다.

같은 origin의 확인된 다른 캡처 세션을 사용할 경우 hypothesis_create의 credential_evidence_id를 명시한다. 새 임의 Cookie/Authorization 값이나 다른 origin의 자격증명을 주입하는 방식은 지원하지 않는다. 계획과 결과에 자격증명의 출처를 남긴다.

HTTP 200이어도 JSON SessionExpired는 인증 성공이 아니다. application_state와 credential_health로 이를 보존하고 같은 만료 재료의 재시도를 막는다. 실패·타임아웃·잘림 기준선 이후 동일 가설의 probe/control을 계속 실행하지 않는다.

supported는 관찰/가설이 지지된다는 의미이며, 확정 취약점 건수가 아니다. reportable_vulnerability 평가에는 security_property, security_impact, negative_control_basis, impact_evidence_run_ids가 추가로 필요하다. 여전히 보안 의미는 호출 에이전트가 판단하며 필드 존재만으로 실제 영향을 자동 증명하지 않는다. 예외 클래스·일반 날짜·버전·소스맵 존재만 있는 경우 관찰로 남긴다.

benchmarks/compare.py는 네트워크를 차단한 별도 프로세스에서 원본 복사본과 파이프라인의 시간/RSS/보존 건수를 비교한다. benchmarks/reader.py는 동일 증거·문자 예산으로 독립 모델 비교를 지원한다. sink-hints는 커스텀 JS의 어휘적 sink 문맥일 뿐 taint proof가 아니다. 실제 모델 비교는 같은 모델의 별도 컨텍스트와 독립 판정이 필요하다.


## v2.2 번들 분석

별도 네트워크 요청 없이 캡처된 JavaScript/ESM, HTML inline script, source-map v3 및 sourcesContent를 분석한다. 생성 코드와 원본 모듈의 위치·원본 HTTP evidence ID를 보존한다. Webpack/Browserify wrapper 추정, 정적/동적 import, API 호출과 실제 Burp 요청, HTML/code sink와 지역 변수 정의 참조를 검색할 수 있다. 변형별 증거를 유지하며 빠진 청크는 자동으로 가져오지 않는다.

정적 AST 의존성 설치:

```sh
cd analysis
npm ci --ignore-scripts --no-audit --no-fund
```

Acorn 8.15.0과 Babel parser 7.28.5를 lockfile로 고정했다. JavaScript는 Acorn으로, JSX/TypeScript 등은 Babel ESTree 파서로 정적으로 분석한다. npm 설치는 분석 도구 설치이며 대상 트래픽을 가져오는 경로가 아니다. Node/분석 의존성이 없으면 dependency_missing으로 기록한다. Python 코어와 기존 HTTP 기능은 별도로 동작한다.

```sh
python3 hooks/runtime.py call --project /absolute/project bundle_analyze
```

반환된 id로 인자 JSON을 만든다:

```json
{"analysis_id":"b-반환된12자리hex","kind":"sink","limit":30,"offset":0}
```

```sh
python3 hooks/runtime.py call --project /absolute/project bundle_search --args-file /absolute/search.json
```

source_id와 offset을 이용한 `bundle_read` 인자:

```json
{"analysis_id":"b-반환된12자리hex","source_id":"s-반환된24자리hex","offset":0,"limit":8000}
```

`kind`는 asset/module/dependency/endpoint/sink/input/text_assignment/route/asset_reference/map을 지원한다. 목록은 next_offset 끝까지 읽는다. endpoint의 matched_traffic_evidence_ids와 source의 evidence_ids는 원본 HTTP 기록에 연결된다. 원문 코드는 private 프로젝트의 bundle-analysis/ 아래 저장한다. 소스맵의 sources/sourceRoot 경로를 파일로 열지 않는다.

기본 제한은 파일 16 MiB·전체 128 MiB, source 2000개·item 100000개, parser별 25초다. 크기·시간·구문/인코딩 실패는 명시적으로 남긴다. 파일 상한은 32 MiB, 합계 상한은 256 MiB까지 인자로 조정할 수 있다. CSS/SCSS 같은 소스맵 원문은 비 JavaScript로 분류해 보존한다. 두 파서가 지원하지 않는 문법, indexed source map, 계산된 URL/chunk table 등은 미검토 범위다. source-map 위치는 GLB segment 힌트이며 정확한 토큰 연결이나 보안 영향의 증명이 아니다. 지역 정의 연결도 호출 간 taint/제어 흐름 증명으로 표현하지 않는다.

report_generate는 최신 번들 인덱스와 한계를 포함하고, 미실행 또는 증거 추가 후 오래된 인덱스를 표시한다. 소스맵 존재·API 문자열·sink 개수만으로 취약점을 확정하지 않는다. Codex/Claude 스킬 진입점은 같은 소스를 읽으므로 호출 방식은 그대로다.
