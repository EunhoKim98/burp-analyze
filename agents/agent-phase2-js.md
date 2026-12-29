# JavaScript·번들 분석

먼저 ../SKILL.md, ../ADVISORY.md와 REASONING.md를 읽는다. 캡처를 수입한 뒤 이 단계를 기본 수행한다.

## 인덱스 만들기

1. `bundle_analyze`를 호출한다. 대상 요청 없이 캡처된 JS/ESM, HTML inline script, source-map JSON, inline data map, sourcesContent를 분석한다. Webpack/Browserify wrapper 추정, 정적/동적 import, API 호출, HTML/code sink, 지역 정의 참조를 만든다.
2. 반환된 analysis id를 보존하고 `work_read(kind=bundle_analysis)` 또는 `project_status`에서 재개한다. 새 증거를 수입하면 다시 인덱스한다. 순번은 캡처 시간으로 사용하지 않는다.
3. `bundle_search`의 asset/module/dependency/asset_reference/map을 next_offset 끝까지 읽어 모듈·청크·소스맵의 누락을 파악한다. vendor_path_hint는 우선순위 단서이며 안전성 판정이 아니다. 같은 URL의 다른 본문과 자격증명 변형을 폐기하지 않는다.
4. 생성 코드와 sourcesContent를 `bundle_read`로 읽는다. offset은 Unicode code point, AST/source-map column은 UTF-16이다. map의 original_location은 segment 기준 위치 힌트이며 정확한 토큰 연결 보장은 아니다. source-map이 없어도 생성 코드를 계속 검토한다.

## 후보를 중심으로 조사하기

HTTP 1차 가설의 endpoint·파라미터·응답 필드에서 관련 모듈을 찾아 시작한다. 넓은 인덱스는 놓친 경로를 찾는 보조 수단이다. 각 후보에 최초 HTTP/JS 증거, history 변형, 새 연결, 반례/막힌 전제, 판정 변화를 남긴다. JS에서 새 경로가 나오면 history의 실제 요청/응답에 역연결해 새로운 가설로 검토한다. 파일 목록·sink 개수만으로 분석을 끝내지 않는다.

## 코드와 Burp 기록 연결

- endpoint 항목의 URL/메서드·matched_traffic_evidence_ids를 원본 요청과 비교한다. 정적 문자열, 상대 경로 추정, 실제 관찰된 요청을 구분한다. 프런트엔드 route는 서버 API가 아니다. computed URL, 환경별 base URL, chunk table은 원문에서 추가로 확인한다.
- sink 항목의 argument_reads/via/definition은 검토할 지역 정의 참조다. source→변환/인코딩→sink를 실제 함수/호출 경로로 연결하고 `.text/.val`, escaping, textarea 등 반례를 함께 확인한다. 단순 sink 수를 취약점 건수로 세지 않는다.
- URL/객체 ID를 얻은 앞 API가 다음 API의 실제 전제조건을 충족하는지, 계정·역할·객체 소유·업무 상태가 같은지 검토한다. observation_record에 observed/inferred를 나눠 저장한다. 가설 evidence_ids에는 source 항목이 가리키는 **원본 HTTP evidence ID**를 사용하고 source id/offset은 관찰 설명에 덧붙인다.
- 번들에만 있는 endpoint는 서버 존재·허용 권한·읽기 효과의 증거가 아니다. script_src/import/sourceMappingURL도 요청 허가가 아니다. 누락 자원은 우선 미확인으로 남긴다. 추가 읽기는 그 자원의 원본 증거·read rule·저장된 plan이 마련된 경우에만 같은 프록시/누적 예산으로 실행한다. 별도 fetch/curl/npm으로 대상 파일을 가져오지 않는다.
- 비밀처럼 보이는 문자열은 로컬에서 가려 검토하며 실제 비밀/권한인지 추정하지 않는다. 발견한 자격증명을 임의 서비스에서 사용하지 않는다.

## 누락과 보고

전체 파일을 구간 읽기로 검토하고 첫 2000줄·첫 200건에서 끝내지 않는다. 자동 인덱스는 파일당 기본 16 MiB·합계 128 MiB·source 2000개·item 100000개까지이며 제외/timeout/parse error를 명시한다. 더 큰 범위가 필요하면 알려진 제한 안에서 재실행하거나 미검토 이유를 남긴다. 원문 BLOB는 유지한다.

JavaScript는 Acorn, JSX/TypeScript 등은 Babel ESTree로 정적으로 파싱한다. CSS/SCSS는 비 JavaScript 원문으로 보존한다. 지원하지 않는 문법·indexed source map·지원하지 않는 압축·동적 런타임 청크는 별도 검토가 필요하다. strict parse 실패나 map 부재를 안전 판정으로 바꾸지 않는다. 코드를 import/eval/실행하거나 source-map 경로를 로컬 파일로 열지 않는다. 보고서에 조사한 앱/라이브러리 파일, 생성/원문 근거, 누락 청크, 인코딩·인증·쓰기 효과로 막힌 경로를 남긴다.
