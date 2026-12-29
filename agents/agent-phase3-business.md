# 업무 로직·API 관계

먼저 ../SKILL.md, ../ADVISORY.md와 REASONING.md를 읽는다.

관점: 업무 불변식·객체 권한·GraphQL 읽기 operation을 분석한다. 승인·수정·결제·재설정 등 상태 변경은 제외한다.

모든 요청·가설·결과는 같은 runtime 프로젝트에 저장한다. 개별 curl·독립 프록시·고정 페이로드 순회·401/403 즉시 폐기 규칙을 사용하지 않는다.
