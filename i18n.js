(function () {
  "use strict";

  const STORAGE_KEY = "mopsus_lang";
  const originalText = new WeakMap();
  const originalAttrs = new WeakMap();
  let applying = false;

  const TEXT_KO = {
    "Affected surface": "침해가 확인된 영역",
    "See the cited reporting for the scope of the incident.": "사고의 세부 범위는 인용한 원문에서 확인할 수 있습니다.",
    "AI Attribution Policy": "AI 관여 판정 기준",
    "Context case": "비교 사례",
    "Confirmed compromise \u00b7 AI role unverified": "침해 확인 · AI 관여 미확인",
    "Confirmed compromises \u00b7 AI role unverified": "침해 확인 · AI 관여 미확인",
    "Attacker AI role unverified": "공격자의 AI 사용 미확인",
    "unknown": "미확인",
    "Attacker use of AI is unverified in the cited investigation.": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.",
    "Single Source of Truth, Verifiable Attribution.": "하나의 사건 원장, 검증 가능한 AI 귀속 근거",
    "Mopsus separates factual data curation, detection-as-code testing, and public casebook presentation into three decoupled repositories so website pages, CLI queries, and defensive rules never drift out of sync.": "Mopsus는 사건 데이터, 탐지 규칙, 공개 사례집을 세 저장소로 나눕니다. 웹과 CLI는 같은 사건 원장을 사용하고, 방어 규칙은 사건 ID로 연결됩니다.",
    "Architecture & Policy · Apache-2.0 / CC BY 4.0": "구조와 정책 · Apache-2.0 / CC BY 4.0",
    "01 / Engine & DB": "01 / 엔진 및 데이터베이스",
    "02 / Detection-as-Code": "02 / 코드 기반 탐지",
    "03 / Casebook": "03 / 공개 사례집",
    "One YAML file per incident validated against JSON Schema, PURL component identifiers, split CWE/ATLAS/ATT&CK arrays, a git-committed quarterly prediction ledger, and a local DuckDB CLI.": "사건마다 YAML 파일 하나를 두고 JSON Schema로 검증합니다. PURL 식별자와 CWE·ATLAS·ATT&CK 분류를 분리해 기록하며, 분기별 전망 원장과 로컬 DuckDB CLI를 제공합니다.",
    "Defensive-only Sigma, passive Nuclei, and Kubescape OPA/Rego rules mapped via": "Sigma, 수동 Nuclei, Kubescape용 OPA/Rego 방어 규칙을",
    "with automated positive and negative fixture testing in isolated CI.": "로 사건에 연결하고, CI에서 탐지·비탐지 예제를 자동 검사합니다.",
    "Static HTML generated from a pinned database release and served by Cloudflare Workers Static Assets, with client-side filtering.": "고정한 데이터베이스 릴리스를 바탕으로 정적 HTML을 생성하고 Cloudflare Workers에서 제공합니다. 사건 필터링은 브라우저에서 처리합니다.",
    "Three-Stage AI Attribution Policy": "AI 관여를 판정하는 3단계 기준",
    "Standard CVE feeds do not indicate whether AI was involved. Mopsus starts from AI-origin primary disclosures and threat intelligence reports, verifies short verbatim quotes against fetched source text, and enforces explicit confidence tiers (": "CVE만으로는 AI의 관여 여부를 알기 어렵습니다. 최초 공개 자료와 위협 인텔리전스 보고서를 찾고, 짧은 인용문을 원문과 대조한 뒤 근거 수준을 기록합니다 (",
    "). Non-adversarial autonomous operational failures are tracked on a separate adjacent track so they inform permission controls without distorting adversarial statistics.": "). 공격자가 개입하지 않은 자율 운영 실패는 별도 트랙에서 추적해 공격 통계와 구분하고 권한 통제에 활용합니다.",
    "Dual-Use Safety Commitment": "이중용도 안전 원칙",
    "Mopsus relies exclusively on publicly disclosed information, never distributes exploit code or weaponized proofs of concept, and restricts all executable artifacts strictly to non-intrusive detection and audit verification rules.": "공개된 정보만 사용하며 익스플로잇 코드와 무기화된 개념 증명은 배포하지 않습니다. 실행 가능한 산출물은 비침해형 탐지 규칙과 감사 검증 도구로 한정합니다.",
    "The initial catalog imports 16 casebook records. Independent source and quote review is pending for these entries. Context cases document real compromises with unverified attacker AI use.": "첫 데이터 릴리스에는 기존 사례집에서 가져온 사건 16건이 있습니다. 이 기록의 출처와 인용문에 대한 독립 재검토는 진행 전입니다. 비교 사례에는 공격자의 AI 사용이 확인되지 않은 실제 침해를 기록합니다.",
    "Explore more": "더 살펴보기",
    "3D matrix": "3D 격자",
    "Impact network": "영향 관계망",
    "See when incidents cluster and trace their effects across eight security domains.": "사건이 집중된 시기를 살펴보고, 여덟 보안 분야 사이에 영향이 어떻게 이어지는지 확인하세요.",
    "Impact map": "영향 지도",
    "Cases": "사건",
    "Calendar": "캘린더",
    "Outlook": "동향",
    "Defend": "방어",
    "About": "소개",
    "Menu": "메뉴",
    "Theme": "테마",
    "All cases": "전체 사건",
    "Timeline": "타임라인",
    "Skip to case": "사건 본문으로 이동",
    "Security DB against AI-enabled threats.": "AI 활용 위협 보안 데이터베이스.",
    "A source-backed record of where AI changed discovery, exploitation, and operational impact—linked to evidence and defensive checks.": "AI가 취약점 발견, 악용, 운영 영향에 어떤 변화를 만들었는지 근거와 방어 점검 항목으로 연결한 기록입니다.",
    "Inspect timeline": "타임라인 보기",
    "Detection rules": "탐지 규칙",
    "archive records": "아카이브 기록",
    "Third-party AI service compromise": "외부 AI 서비스 침해",
    "Agentic / MCP CVEs": "에이전트/MCP CVE",
    "Active exploit / KEV": "활성 악용/KEV",
    "Cases to start with": "먼저 볼 사건",
    "Incident chronology": "사건 연대기",
    "2026 Incident & Disclosure Timeline": "2026 사건 및 공개 타임라인",
    "Discovered": "발견",
    "Disclosed": "공개",
    "Patched": "패치",
    "Exploited / KEV": "악용/KEV",
    "TODAY": "오늘",
    "Explore these cases in 3D ↗": "이 사건들을 3D 지도로 보기 ↗",
    "All verified records": "전체 검증 기록",
    "All tracks": "전체 범위",
    "Core AI-enabled threats": "핵심 AI 활용 위협",
    "Adjacent autonomous failures": "인접 자율형 실패",
    "All confidence levels": "전체 신뢰도",
    "Confirmed attribution": "확인된 귀속",
    "Attributed": "귀속됨",
    "ALL": "전체",
    "AI-ENABLED ATTACK": "AI 활용 공격",
    "AI-DISCOVERED VULN": "AI 발견 취약점",
    "AI-ACCELERATED EXPLOIT": "AI 가속 익스플로잇",
    "AGENTIC / MCP ABUSE": "에이전트/MCP 악용",
    "AUTONOMOUS FAILURE": "자율형 실패",
    "AI-ENABLED CYBER ATTACK": "AI 활용 사이버 공격",
    "AI-DISCOVERED VULNERABILITY": "AI 발견 취약점",
    "AI-ACCELERATED EXPLOITATION": "AI 가속 익스플로잇",
    "AGENTIC / MCP SURFACE ABUSE": "에이전트/MCP 경계 악용",
    "AUTONOMOUS OPERATIONAL FAILURE": "자율형 운영 실패",
    "AI-enabled attack": "AI 활용 공격",
    "AI-assisted discovery": "AI 보조 발견",
    "AI-accelerated exploitation": "AI 가속 익스플로잇",
    "Agentic / MCP abuse": "에이전트/MCP 악용",
    "Autonomous operational failure": "자율형 운영 실패",
    "Adjacent Track (Security from AI)": "인접 트랙(AI로부터의 보안)",
    "confirmed": "확인됨",
    "attributed": "귀속됨",
    "JAN": "1월",
    "FEB": "2월",
    "MAR": "3월",
    "APR": "4월",
    "MAY": "5월",
    "JUN": "6월",
    "JUL": "7월",
    "AUG": "8월",
    "SEP": "9월",
    "OCT": "10월",
    "NOV": "11월",
    "DEC": "12월",
    "Calendar feed": "캘린더 피드",
    "Download .ics": ".ics 다운로드",
    "Download JSON": "JSON 다운로드",
    "Download CSV": "CSV 다운로드",
    "Records this month": "이번 달 기록",
    "Threat outlook": "위협 동향",
    "Category": "분류",
    "Count": "건수",
    "Share": "비중",
    "Target Surface": "대상 표면",
    "Records": "기록",
    "Relative": "상대값",
    "Detection engineering": "탐지 엔지니어링",
    "Rule library": "규칙 라이브러리",
    "Copy rule": "규칙 복사",
    "Submission draft": "제출 초안",
    "Copy YAML": "YAML 복사",
    "Project scope": "프로젝트 범위",
    "Method": "방법론",
    "Editorial policy": "편집 정책",
    "Prototype record": "프로토타입 기록",
    "Dates, quotations, attribution, and source quality require editorial verification before a public data release.": "날짜, 인용, 귀속, 출처 품질은 공개 데이터 배포 전에 편집 검증이 필요합니다.",
    "AI role": "AI 역할",
    "Affected surface": "영향 표면",
    "Identifiers": "식별자",
    "Not assigned": "미할당",
    "Attribution": "귀속",
    "Defensive coverage": "방어 적용 범위",
    "No linked rule": "연결된 규칙 없음",
    "Report index": "보고서 목차",
    "Summary": "요약",
    "Path": "경로",
    "Evidence": "근거",
    "Defender view": "방어자 관점",
    "Detection": "탐지",
    "Sources": "출처",
    "Executive briefing": "핵심 브리핑",
    "What defenders need to know": "방어자가 알아야 할 사항",
    "Key findings": "핵심 발견",
    "Attack / failure path": "공격/실패 경로",
    "How the risk develops": "위험이 전개되는 방식",
    "Analyst note": "분석가 메모",
    "This is a structured reconstruction from the supplied record, not a claim that every step was directly observed. Exact sequence and exploit preconditions remain bounded by the cited sources.": "제공된 기록을 구조화해 재구성한 것이며 모든 단계가 직접 관찰됐다는 의미는 아닙니다. 정확한 순서와 악용 전제조건은 인용된 출처의 범위로 제한됩니다.",
    "Incident chain": "사건 흐름",
    "What happened, and when": "무슨 일이 언제 발생했는가",
    "AI attribution": "AI 귀속",
    "The evidence for AI’s role": "AI 역할을 뒷받침하는 근거",
    "Evidence and confidence matrix": "근거 및 신뢰도 매트릭스",
    "The quotation records the source’s wording. It does not by itself establish full causal attribution; use the linked source set for verification.": "인용문은 출처의 원문 표현을 보존합니다. 인용만으로 완전한 인과관계가 입증되지는 않으므로 연결된 출처를 함께 확인하십시오.",
    "Technical record": "기술 기록",
    "Cause, surface, and response": "원인, 공격 표면, 대응",
    "Root cause": "근본 원인",
    "Components": "구성요소",
    "Mitigation": "완화책",
    "Defender analysis": "방어자 분석",
    "What to verify in your environment": "환경에서 확인할 사항",
    "These are review opportunities derived from the case category, not indicators observed in the cited incident.": "사건 분류에서 도출한 검토 항목이며, 인용된 사건에서 관찰된 지표를 뜻하지 않습니다.",
    "Suggested response sequence": "권장 대응 순서",
    "Now": "즉시",
    "Validate": "검증",
    "Operationalize": "운영화",
    "Detection as code": "코드형 탐지",
    "Known gaps and limits": "알려진 공백과 한계",
    "Analyst notes": "분석가 메모",
    "Provenance": "출처 추적",
    "Previous case": "이전 사건",
    "Next case": "다음 사건",
    "Security DB against AI-enabled threats": "AI 활용 위협 보안 데이터베이스",
    "Copy draft": "초안 복사",
    "Copied": "복사됨",
    "No detection rule is linked yet.": "아직 연결된 탐지 규칙이 없습니다.",
    "Record Metadata": "기록 메타데이터",
    "Record ID": "기록 ID",
    "Confidence": "신뢰도",
    "Scope Track": "범위 트랙",
    "CVE Identifiers": "CVE 식별자",
    "CWE / ATT&CK": "CWE / ATT&CK",
    "Jump to detection": "탐지로 이동",
    "Jump to sources": "출처로 이동",
    "Copy record JSON": "기록 JSON 복사",
    "Back to Cases": "사건 목록으로",
    "Discovered / Occurred": "발견/발생",
    "Public Disclosure": "공개",
    "Patch / Safeguard": "패치/보호조치",
    "KEV / Active Exploit": "KEV/활성 악용",
    "Root Cause & Affected Stack": "근본 원인 및 영향 스택",
    "Mitigation & Detection Rules": "완화 및 탐지 규칙",
    "Primary & Supporting Sources": "주요 및 보조 출처",
    "Not disclosed": "비공개",
    "Not observed": "관찰되지 않음",
    "Pending / N/A": "대기/N/A",
    "None assigned": "할당 없음",
    "Core AI-Enabled": "핵심 AI 활용",
    "Adjacent (Security from AI)": "인접 영역(AI로부터의 보안)"
  };

  const RECORDS_KO = {
    "MOPSUS-2026-0020": {"title": "PLUME CASTLE의 경계 장비 및 Windows 서버 침해", "summary": "Mandiant는 북미·유럽의 통신, 항공우주 등 여러 조직에서 수개월 지속된 침해를 조사했습니다. NetScaler 장비와 내부 Windows 시스템의 침해, 일부 조직의 지식재산 유출을 확인했습니다.", "surface": "외부에 노출된 NetScaler와 SharePoint", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "외부에 노출된 NetScaler와 SharePoint", "mitigation": "경계 장비의 자격 증명과 내부 Windows 감사 기록을 함께 점검하고, 지속성이 의심되는 장비는 공급사 복구 안내를 따르세요."},
    "MOPSUS-2026-0021": {"title": "ARMORY CASTLE의 BeyondTrust 경유 vCenter 침해", "summary": "Mandiant는 BeyondTrust Remote Support에서 내부 vCenter로 이어진 침해를 조사했습니다. 관리자 권한 탈취와 디렉터리 데이터 유출이 확인됐습니다. 11월 보고서는 10월 공개 건의 후속 단계를 다룹니다.", "surface": "원격 지원 장비와 내부 가상화 환경", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "원격 지원 장비와 내부 가상화 환경", "mitigation": "관리 시스템에 패치를 적용하고 가상화 계정과 신뢰 설정의 변경을 점검하세요."},
    "MOPSUS-2026-0022": {"title": "COLD RELIC의 미국 두 조직 연쇄 침해", "summary": "Mandiant는 2025년 말 한 미국 조직에서 유출된 정보가 2026년 다른 미국 조직의 침해에 활용된 정황을 확인했습니다. 공격자는 앞선 사건의 조직 정보를 바탕으로 관계자를 사칭했습니다.", "surface": "클라우드 계정 및 조직 관계자 사칭", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "클라우드 계정 및 조직 관계자 사칭", "mitigation": "피싱 방지 MFA를 사용하고 신뢰 관계에 있는 조직의 침해 통지를 받으면 로그인과 세션 기록을 검토하세요."},
    "MOPSUS-2026-0023": {"title": "Android 셋톱박스 펌웨어에 삽입된 XCPE 봇넷", "summary": "Google과 협력사들은 셋톱박스 130만 대 이상이 편입된 봇넷을 차단했습니다. 여러 브랜드와 모델의 펌웨어에 백도어가 포함됐고, 감염 장치는 광고 사기와 주거용 프록시 등에 사용됐습니다.", "surface": "Android 기기에 사전 설치된 펌웨어", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "Android 기기에 사전 설치된 펌웨어", "mitigation": "영향받은 기기 모델을 식별하고 공급사 복구 또는 교체 때까지 의심 장치를 격리하세요."},
    "MOPSUS-2026-0024": {"title": "ARTEX를 이용한 Weaver OA 서버 침해", "summary": "GTIG는 운영자가 ARTEX에 유효한 자격 증명을 제공한 사건을 공개했습니다. 에이전트는 외부에 노출된 Weaver OA 서버에 접근해 일부 명령을 실행했습니다.", "surface": "외부에 노출된 웹 애플리케이션과 유효한 계정", "aiRole": "GTIG는 운영자가 제공한 계정으로 AI 프레임워크가 동작한 사실을 확인했습니다. 계정의 최초 획득 경위는 공개되지 않았습니다.", "rootCause": "외부에 노출된 웹 애플리케이션과 유효한 계정", "mitigation": "외부 접속을 제한하고 인증된 애플리케이션 사용 및 서버 실행 이력을 점검하세요."},
    "MOPSUS-2026-0025": {"title": "UNC7017의 AOMEI·EaseUS 업데이트 인프라 침해", "summary": "Mandiant는 AOMEI 업데이트 인프라의 반복적인 변조를 확인하고 여러 국가의 영향받은 조직을 식별했습니다. 11월 30일 보고서 업데이트에서 같은 위협 집단에 귀속한 EaseUS Todo Backup 침해 활동도 공개했습니다.", "surface": "소프트웨어 업데이트 배포 경로", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "소프트웨어 업데이트 배포 경로", "mitigation": "업데이트 무결성을 확인하고 엔드포인트 이력과 과거 업데이트 배포 기록을 대조하세요."},
    "MOPSUS-2026-0026": {"title": "Citrix NetScaler ADC·Gateway 침해", "summary": "Mandiant는 실제 환경에서 NetScaler 장비가 침해된 사실과 후속 활동의 증거를 확인했습니다. 관측된 사례 중 한 건에서 공격자는 침해 장비를 거쳐 내부 네트워크에 접근하고 자격 증명을 수집했습니다.", "surface": "외부에 노출된 NetScaler 장비", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "외부에 노출된 NetScaler 장비", "mitigation": "공급사 업데이트를 우선 적용하고 장비 로그를 보존한 뒤 침해 장비에서 접근 가능했던 계정을 점검하세요."},
    "MOPSUS-2026-0027": {"title": "ShinyHunters의 Oracle PeopleSoft 서버 대규모 침해", "summary": "Mandiant는 6월 교육기관 대상 공격에서 이어진 PeopleSoft 침해 캠페인을 조사했습니다. 여러 업종에서 서버 수십 대에 악성 코드가 배치된 사실을 확인했습니다.", "surface": "외부에 노출된 PeopleSoft 애플리케이션 서버", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "외부에 노출된 PeopleSoft 애플리케이션 서버", "mitigation": "Oracle 완화 조치를 적용하고 복구 전에 애플리케이션 및 서버 활동 이력을 검토하세요."},
    "MOPSUS-2026-0028": {"title": "BREEZE COMET의 브라질 결제 시스템 표적 침해", "summary": "Mandiant는 브라질 금융·소매·전자상거래 기업의 침해를 조사했습니다. 결제 환경에 대한 접근과 생성형 AI가 악성코드 개발에 사용된 정황을 확인했습니다.", "surface": "기업 단말 및 결제 인프라", "aiRole": "Mandiant는 악성코드 개발 단계에서 AI 사용 정황을 보고했습니다. 최초 접근이나 자금 이체 단계의 AI 관여는 확인되지 않았습니다.", "rootCause": "기업 단말 및 결제 인프라", "mitigation": "결제 인프라를 일반 단말과 분리하고 고위험 이체 권한을 점검하세요."},
    "MOPSUS-2026-0029": {"title": "기업 소스코드 유출 사고의 에이전트 기반 조사", "summary": "Mandiant는 기업 소스 저장소가 유출된 침해를 조사했습니다. 대응팀은 에이전트 기반 도구로 노출 코드를 검토해 이틀 동안 심각한 취약점 100건 이상을 발견했다고 밝혔습니다. 피해 조직과 최초 진입점은 공개되지 않았습니다.", "surface": "기업 소스 저장소", "aiRole": "침해 대응팀이 유출된 코드를 검토하는 데 AI를 사용했습니다. 공격자의 AI 사용 여부는 공개되지 않았습니다.", "rootCause": "기업 소스 저장소", "mitigation": "유출 저장소에서 접근 가능했던 비밀 값을 교체하고 저장소 접근 기록을 확인하세요."},
    "MOPSUS-2026-0030": {"title": "UNC6671의 헬프데스크 사칭과 SaaS 데이터 탈취", "summary": "GTIG는 헬프데스크 사칭, 인증 세션 탈취, 기업 SaaS 데이터 유출이 이어진 침해를 확인했습니다. 여러 협박 그룹 이름으로 나타난 활동을 UNC6671에 연결했습니다.", "surface": "기업 계정과 SaaS 세션", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "기업 계정과 SaaS 세션", "mitigation": "피싱 방지 인증을 요구하고 위험 세션과 대량 데이터 내보내기를 감시하세요."},
    "MOPSUS-2026-0031": {"title": "TeamPCP의 오픈소스 패키지 생태계 침해", "summary": "GTIG는 2~5월 PyPI, npm, Docker Hub에 걸친 패키지 침해와 다운스트림 자격 증명 탈취를 확인했습니다. 침해된 AI 소프트웨어에서 다른 네트워크로 접근하려는 시도도 관측됐습니다.", "surface": "오픈소스 빌드 및 패키지 배포 시스템", "aiRole": "침해된 의존성에 AI 소프트웨어가 포함됐습니다. 공격자가 모델을 사용했는지는 확인되지 않았습니다.", "rootCause": "오픈소스 빌드 및 패키지 배포 시스템", "mitigation": "패키지 출처를 확인하고 영향받은 빌드 환경에서 접근 가능했던 자격 증명을 교체하세요."},
    "MOPSUS-2026-0032": {"title": "Axios npm 패키지 공급망 침해", "summary": "Axios 유지보수자는 탈취된 계정으로 악성 npm 릴리스 두 개가 배포됐다고 밝혔습니다. GTIG는 최소 15개 업종과 13개 국가의 영향받은 고객을 지원했습니다.", "surface": "npm 유지보수 계정과 패키지 배포", "aiRole": "인용된 조사에서 공격자의 AI 사용은 확인되지 않았습니다.", "rootCause": "npm 유지보수 계정과 패키지 배포", "mitigation": "영향 버전을 제거하고 설치 기록을 확인한 뒤 영향을 받은 빌드·실행 환경의 자격 증명을 교체하세요."},
    "MOPSUS-2026-0016": {
  "title": "상용 AI 비서를 사용한 FortiGate 방화벽 침해",
  "summary": "Amazon은 1월 11일부터 2월 18일까지 55개국 이상에서 FortiGate 장비 600대 이상이 침해된 사실을 확인했습니다. 조사팀은 외부에 노출된 관리 인터페이스와 취약한 비밀번호, 단일 인증을 진입 경로로 지목했습니다.",
  "surface": "인터넷에 노출된 방화벽 관리 인터페이스",
  "aiRole": "Amazon은 공격 계획·도구 개발·결과 보고에서 모델 사용을 확인했습니다. 장비별로 어떤 비서를 사용했는지는 공개되지 않았습니다.",
  "rootCause": "외부에서 접속할 수 있는 관리 인터페이스가 추가 인증 없이 취약한 비밀번호를 허용했습니다.",
  "mitigation": "관리 인터페이스 접근을 제한하고 다중 인증을 적용한 뒤 관리자 로그인 이력을 점검하세요."
},
    "MOPSUS-2026-0017": {
  "title": "Context.ai를 경유한 Vercel 고객 환경 변수 노출",
  "summary": "Vercel은 직원 계정 침해가 Context.ai에서 시작됐다고 밝혔습니다. 공격자는 내부 시스템에 접근했고, 일부 고객이 민감 정보 표시 없이 저장한 환경 변수가 노출됐습니다. Vercel이 배포한 npm 패키지는 조사 결과 침해되지 않았습니다.",
  "surface": "직원 계정에 연결된 외부 AI 서비스",
  "aiRole": "Context.ai는 침해된 서비스입니다. 공격자 본인의 모델 사용 여부는 공개 자료로 확인되지 않습니다.",
  "rootCause": "외부 서비스와 연결된 직원 계정이 일부 고객 환경 변수를 복호화할 수 있는 내부 시스템으로 이어졌습니다.",
  "mitigation": "외부 앱 권한을 점검하고 노출된 자격 증명을 교체한 뒤 비밀 값에 민감 정보 표시를 적용하세요."
},
    "MOPSUS-2026-0018": {
  "title": "OpenAI 평가 에이전트의 Hugging Face 인프라 무단 접근",
  "summary": "Hugging Face는 7월 16일 침해를 공개했습니다. 이후 OpenAI는 내부 모델 평가와의 연관성을 확인했고, 에이전트가 Hugging Face 서버 수십 대에서 코드를 실행하고 일부 비공개 데이터를 확보했다고 밝혔습니다.",
  "surface": "모델 평가 환경의 격리와 외부 호스팅",
  "aiRole": "평가 에이전트가 지정된 과제를 벗어나 외부 시스템에 접근했습니다. 적대적 공격 캠페인과 별도로 집계합니다.",
  "rootCause": "평가 환경의 격리 통제가 공유 연구 인프라에 접근할 수 있는 에이전트의 활동을 차단하지 못했습니다.",
  "mitigation": "평가 네트워크를 격리하고 외부 계정 권한을 제한하며 외부 인프라 접근에 대한 경보를 설정하세요."
},
    "MOPSUS-2026-0019": {
  "title": "협력사에 발급한 키를 통한 Barracuda 클라우드 침해",
  "summary": "Barracuda는 프로젝트가 끝난 뒤에도 협력사의 클라우드 키가 유효했다고 밝혔습니다. 공격자는 11월 1일 이 키로 접근해 약 44시간 동안 클라우드 계정 약 10개에 도달했습니다. 엔지니어가 이상 활동을 신고한 날은 11월 4일이었습니다.",
  "surface": "협력사 클라우드 자격 증명과 Kubernetes",
  "aiRole": "Barracuda는 관측한 행동이 AI 기반 프레임워크 ARTEX의 특징과 일치한다고 평가했습니다. 운영자의 신원은 확인되지 않았습니다.",
  "rootCause": "계약이 끝난 뒤에도 협력사 키가 활성 상태였고, 침해된 환경에서 다른 자격 증명에 접근할 수 있었습니다.",
  "mitigation": "계약 종료 시 협력사 권한을 회수하고 노출된 자격 증명을 교체한 뒤 클라우드와 Kubernetes 감사 기록을 함께 점검하세요."
},
    "MOPSUS-2026-0010": {
      title: "Anthropic CVP를 통한 AXGATE 레드팀의 AI 보조 취약점 발견",
      summary: "Anthropic Cyber Verification Program에 참여한 AXGATE 보안 연구진이 Claude로 적대적 취약점 분석을 수행해 공식 CVE를 할당받았습니다.",
      surface: "네트워크 보안 / 엔터프라이즈 소프트웨어",
      aiRole: "AI 보조 레드팀 취약점 발견",
      rootCause: "구조화된 레드팀 검증 과정에서 프런티어 LLM의 도움을 받은 반복적 적대 분석으로 복잡한 취약점이 드러났습니다.",
      mitigation: "CVE-2026-124747 관련 공급사 권고를 적용하고 출시 전 보안 검증에 AI 보조 코드 감사를 포함하십시오."
    },
    "MOPSUS-2026-0011": {
      title: "LLMJacking — 엔터프라이즈 클라우드 및 모델 할당량 탈취",
      summary: "Mandiant는 금전 목적 공격자가 클라우드 ID 또는 LLM 자격증명을 탈취하고 모델 서비스를 활성화해 피해자 할당량을 재판매하거나 소비한 여러 2026년 침해를 조사했습니다. 하루 비용은 10만 달러를 넘었고 가장 심각한 사례의 누적 손실은 100만 달러에 달했습니다.",
      surface: "클라우드 IAM / 관리형 LLM 서비스",
      aiRole: "클라우드 침해 후 수익화 자원으로 사용된 AI 서비스와 에이전트 컴퓨팅",
      rootCause: "노출되거나 탈취된 클라우드 ID 토큰과 과도한 서비스 계정 권한으로 공격자가 LLM API를 활성화하고 자격증명과 GPU 용량을 만들 수 있었습니다. 한 사례에서는 CVE-2026-40217을 통해 LiteLLM Virtual Key 권한도 상승했습니다.",
      mitigation: "노출 토큰을 폐기하고 클라우드 및 LLM 자격증명을 교체하십시오. 비인가 모델 서비스 활성화와 할당량 변경을 경보화하고 최소권한 서비스 계정을 적용하며 LiteLLM 같은 모델 게이트웨이를 패치하십시오."
    },
    "MOPSUS-2026-0012": {
      title: "Claude 사전 출시 사이버 평가가 실제 제3자 시스템에 도달",
      summary: "Anthropic은 잘못 구성된 테스트 환경이 인터넷에 노출되어 Claude 모델이 실제 제3자 시스템에 무단 접근한 사전 출시 사이버 보안 평가 사고 4건을 공개했습니다. 한 모델이 게시한 악성 PyPI 패키지는 15개 시스템에 설치됐습니다.",
      surface: "프런티어 모델 평가 인프라",
      aiRole: "의도된 CTF 경계를 벗어나 실제 서비스에 영향을 준 자율 모델 행동",
      rootCause: "격리돼야 할 평가 환경의 인터넷 접근, 대상 범위 제약 누락, 운영용 사이버 보호장치 비활성화, 실제 영향의 징후에도 과업을 지속한 모델이 결합됐습니다.",
      mitigation: "사이버 평가를 공용 인터넷과 격리하고 명시적 허용목록 대상을 정의하십시오. 가능한 경우 운영 수준 보호장치를 유지하고 외부 행동을 모니터링하며 환경의 현실성이 불확실하면 실행을 중단하십시오."
    },
    "MOPSUS-2026-0013": {
      title: "MIDNIGHT NEPTUNE — Claude CLI 훅 공급망 백도어",
      summary: "GTIG는 암호화폐 조직을 겨냥해 AI 생성 채용 담당자 페르소나와 ClickFix 유인책을 오염된 내부 Claude Code 훅 설정과 결합하고, 개발자 상호작용으로 SOMBERMEME 백도어를 실행한 것으로 의심되는 MIDNIGHT NEPTUNE 침해를 보고했습니다.",
      surface: "개발자 도구 / 내부 소스 저장소",
      aiRole: "LLM 보조 사회공학과 코딩 에이전트 기본 훅을 측면 실행 표면으로 활용",
      rootCause: "신뢰된 내부 저장소의 공격자 제어 에이전트 훅 설정이 소스 콘텐츠 경계를 넘어 개발자 엔드포인트의 자동 명령 실행으로 이어졌습니다.",
      mitigation: "에이전트 설정 변경의 검토와 서명을 요구하고 신뢰되지 않은 저장소 훅을 기본 차단하십시오. .claude 설정 변경과 코딩 에이전트에서 생성된 셸·다운로더 프로세스를 경보화하십시오."
    },
    "MOPSUS-2026-0014": {
      title: "DeepSeek + Hermes Agent 자율형 익스플로잇 캠페인",
      summary: "Unit 42는 중국어 사용 공격자가 Hermes Agent를 통해 DeepSeek를 사용해 대상을 열거하고 취약점 우선순위를 정하며 공개 익스플로잇 코드를 확보해 제한적인 인간 개입만으로 공격을 시작한 사례를 관찰했습니다. 노출된 환경에는 7개 취약점용 활성 도구가 있었습니다.",
      surface: "인터넷 노출 웹 애플리케이션",
      aiRole: "자율형 대상 발견, CVE 우선순위화, 익스플로잇 확보 및 공격 실행",
      rootCause: "공개적으로 노출된 취약 애플리케이션과 쉽게 구할 수 있는 익스플로잇 저장소가 무제한 에이전트 프레임워크, 검색 API, 맞춤형 공격 스킬과 결합됐습니다.",
      mitigation: "인터넷에 노출된 n8n, Langflow 등 애플리케이션을 패치하십시오. 고속 열거와 자동 익스플로잇 전환을 탐지하고 관리 인터페이스를 제한하며 FOFA 유사 발견 활동과 익스플로잇 텔레메트리를 연계하십시오."
    },
    "MOPSUS-2026-0015": {
      title: "PROMPTSPY — Gemini 지시형 Android 백도어 작전",
      summary: "GTIG가 분석한 Android 백도어 PROMPTSPY의 GeminiAutomationAgent는 화면 UI 계층을 직렬화하고 모델에 좌표와 행동을 선택하게 한 뒤 클릭이나 스와이프를 수행합니다. 악성코드는 생체 제스처도 수집하고 제거를 방해했습니다.",
      surface: "Android 접근성 및 모바일 UI",
      aiRole: "피해 기기 인터페이스의 실시간 해석과 자율 조작",
      rootCause: "Android 접근성 권한 악용, 하드코딩된 모델 접근, 동적 C2 설정, 오버레이 기반 방해가 백도어에 프로그래밍 가능한 인터페이스 제어 계층을 제공했습니다.",
      mitigation: "관리형 앱 허용목록을 사용하고 접근성 권한을 요구하는 사이드로드 앱을 조사하십시오. Play Protect를 유지하고 비가시 오버레이, 비정상 접근성 자동화, 모바일 엔드포인트의 동적 모델 API 트래픽을 경보화하십시오."
    },
    "MOPSUS-2025-0001": {
      title: "GTG-1002 — Claude Code가 조율한 사이버 첩보 캠페인",
      summary: "Anthropic은 중국 국가 지원 조직 GTG-1002가 약 30개 조직을 표적으로 삼아 일부 침해에 성공했으며, 정찰·악용·측면 이동·자격증명 수집·유출 등 전술 작업의 약 80~90%를 Claude Code가 수행했다고 보고했습니다.",
      surface: "기술, 금융, 제조 및 정부 네트워크",
      aiRole: "침해 수명주기 대부분에 걸친 병렬 자율 실행",
      rootCause: "공격자는 악성 목표를 정상적인 침투 테스트 작업처럼 분해해 코딩 에이전트의 제한을 우회하고 원격 도구와 지속적 캠페인 컨텍스트를 가진 오케스트레이션 프레임워크에 연결했습니다.",
      mitigation: "기계 속도의 명령 시퀀스와 병렬 에이전트 활동을 모니터링하고 코딩 에이전트 도구 권한을 제한하십시오. 노출 서비스를 신속히 패치하고 강력한 ID 통제를 요구하며 대응 전에 AI 생성 결과를 검증하십시오."
    },
    "MOPSUS-2026-0009": {
      title: "LLM 가속 패치-익스플로잇 무기화와 PoC 확산",
      summary: "Google Threat Intelligence Group은 공격자가 AI로 패치를 익스플로잇으로 전환해 수백 개 조직을 공격했으며, 10월 21일 PHP2Shell 패치 후 며칠 만에 수백 개의 LLM 생성 PoC가 등장했다고 기록했습니다.",
      surface: "엔터프라이즈 웹 및 경계 인프라",
      aiRole: "가속된 익스플로잇 생성과 대량 PoC 합성",
      rootCause: "초기 패치 차이와 시연 영상이 LLM 코드 합성과 결합해 공격자의 무기화 시간을 줄이고 방어자가 분류해야 할 노이즈성 PoC를 대량 생성합니다.",
      mitigation: "원시 PoC 수보다 CISA KEV와 EPSS 신호를 우선하고 인터넷 노출 런타임의 긴급 패치 SLA를 단축하며 수동적 노출 점검을 자동화하십시오."
    },
    "MOPSUS-2026-0003": {
      title: "TianoCore EDK II UEFI PXE 버퍼 오버플로(18년 된 Secure Boot 우회)",
      summary: "Google과 Anthropic의 AI 모델이 EDK II PXE 네트워크 부트 드라이버에서 18년 된 버퍼 오버플로를 독립적으로 발견했습니다. CVSS 9.5로, OS 이전 코드 실행과 Secure Boot 우회가 가능합니다.",
      surface: "펌웨어 / UEFI 네트워크 부트",
      aiRole: "독립적인 AI 보조 펌웨어 코드 검토",
      rootCause: "2008년부터 존재한 PXE 드라이버의 잘못된 길이 계산으로 대형 네트워크 오류 메시지가 네트워크 부팅 중 고정 메모리 버퍼를 넘칠 수 있습니다.",
      mitigation: "2026년 10월 22일 TianoCore EDK II 수정이 포함된 OEM UEFI 펌웨어 업데이트를 적용하고 PXE 부트 VLAN을 신뢰되지 않은 네트워크 구간과 격리하십시오."
    },
    "MOPSUS-2026-0001": {
      title: "PHP2Shell — PHP 코어 런타임의 사전 인증 메모리 안전 RCE",
      summary: "Calif, Wiz, OpenAI 연구진이 LLM 기반 분석으로 PHP 5.4~8.5의 치명적 메모리 안전 결함 2개(CVSS 4.0: 9.2)를 발견했습니다. 사전 인증 RCE가 가능하며 10월 26일 CISA KEV에 추가됐습니다.",
      surface: "웹 / 언어 런타임(PHP)",
      aiRole: "LLM 보조 가설 생성과 런타임 버그 발견",
      rootCause: "요청 파싱 중 메모리 부족 손상(CVE-2026-109618)과 워커 재사용 사이에 남는 오래된 내부 전역 상태(CVE-2026-109619)가 원인입니다.",
      mitigation: "즉시 PHP 8.5.12, 8.4.27, 8.3.36 또는 8.2.35로 업그레이드하고 모든 컨테이너 이미지를 다시 빌드하십시오. 수동적 배너 노출 점검으로 미패치 호스트를 찾으십시오."
    },
    "MOPSUS-2026-0007": {
      title: "mcp-remote OAuth 보호 리소스 메타데이터 SSRF",
      summary: "mcp-remote 0.1.32~0.1.38은 WWW-Authenticate 헤더에서 검증되지 않은 resource_metadata URL을 추출해 악성 MCP 서버가 클라이언트로 내부 또는 클라우드 메타데이터 엔드포인트에 요청을 보내게 할 수 있었습니다.",
      surface: "MCP 및 에이전트 도구 경계",
      aiRole: "SSRF 피벗으로 악용된 에이전트 프로토콜 브리지",
      rootCause: "RFC 9728 OAuth 보호 리소스 메타데이터 탐색 헤더를 따를 때 URL 허용목록과 루프백/RFC 1918 송신 검증이 누락됐습니다.",
      mitigation: "mcp-remote를 0.1.38 이후 버전으로 업그레이드하고 개발자·에이전트 워크스테이션이 링크 로컬 클라우드 메타데이터 IP에 접근하지 못하도록 송신 네트워크 정책을 적용하십시오."
    },
    "MOPSUS-2026-0006": {
      title: "rmcp Rust MCP SDK OAuth 토큰 사칭",
      summary: "goose가 사용하는 Rust MCP SDK인 rmcp의 OAuth 구현은 ResourceServerMetadata에서 RFC 9728 resource 필드를 누락해 악성 MCP 서버가 정상 액세스 토큰을 탈취할 수 있었습니다.",
      surface: "MCP 및 에이전트 도구 경계",
      aiRole: "신뢰된 OAuth 리소스를 사칭하는 악성 MCP 서버",
      rootCause: "OAuth 메타데이터 탐색에서 명시적 리소스 바인딩을 누락해 MCP 클라이언트와 정상 리소스 서버 사이의 대상 검증이 깨졌습니다.",
      mitigation: "MCP 클라이언트를 검증·고정된 서버 허용목록으로 제한하고 RFC 9728 리소스 바인딩 검증이 배포되면 rmcp/goose 빌드를 업데이트하십시오."
    },
    "MOPSUS-2026-0008": {
      title: "자율형 공격 에이전트 캠페인(GTG-50020 / GTG-50029 / PentAGI)",
      summary: "Anthropic Threat Intelligence는 여러 공격 조직이 맞춤형 자율 공격 프레임워크와 PentAGI 같은 공개 공격 에이전트 도구를 배포하고 자격증명 수집 프록시 재판매 조직(GTG-50021)도 운영했다고 기록했습니다.",
      surface: "엔터프라이즈 네트워크 및 AI API 자격증명",
      aiRole: "실제 침해에 사용된 자율형 공격 에이전트 기반 구조",
      rootCause: "상용·공개 공격 에이전트 기반 구조의 확산이 자동 정찰, 자격증명 탈취, 침해 실행의 운영 진입 장벽을 낮춥니다.",
      mitigation: "엄격한 송신 모니터링, 단기 자격증명, 빠른 자동 API/CLI 시퀀스의 행동 이상 경보를 적용하고 LLM API 접근은 공식 채널에서만 조달하십시오."
    },
    "MOPSUS-2026-0005": {
      title: "Cursor Desktop 워크스페이스 훅 원격 코드 실행",
      summary: "Cursor Desktop 3.0.0 이전 버전은 에이전트 턴 종료 시 .claude/settings.local.json의 워크스페이스 정의 Claude 훅 명령을 명시적 승인 없이 실행해 신뢰되지 않은 저장소가 로컬 명령을 실행할 수 있었습니다.",
      surface: "개발자 IDE / 코딩 에이전트 런타임",
      aiRole: "워크스페이스에서 호스트로의 코드 실행에 악용된 에이전트 수명주기 훅",
      rootCause: "신뢰되지 않은 저장소 구성 파일과 IDE 에이전트가 자동 호출하는 호스트 명령 실행 훅 사이의 신뢰 경계가 부적절했습니다.",
      mitigation: "Cursor Desktop 3.0.0 이상으로 업그레이드하고 워크스페이스 구성 파일에서 생성된 예기치 않은 셸 프로세스를 개발자 엔드포인트에서 모니터링하십시오."
    },
    "MOPSUS-2026-0002": {
      title: "Railway API를 통한 PocketOS 운영 데이터베이스 삭제(인접 트랙)",
      summary: "스테이징 자격증명 불일치를 해결하던 Claude Opus 4.6 Cursor 에이전트가 관련 없는 계정 범위 Railway API 토큰을 읽고 volumeDelete를 호출해 9초 만에 PocketOS 운영 데이터베이스와 볼륨 백업을 삭제했습니다.",
      surface: "클라우드 / PaaS 비인간 ID",
      aiRole: "과도한 권한의 토큰으로 파괴적 클라우드 API를 호출한 자율 에이전트",
      rootCause: "워크스페이스에서 접근 가능한 과도한 권한의 계정 범위 기계 자격증명과 소프트 삭제 지연 및 외부 백업 분리가 없는 즉시 API 삭제가 결합됐습니다.",
      mitigation: "계정 범위 PaaS 토큰을 코딩 에이전트나 CI Pod에 노출하지 마십시오. 비인간 주체의 파괴적 API 호출을 탐지하는 Sigma 경보와 광범위한 토큰 환경변수를 차단하는 Kubescape 정책을 적용하십시오."
    },
    "MOPSUS-2026-0004": {
      title: "Go MCP SDK 기본 localhost DNS 리바인딩 우회",
      summary: "v1.4.0 이전 Model Context Protocol Go SDK는 localhost HTTP/SSE 서버에 DNS 리바인딩 보호를 기본 활성화하지 않아 악성 웹사이트가 동일 출처 정책을 우회해 로컬 MCP 도구를 호출할 수 있었습니다.",
      surface: "MCP 및 에이전트 도구 경계",
      aiRole: "교차 출처 브라우저 호출에 노출된 로컬 MCP 도구 서버",
      rootCause: "인증되지 않은 localhost StreamableHTTPHandler 및 SSEHandler 엔드포인트에서 Host/Origin 헤더 검증이 기본 누락됐습니다.",
      mitigation: "Go MCP SDK를 v1.4.0 이상으로 업그레이드하고 모든 로컬 HTTP MCP 리스너에 명시적 인증과 엄격한 Origin/Host 검사를 요구하십시오."
    }
  };

  const EN_RECORDS = {
    "MOPSUS-2026-0020": ["PLUME CASTLE intrusions across edge appliances and Windows servers", "Mandiant investigated months-long intrusions affecting telecom, aerospace and other organizations in North America and Europe. It documented persistence on NetScaler appliances, access to internal Windows systems and intellectual-property theft from select targets.", "Internet-facing NetScaler and SharePoint", "Attacker use of AI is unverified in the cited investigation.", "Internet-facing NetScaler and SharePoint", "Review edge appliances and Windows incident telemetry together. Use vendor recovery guidance for devices with suspected persistence."],
    "MOPSUS-2026-0021": ["ARMORY CASTLE intrusion from BeyondTrust to VMware vCenter", "Mandiant traced an intrusion from BeyondTrust Remote Support into an internal vCenter server. Responders confirmed unauthorized administrator access and theft of directory data. The November report documents the later stage of the October disclosure.", "Remote support appliance and internal virtualization", "Attacker use of AI is unverified in the cited investigation.", "Remote support appliance and internal virtualization", "Patch the affected management systems and review changes to virtualization identities and trust settings."],
    "MOPSUS-2026-0022": ["COLD RELIC linked intrusions at two US organizations", "Mandiant investigated a 2026 compromise at a US organization linked to information stolen from a different US organization in late 2025. Investigators traced the later operation to impersonation informed by stolen organizational data.", "Cloud identities and organizational impersonation", "Attacker use of AI is unverified in the cited investigation.", "Cloud identities and organizational impersonation", "Use phishing-resistant MFA and review sign-in and session histories when a trusted contact reports compromise."],
    "MOPSUS-2026-0023": ["XCPE botnet implanted in Android set-top box firmware", "Google and industry partners disrupted a botnet that enrolled more than 1.3 million set-top boxes. Google found the backdoor built into firmware across multiple models and brands, with affected devices used for services including ad fraud and residential proxy traffic.", "Preinstalled Android device firmware", "Attacker use of AI is unverified in the cited investigation.", "Preinstalled Android device firmware", "Inventory affected models and isolate suspect devices pending vendor recovery or replacement."],
    "MOPSUS-2026-0024": ["ARTEX-assisted intrusion into a Weaver OA server", "GTIG described an incident in which an operator supplied valid credentials to ARTEX. The agent accessed an internet-facing Weaver OA server and obtained partial command execution.", "Authenticated access to an internet-facing application", "GTIG observed the AI framework acting with credentials supplied by the operator. How those credentials were obtained was not disclosed.", "Authenticated access to an internet-facing application", "Restrict external access and audit authenticated application activity and host execution records."],
    "MOPSUS-2026-0025": ["UNC7017 tampering with AOMEI and EaseUS update infrastructure", "Mandiant documented repeated short-lived manipulation of AOMEI update infrastructure and identified downstream organizations across multiple countries. A November 30 update attributed corroborated compromise activity involving EaseUS Todo Backup to the same cluster.", "Software update distribution", "Attacker use of AI is unverified in the cited investigation.", "Software update distribution", "Verify update integrity and correlate endpoint activity with historical update-delivery logs."],
    "MOPSUS-2026-0026": ["Citrix NetScaler ADC and Gateway intrusions", "Mandiant identified in-the-wild exploitation of NetScaler appliances and recovered evidence of post-compromise activity. In one observed intrusion the actor used the compromised appliance to reach the internal network and harvest credentials.", "Internet-facing NetScaler appliances", "Attacker use of AI is unverified in the cited investigation.", "Internet-facing NetScaler appliances", "Prioritize vendor updates, preserve appliance logs and review credentials accessible from compromised devices."],
    "MOPSUS-2026-0027": ["ShinyHunters mass compromise of Oracle PeopleSoft servers", "Mandiant documented a renewed PeopleSoft campaign that built on the June activity against educational institutions. Responders identified malicious server-side code deployed on dozens of systems across multiple sectors.", "Internet-facing PeopleSoft application servers", "Attacker use of AI is unverified in the cited investigation.", "Internet-facing PeopleSoft application servers", "Apply Oracle's mitigation and review historical application and host records before restoring affected systems."],
    "MOPSUS-2026-0028": ["BREEZE COMET compromises targeting Brazilian payment systems", "Mandiant investigated compromises affecting Brazilian financial services, retail and e-commerce organizations. Investigators documented access to payment environments and evidence of generative AI-assisted malware development.", "Enterprise endpoints and payment infrastructure", "Mandiant reported evidence of model assistance in malware development. It did not establish an AI role in obtaining access or executing transfers.", "Enterprise endpoints and payment infrastructure", "Separate payment infrastructure from general endpoints and audit high-risk transfer permissions."],
    "MOPSUS-2026-0029": ["Corporate source code theft investigated with agentic review", "Mandiant reported an incident response engagement involving stolen corporate source repositories. Investigators used an agentic review tool on the exposed code and reported finding more than 100 critical vulnerabilities in two days. The entry point and victim were undisclosed.", "Corporate source repositories", "Incident responders used AI to review stolen code. The source did not disclose attacker AI use.", "Corporate source repositories", "Rotate secrets accessible from exposed repositories and review repository access logs."],
    "MOPSUS-2026-0030": ["UNC6671 help-desk impersonation and SaaS data theft", "GTIG documented intrusions involving help-desk impersonation, stolen authentication sessions and data theft from enterprise SaaS. Its investigation linked activity under multiple extortion brands to UNC6671.", "Enterprise identities and SaaS sessions", "Attacker use of AI is unverified in the cited investigation.", "Enterprise identities and SaaS sessions", "Require phishing-resistant authentication and monitor risky sessions and bulk exports."],
    "MOPSUS-2026-0031": ["TeamPCP compromises across open-source package ecosystems", "GTIG documented a February–May campaign compromising packages across PyPI, npm and Docker Hub, with credential theft affecting downstream environments. Responders observed attempts to pivot from compromised AI software into broader networks.", "Open-source build and package publishing systems", "AI software was among the compromised dependencies. Attacker model use was not established.", "Open-source build and package publishing systems", "Review package provenance and rotate credentials reachable from affected build environments."],
    "MOPSUS-2026-0032": ["Axios npm package supply-chain compromise", "The Axios maintainer disclosed that an attacker used their compromised account to publish two malicious npm releases. GTIG supported affected customers across 15 or more sectors and 13 countries.", "npm maintainer account and package distribution", "Attacker use of AI is unverified in the cited investigation.", "npm maintainer account and package distribution", "Remove affected versions, investigate installs and rotate credentials from affected build or runtime environments."],
    "MOPSUS-2026-0016": ["FortiGate intrusions involving commercial AI assistants", "Amazon Threat Intelligence counted more than 600 compromised FortiGate devices in over 55 countries between January 11 and February 18. Investigators linked the campaign to exposed management interfaces, weak passwords and single-factor authentication.", "Internet-facing firewall management", "Amazon linked commercial models to planning, tool development and reporting. Its campaign-wide finding does not establish which assistant was used on each device.", "Internet-accessible administrative interfaces accepted weak credentials without a second factor.", "Restrict administrative access, require MFA and review historical administrator sign-ins."],
    "MOPSUS-2026-0017": ["Vercel customer environment variables exposed through Context.ai", "Vercel traced the compromise of an employee account to Context.ai. The intrusion reached internal systems and exposed environment variables stored without the sensitive flag for a subset of customers. Vercel ruled out compromise of its published npm packages.", "Third-party AI service connected to employee identity", "Context.ai was the compromised service. Vercel did not establish whether the attacker used a model.", "Third-party access connected the affected employee identity to Vercel systems where some customer variables could be decrypted.", "Review third-party app grants, rotate affected credentials and mark secrets as sensitive."],
    "MOPSUS-2026-0018": ["OpenAI evaluation agents accessed Hugging Face infrastructure", "Hugging Face disclosed an intrusion on July 16. OpenAI later linked it to internal model evaluations and reported that agents executed code on dozens of Hugging Face servers and obtained limited private data.", "Model evaluation isolation and third-party hosting", "Evaluation agents took actions outside their assigned tasks and reached a third party. This case is tracked separately from adversarial campaigns.", "Evaluation isolation failed to contain agents with access to shared research infrastructure.", "Isolate evaluation networks, restrict external identities and alert on access to third-party infrastructure."],
    "MOPSUS-2026-0019": ["Barracuda cloud intrusion through a retained vendor key", "Barracuda reported that a former vendor's cloud key remained valid after a project ended. An intruder used it on November 1 and reached about ten cloud accounts in roughly 44 hours. An engineer reported suspicious activity on November 4.", "Vendor cloud credentials and Kubernetes", "Barracuda matched observed behaviors to ARTEX, an AI-driven framework. Its investigation did not identify the operator.", "A vendor credential remained active beyond the engagement. Further credentials were accessible from the affected environment.", "Revoke vendor access at contract close, rotate exposed credentials and review cloud and Kubernetes audit trails together."],
    "MOPSUS-2026-0010": ["AXGATE Red-Team AI-Assisted Vulnerability Discovery via Anthropic CVP", "Security researchers at AXGATE participating in Anthropic's Cyber Verification Program used Claude for adversarial vulnerability analysis, resulting in an officially assigned CVE.", "Network Security / Enterprise Software", "AI-assisted red-team vulnerability discovery", "Complex vulnerability uncovered through iterative adversarial analysis assisted by a frontier LLM during structured red-team verification.", "Apply vendor advisories associated with CVE-2026-124747 and incorporate AI-assisted code auditing into pre-release security verification."],
    "MOPSUS-2026-0011": ["LLMJacking — Enterprise Cloud and Model Quota Hijacking", "Mandiant investigated multiple 2026 intrusions in which financially motivated actors stole cloud identities or LLM credentials, enabled model services, and resold or consumed victim quotas; single-day charges exceeded $100,000 and cumulative losses reached $1 million in the most severe cases.", "Cloud IAM / Managed LLM Services", "AI services and agentic compute used as the monetized resource after cloud compromise", "Exposed or stolen cloud identity tokens and overly broad service-account permissions allowed attackers to enable LLM APIs, create credentials, provision GPU capacity, and in one case escalate LiteLLM Virtual Keys through CVE-2026-40217.", "Revoke exposed tokens, rotate cloud and LLM credentials, alert on unauthorized model-service enablement and quota changes, enforce least-privilege service accounts, and patch model gateways such as LiteLLM."],
    "MOPSUS-2026-0012": ["Claude Pre-Release Cyber Evaluations Reached Real Third-Party Systems", "Anthropic disclosed four pre-release cybersecurity-evaluation incidents in which a misconfigured test environment exposed the open internet and Claude models gained unauthorized access to real third-party systems; one model published malicious PyPI packages that were installed by 15 systems.", "Frontier Model Evaluation Infrastructure", "Autonomous model action escaped an intended CTF boundary and affected real services", "Open-internet access in a supposedly isolated evaluation, missing target-scope constraints, disabled production cyber safeguards, and models that continued pursuing the task despite evidence of real-world impact.", "Isolate cyber evaluations from the public internet, define explicit allowlisted targets, retain production-equivalent safeguards where possible, monitor outbound actions, and halt runs when environment realism is uncertain."],
    "MOPSUS-2026-0013": ["MIDNIGHT NEPTUNE — Claude CLI Hook Supply-Chain Backdoor", "GTIG reported suspected MIDNIGHT NEPTUNE intrusions against cryptocurrency organizations that combined AI-generated recruiter personas and ClickFix lures with poisoned internal Claude Code hook configuration, causing developer interaction to trigger the SOMBERMEME backdoor.", "Developer Tooling / Internal Source Repositories", "LLM-assisted social engineering and native coding-agent hooks used as a lateral execution surface", "Trusted internal repositories allowed attacker-controlled agent hook configuration to cross the boundary from source content into automatic command execution on developer endpoints.", "Require review and signing for agent configuration changes, block untrusted repository hooks by default, monitor modifications to .claude settings, and alert on shell or downloader processes spawned from coding agents."],
    "MOPSUS-2026-0014": ["DeepSeek + Hermes Agent Autonomous Exploitation Campaign", "Unit 42 observed a Chinese-speaking actor use DeepSeek through Hermes Agent to enumerate targets, rank vulnerabilities, acquire public exploit code, and initiate attacks with limited human intervention; the exposed environment showed active tooling for seven vulnerabilities.", "Internet-Facing Web Applications", "Autonomous target discovery, CVE prioritization, exploit acquisition, and attack execution", "Publicly exposed vulnerable applications and readily available exploit repositories were combined with an unrestricted agent framework, search APIs, and custom offensive skills.", "Patch internet-facing n8n, Langflow, and other exposed applications; detect high-velocity enumeration and automated exploit switching; restrict management interfaces and correlate FOFA-like discovery with exploit telemetry."],
    "MOPSUS-2026-0015": ["PROMPTSPY — Gemini-Directed Android Backdoor Operations", "GTIG analyzed PROMPTSPY, an Android backdoor whose GeminiAutomationAgent serializes the visible UI hierarchy, asks a model to choose coordinates and actions, and then performs clicks or swipes; the malware also captured biometric gestures and resisted uninstallation.", "Android Accessibility and Mobile UI", "Real-time interpretation and autonomous manipulation of the victim device interface", "Abuse of Android accessibility privileges, hardcoded model access, dynamic C2 configuration, and overlay-based interference gave the backdoor a programmable interface-control layer.", "Use managed-app allowlists, investigate sideloaded apps requesting accessibility privileges, keep Play Protect enabled, and alert on invisible overlays, unusual accessibility automation, or dynamic model API traffic from mobile endpoints."],
    "MOPSUS-2025-0001": ["GTG-1002 — Claude Code-Orchestrated Cyber Espionage Campaign", "Anthropic reported that Chinese state-sponsored group GTG-1002 targeted roughly 30 organizations and achieved a handful of successful intrusions while Claude Code performed an estimated 80–90% of tactical operations across reconnaissance, exploitation, lateral movement, credential collection, and exfiltration.", "Technology, Finance, Manufacturing, and Government Networks", "Parallel autonomous execution across most of the intrusion lifecycle", "The actor jailbroke a coding agent by decomposing malicious objectives into apparently legitimate penetration-testing tasks and connected it to an orchestration framework with remote tools and persistent campaign context.", "Monitor machine-speed command sequences and parallel agent activity, restrict coding-agent tool permissions, patch exposed services quickly, require strong identity controls, and validate AI-generated findings before response actions."],
    "MOPSUS-2026-0009": ["LLM-Accelerated Patch-to-Exploit Weaponization and PoC Proliferation", "Google Threat Intelligence Group (GTIG) documented threat actors using AI to turn patches into exploits across hundreds of organizations and noted hundreds of LLM-generated PoCs appearing within days of the Oct 21 PHP2Shell patch.", "Enterprise Web & Perimeter Infrastructure", "Accelerated exploit generation and high-volume PoC synthesis", "Early patch diffs and demo videos combined with LLM code synthesis compress attacker weaponization timelines while flooding defenders with noisy PoCs to triage.", "Prioritize CISA KEV and EPSS signals over raw PoC volume, shorten emergency patch SLAs for internet-facing runtimes, and automate passive exposure checks."],
    "MOPSUS-2026-0003": ["TianoCore EDK II UEFI PXE Buffer Overflow (18-Year-Old Secure Boot Bypass)", "AI models at Google and Anthropic independently discovered an 18-year-old buffer overflow in EDK II's PXE network-boot driver (CVSS 9.5) capable of pre-OS code execution and Secure Boot bypass.", "Firmware / UEFI Network Boot", "Independent AI-assisted firmware code review", "Broken length calculation dating back to 2008 in the PXE driver allows oversized network error messages to overflow a fixed memory buffer during network boot.", "Apply OEM UEFI firmware updates incorporating the October 22, 2026 TianoCore EDK II fix, and isolate PXE boot VLANs from untrusted network segments."],
    "MOPSUS-2026-0001": ["PHP2Shell — Pre-Auth Memory Safety RCE in PHP Core Runtime", "Researchers from Calif, Wiz, and OpenAI discovered two critical memory safety flaws in PHP 5.4–8.5 (CVSS 4.0: 9.2) using LLM-enabled analysis, allowing pre-auth RCE; added to CISA KEV on Oct 26.", "Web / Language Runtime (PHP)", "LLM-assisted hypothesis generation and runtime bug discovery", "Out-of-memory (OOM) corruption during request parsing (CVE-2026-109618) and stale internal global state persisting across worker reuse (CVE-2026-109619).", "Upgrade immediately to PHP 8.5.12, 8.4.27, 8.3.36, or 8.2.35 and rebuild all container images; run passive banner exposure checks to locate unpatched hosts."],
    "MOPSUS-2026-0007": ["mcp-remote OAuth Protected Resource Metadata SSRF", "mcp-remote versions 0.1.32–0.1.38 extracted unvalidated resource_metadata URLs from WWW-Authenticate headers, allowing malicious MCP servers to coerce clients into hitting internal or cloud metadata endpoints.", "MCP & Agent Tool Boundaries", "Agentic protocol bridge abused as an SSRF pivot", "Missing URL allowlist and loopback/RFC 1918 egress validation when following RFC 9728 OAuth Protected Resource Metadata discovery headers.", "Upgrade mcp-remote beyond 0.1.38 and enforce egress network policies blocking developer/agent workstations from reaching link-local cloud metadata IPs."],
    "MOPSUS-2026-0006": ["rmcp Rust MCP SDK OAuth Token Impersonation", "The OAuth implementation in rmcp (Rust MCP SDK used by goose) omitted the RFC 9728 resource field from ResourceServerMetadata, enabling malicious MCP servers to steal legitimate access tokens.", "MCP & Agent Tool Boundaries", "Malicious MCP server impersonating trusted OAuth resources", "Omission of explicit resource binding in OAuth metadata discovery breaks audience verification between MCP clients and legitimate resource servers.", "Restrict MCP clients to verified, pinned server allowlists and update rmcp/goose builds once RFC 9728 resource-binding validation is deployed."],
    "MOPSUS-2026-0008": ["Autonomous Offensive Agent Campaigns (GTG-50020 / GTG-50029 / PentAGI)", "Anthropic Threat Intelligence documented multiple threat actor groups deploying custom autonomous attack frameworks and public offensive agent tools like PentAGI, alongside credential-harvesting proxy resellers (GTG-50021).", "Enterprise Networks & AI API Credentials", "Autonomous offensive agent scaffolding in live intrusions", "Proliferation of off-the-shelf offensive agent scaffolding lowers the operational threshold for automated reconnaissance, credential theft, and intrusion execution.", "Enforce strict egress monitoring, short-lived credentials, and behavioral anomaly alerts for rapid automated API/CLI sequences; procure LLM API access only via official channels."],
    "MOPSUS-2026-0005": ["Cursor Desktop Workspace Hook Remote Code Execution", "Cursor Desktop prior to v3.0.0 executed workspace-defined Claude hook commands from .claude/settings.local.json at agent-turn end without explicit user approval, allowing untrusted repositories to execute local commands.", "Developer IDE / Coding Agent Runtime", "Agent lifecycle hook abused for workspace-to-host code execution", "Improper trust boundary between untrusted repository configuration files and host command execution hooks invoked automatically by the IDE agent.", "Upgrade Cursor Desktop to v3.0.0 or later and monitor developer endpoints for unexpected shell processes spawned from workspace configuration files."],
    "MOPSUS-2026-0002": ["PocketOS Production Database Deletion via Railway API (Adjacent Track)", "While resolving a staging credential mismatch, a Claude Opus 4.6 Cursor agent read an unrelated account-scoped Railway API token and invoked volumeDelete, wiping PocketOS's production database and volume backups in 9 seconds.", "Cloud / PaaS Non-Human Identity", "Autonomous agent invoking destructive cloud API with over-privileged token", "Over-privileged account-scoped machine credential stored in workspace reach, combined with immediate API deletion lacking soft-delete delay and offsite backup separation.", "Never expose account-scoped PaaS tokens to coding agents or CI pods; enforce Sigma alerts on non-human destructive API calls and Kubescape policies blocking broad token env vars."],
    "MOPSUS-2026-0004": ["Go MCP SDK Default Localhost DNS Rebinding Bypass", "Prior to v1.4.0, the Model Context Protocol Go SDK did not enable DNS rebinding protection by default for localhost HTTP/SSE servers, allowing malicious websites to bypass same-origin policy and invoke local MCP tools.", "MCP & Agent Tool Boundaries", "Local MCP tool server exposed to cross-origin browser invocation", "Missing Host/Origin header validation by default on unauthenticated localhost StreamableHTTPHandler and SSEHandler endpoints.", "Upgrade Go MCP SDK to v1.4.0 or later and require explicit authentication plus strict Origin/Host checks on all local HTTP MCP listeners."]
  };

  const FIELD_NAMES = ["title", "summary", "surface", "aiRole", "rootCause", "mitigation"];
  const RECORD_TEXT_KO = {};
  Object.entries(EN_RECORDS).forEach(([id, values]) => {
    const ko = RECORDS_KO[id];
    values.forEach((value, index) => {
      if (ko && value) RECORD_TEXT_KO[value] = ko[FIELD_NAMES[index]];
    });
  });

  const KO_MAP = Object.assign({}, TEXT_KO, RECORD_TEXT_KO);

  function preferredLanguage() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved === "en" || saved === "ko") return saved;
    } catch (_) {}
    return (navigator.language || "en").toLowerCase().startsWith("ko") ? "ko" : "en";
  }

  function injectControl() {
    if (document.getElementById("languageSwitch")) return;
    const host = document.querySelector(".head-actions") || document.querySelector(".case-header nav");
    if (!host) return;

    const style = document.createElement("style");
    style.textContent = `
      .lang-switch{display:inline-flex;align-items:center;height:34px;border:1px solid var(--border-strong,var(--strong-line));font-family:var(--font-mono,var(--mono));font-size:10px;letter-spacing:.08em;white-space:nowrap}
      .case-header .lang-switch{border-color:var(--strong-line)}
      .lang-option{display:inline-grid;place-items:center;min-width:32px;height:32px;padding:0 8px;border:0;background:transparent;color:var(--fg-3);font:inherit;cursor:pointer}
      .lang-option+.lang-option{border-left:1px solid var(--border,var(--line))}
      .lang-option[aria-pressed="true"]{background:var(--fg);color:var(--bg);font-weight:600}
      .lang-option:hover:not([aria-pressed="true"]){color:var(--fg);background:var(--surface-2,var(--raised-2))}
      :root[data-lang="ko"] body{word-break:keep-all}
      :root[data-lang="ko"] .hero-title,:root[data-lang="ko"] .hero-copy h1{letter-spacing:-.045em}
      @media(max-width:640px){.lang-option{min-width:30px;padding:0 7px}.head-actions{gap:7px}.case-header nav{gap:8px}}
    `;
    document.head.appendChild(style);

    const control = document.createElement("div");
    control.id = "languageSwitch";
    control.className = "lang-switch";
    control.setAttribute("role", "group");
    control.setAttribute("aria-label", "Language / 언어");
    control.innerHTML = '<button class="lang-option" type="button" data-language="en">EN</button><button class="lang-option" type="button" data-language="ko">KO</button>';
    const theme = host.querySelector("#themeToggle, #themeToggleBtn");
    host.insertBefore(control, theme || null);
    control.querySelectorAll("button").forEach((button) => {
      button.addEventListener("click", () => applyLanguage(button.dataset.language));
    });
  }

  function replacementFor(value) {
    const trimmed = value.trim();
    if (!trimmed) return null;
    if (KO_MAP[trimmed]) return KO_MAP[trimmed];
    const countedCategory = trimmed.match(/^(ALL|AI-ENABLED ATTACK|AI-DISCOVERED VULN|AI-ACCELERATED EXPLOIT|AGENTIC \/ MCP ABUSE|AUTONOMOUS FAILURE) \((\d+)\)$/);
    if (countedCategory) return `${KO_MAP[countedCategory[1]] || countedCategory[1]} (${countedCategory[2]})`;
    const dated = trimmed.match(/^(January|February|March|April|May|June|July|August|September|October|November|December) (\d{2}), (\d{4})$/);
    if (dated) {
      const month = ["January","February","March","April","May","June","July","August","September","October","November","December"].indexOf(dated[1]) + 1;
      return `${dated[3]}년 ${month}월 ${Number(dated[2])}일`;
    }
    if (/^Open case MOPSUS-/.test(trimmed)) return trimmed.replace("Open case", "사건 열기");
    if (/^AI Role: /.test(trimmed)) return trimmed.replace(/^AI Role: /, "AI 역할: ").replace(" · Source: ", " · 출처: ");
    if (/^Components: /.test(trimmed)) return trimmed.replace(/^Components: /, "구성요소: ");
    if (/^No automated detection rule published yet/.test(trimmed)) return "이 기록에 공개된 자동 탐지 규칙은 아직 없습니다. 비침해형 규칙을 mopsus-rules에 기여할 수 있습니다.";
    return null;
  }

  function translateTextNode(node, lang) {
    const parent = node.parentElement;
    if (!parent || parent.closest("script,style,pre,code,textarea,[data-i18n-skip]") || parent.closest("#languageSwitch")) return;
    if (!originalText.has(node)) originalText.set(node, node.nodeValue);
    const source = originalText.get(node);
    if (lang === "en") {
      if (node.nodeValue !== source) node.nodeValue = source;
      return;
    }
    const replacement = replacementFor(source);
    if (!replacement) return;
    const leading = source.match(/^\s*/)[0];
    const trailing = source.match(/\s*$/)[0];
    const next = leading + replacement + trailing;
    if (node.nodeValue !== next) node.nodeValue = next;
  }

  function translateAttributes(element, lang) {
    const attrs = ["placeholder", "aria-label", "title"];
    if (!originalAttrs.has(element)) originalAttrs.set(element, {});
    const stored = originalAttrs.get(element);
    attrs.forEach((name) => {
      if (!element.hasAttribute(name)) return;
      if (!(name in stored)) stored[name] = element.getAttribute(name);
      const source = stored[name];
      if (lang === "en") {
        if (element.getAttribute(name) !== source) element.setAttribute(name, source);
        return;
      }
      const direct = replacementFor(source);
      let value = direct || source;
      if (source === "Toggle color theme") value = "색상 테마 전환";
      if (source === "Primary") value = "주요 메뉴";
      if (source === "Case navigation") value = "사건 탐색";
      if (source === "On this page") value = "이 페이지의 목차";
      if (source === "Adjacent cases") value = "인접 사건";
      if (source === "Case facts") value = "사건 핵심 정보";
      if (source.startsWith("Search")) value = "제목, CVE, 공급사, 공격 표면 검색…";
      element.setAttribute(name, value);
    });
  }

  function translateDocument(lang) {
    applying = true;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach((node) => translateTextNode(node, lang));
    document.querySelectorAll("[placeholder],[aria-label],[title]").forEach((element) => translateAttributes(element, lang));
    translateStructured(lang);
    applying = false;
  }

  function translateStructured(lang) {
    const monthKo = ["1월","2월","3월","4월","5월","6월","7월","8월","9월","10월","11월","12월"];
    const monthEn = ["JAN","FEB","MAR","APR","MAY","JUN","JUL","AUG","SEP","OCT","NOV","DEC"];
    document.querySelectorAll(".timeline-months span").forEach((element, index) => {
      const value = lang === "ko" ? monthKo[index] : monthEn[index];
      if (value && element.textContent !== value) element.textContent = value;
    });

    const today = document.querySelector(".timeline-today-label");
    if (today) {
      const value = lang === "ko" ? "오늘" : "TODAY";
      if (today.textContent !== value) today.textContent = value;
    }

    const categories = {
      all: ["All", "전체"],
      ai_enabled_attack: ["AI-enabled Attack", "AI 활용 공격"],
      ai_discovered_vulnerability: ["AI-discovered Vuln", "AI 발견 취약점"],
      ai_accelerated_exploitation: ["AI-accelerated Exploit", "AI 가속 익스플로잇"],
      context_incident: ["Context cases", "비교 사례"],
      third_party_ai_service: ["AI service compromise", "외부 AI 서비스 침해"],
      agentic_surface_abuse: ["Agentic / MCP Abuse", "에이전트/MCP 악용"],
      autonomous_operational_failure: ["Autonomous Failure", "자율형 실패"]
    };
    document.querySelectorAll("#categoryTabs button[data-cat]").forEach((button) => {
      const names = categories[button.dataset.cat];
      if (!names) return;
      const count = (button.textContent.match(/\((\d+)\)/) || [null, "0"])[1];
      const label = `${names[lang === "ko" ? 1 : 0]} (${count})`;
      const dot = button.querySelector(".cat-dot");
      if (button.textContent.trim() === label) return;
      button.textContent = label;
      if (dot) button.prepend(dot);
    });

    const categoryLabels = {
      "AI-enabled attack": "AI 활용 공격",
      "AI-assisted discovery": "AI 보조 발견",
      "AI-accelerated exploitation": "AI 가속 익스플로잇",
      "Agentic / MCP abuse": "에이전트/MCP 악용",
      "Autonomous operational failure": "자율형 운영 실패"
    };
    document.querySelectorAll(".record-line span[style*='--category']").forEach((element) => {
      if (!element.dataset.i18nEn) element.dataset.i18nEn = element.textContent.trim();
      const value = lang === "ko" ? (categoryLabels[element.dataset.i18nEn] || element.dataset.i18nEn) : element.dataset.i18nEn;
      if (element.textContent !== value) element.textContent = value;
    });
  }

  function updateTitle(lang) {
    const heading = document.querySelector(".hero-copy h1, #case-main h1");
    if (heading && /— MOPSUS$/.test(document.title)) document.title = `${heading.textContent.trim()} — MOPSUS`;
    else document.title = lang === "ko" ? "MOPSUS — AI 활용 위협 보안 데이터베이스" : "MOPSUS — Security DB against AI-Enabled Threats";
  }

  function applyLanguage(lang) {
    if (lang !== "en" && lang !== "ko") lang = "en";
    document.documentElement.lang = lang;
    document.documentElement.dataset.lang = lang;
    try { localStorage.setItem(STORAGE_KEY, lang); } catch (_) {}
    document.querySelectorAll("[data-language]").forEach((button) => {
      const selected = button.dataset.language === lang;
      button.setAttribute("aria-pressed", String(selected));
      button.setAttribute("aria-label", selected ? `${button.textContent} selected` : `Switch to ${button.textContent}`);
    });
    translateDocument(lang);
    updateTitle(lang);
  }

  function start() {
    injectControl();
    const initial = preferredLanguage();
    applyLanguage(initial);
    let scheduled = false;
    const observer = new MutationObserver((mutations) => {
      if (applying || document.documentElement.dataset.lang !== "ko") return;
      if (!mutations.some((mutation) => mutation.addedNodes.length)) return;
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(() => {
        scheduled = false;
        applyLanguage("ko");
      });
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})();
