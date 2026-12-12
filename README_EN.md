# DSH Desktop Pro

[中文](README.md) | English

**An enterprise-ready desktop client and open-source management platform for DeepSeek Harness (`dsh`)—delivering productivity employees want and governance IT can trust. IT configures models, MCP servers, plugins, reusable Skill workflows, tool security boundaries, offline Python runtime policies, and organization branding once, and employees sign in to work safely. Without an organization config, the exact same installer works out of the box as a personal desktop client.**

> [!IMPORTANT]
> **This is an unofficial community project.** It is not developed, published, endorsed, or supported by DeepSeek. `DeepSeek`, `DeepSeek Harness`, `dsh`, and related names and marks belong to their respective owners.

![DSH Desktop Pro management console overview](docs/images/console-overview-en.png)

## Product Philosophy & Real-World IT Scenarios

### Our Product Philosophy

- **Productivity earns the pilot; governance earns the rollout.** Employees receive the models, tools, and proven workflows tailored to their role and start working on sign-in. Meanwhile, IT admins authorize tools by role, cap quotas per person or department, enforce concurrent device limits and idle timeouts, and gain full visibility into every request, cost, and policy block routed through the company server.
- **What endures is how the work gets done.** When a seasoned operations specialist refines a brand voice, writing SOP, or editorial checklist, it goes straight into the Company Skill Library—so teammates reuse it in one click and new hires start with institutional know-how instead of a blank prompt.
- **AI-accumulated data and workflows are your core future asset.** Buying closed SaaS locks your prompts, workflows, usage telemetry, and organizational knowledge inside an external black box you can never truly own. DSH Desktop Pro is open-source and self-hostable end to end: your model routes, skill library, metering records, and audit trail stay on your own servers and databases.

### Four Scenarios IT Leaders Care About Most

| Real-World Pain Point | How DSH Desktop Pro Solves It |
|---|---|
| **Preventing unintended risky operations by non-technical staff**<br>Fear that giving a powerful Agent to everyone could accidentally trigger shell commands, internal network scans, penetration tests, aggressive scraping, or unsafe scripts | Lock down workstation capabilities by role via Scene Packs: assign **Office Safe** (blocks `bash` & terminal tools while keeping safe document generation) or **Strict** (also blocks `run_code`, leaving only reading, writing, and search). Disabled tools are hidden from the model, and blocked attempts feed the tamper-evident audit log. |
| **Dedicated compute & flagship models for executives and key teams**<br>Leadership and priority teams need top-tier reasoning/long-context models and higher limits, while broader rollout requires strict budget guardrails | Scene Packs layer cleanly across **everyone → department → specific individual**. Connect multiple upstreams or self-hosted models in the Model Library, assign flagship models and higher quota overrides to executives/key teams, and set periodic caps with automatic downgrade to cost-efficient models for everyone else. |
| **Eliminating risky third-party downloads for everyday office staff**<br>Non-technical employees don't know where or how to install AI tools, Python, or dependencies safely, risking malware, trojans, or broken setups from web searches | Distribute a single IT-vetted installer across the company (bundling the pinned official runtime, plus offline signed `Python 3.12.16` and office libraries on Windows x64 / macOS arm64), with server-hosted update feeds, mandatory upgrades, and custom white-label branding. Employees never hunt for tools online: they sign in once to enter the **Enterprise Workbench**, and IT can host `.tgz` plugins internally or uninstall risky plugins fleet-wide in one click. |
| **Ending scattered employee subscriptions & reimbursement headaches**<br>Employees buying individual plans or API keys and filing expense reports creates finance friction and zero visibility—and keys walk out the door when people leave | Procure models and MCP services centrally. Real upstream keys stay encrypted on the server while each device gets a revocable per-device gateway key—zero out-of-pocket expenses or individual receipts. Disabled accounts, exceeded device limits, and idle sessions terminate access automatically; dashboards aggregate requests and spend by member, department, model, and MCP with one-click UTF-8 CSV export for finance reconciliation. |

## Overview & Editions

The client renders the official Web UI and bundles a pinned version of the official `@deepseek-ai/dsh` runtime, so no separate Node.js or `dsh` CLI installation is required. Organization capabilities are delivered jointly by the desktop client and the open-source management server (`apps/server` + Web console).

| Capability | Organisation Edition (Core Focus) | Personal Edition |
|---|---|---|
| **Workspace & Branding** | Native in-client **Enterprise Workbench** plus custom org name, app brand title, workbench nav label, and live-synced logo | Default **Desktop Settings** panel, ready out of the box |
| **Onboarding & Auth** | Feishu (Lark), DingTalk, WeCom directory sync & SSO, any OIDC provider, **standalone password login**, or signed `managed.json` file mode | Enter your own API key after install |
| **Models & MCP** | Server-side Model Library (synced context window, max output, text/image inputs & reasoning efforts via protocol v5) & remote Streamable HTTP MCP proxy (tamper-proof identity header forwarding); upstream keys never leave the server; per-device keys; personal API key & search credential UI removed | Your own API key and local/custom MCP servers |
| **Skills & Plugins** | 19 department & office IM scene-pack templates + 70 curated open-source preset skills + offline bundled Word/Excel/PPT/PDF safe office core + company plugin market (**intranet npm mirrors & hosted `.tgz` packages**) with 24h rotating tokens | Bundled [DSH Market Pro](https://github.com/bruc3van/dsh-market-pro) `1.26.0` and curated plugin index |
| **Runtime & Distribution** | Offline signed **Python 3.12.16 & office libraries** on Windows x64 / macOS arm64 with policy control (`bundled` / `local-first`), intranet streaming (`/v1/runtime-packs`), & telemetry; **server-hosted desktop installers & mandatory upgrades (protocol v7)** | Offline signed **Python 3.12.16** & office/data libraries on Windows x64 / macOS arm64, imported on demand without installing Python |
| **Quotas, Security & Audit** | Unified 4-tier periodic quotas across LLMs and MCPs, auto-downgrade on limit, finance CSV export; **per-user concurrent device limits**, **idle session timeout**, **macOS keychain hardening (no plaintext fallback)**, tool-denial reporting, & tamper-evident audit chain | No server quotas or central audit |
| **Data Isolation** | Dedicated organisation data directory governed by org-wide Personal Mode Policy; personal `~/.dsh` is never touched | Personal `~/.dsh` or isolated client data directory |

> [!NOTE]
> Organisation features shipped in `0.7.0`. The management console & server are versioned and released independently (`console-v*`) from the desktop client (`v*`); see the [Console CHANGELOG](apps/console/CHANGELOG.md) (in Chinese) and [Enterprise Deployment Guide](docs/enterprise.md).

---

## Organisation Features

### Client-Server Architecture

```mermaid
flowchart LR
  C["DSH Desktop Pro Client (Enterprise Workbench · Branding · Offline Python · Isolated Data)"] -->|"IM / OIDC / Password Sign-in · Signed Config & Hosted Updates"| S["Management Server apps/server (Profiles · Hosted Installers & Runtimes · Device & Idle Controls)"]
  C -->|"Per-device Gateway Key (sk-dsh-...)"| LLM["Model Server Proxy /llm/v1/*"]
  C -->|"Per-device Gateway Key (sk-dsh-...)"| MCP["Remote MCP Proxy /mcp/:id"]
  LLM -->|"Auth · Quotas & Downgrade · Inject Org Key"| UP1["OpenAI-compatible Upstreams / LiteLLM"]
  MCP -->|"Live AuthZ · tools/call Metering · Identity Headers & Token"| UP2["Remote Streamable HTTP MCP"]
  IT["IT Admin / Auditor"] -->|"Web Console /console/"| S
  IDP["Feishu / DingTalk / WeCom / OIDC"] <-->|"Directory Sync & SSO"| S
  S --> DB[("PostgreSQL / SQLite")]
```

### 1. Native "Enterprise Workbench" & Live Organization Branding

- **Built into the Official Sidebar**: Using official plugin slots, the client mounts an **Enterprise Workbench** directly inside the official Web UI sidebar (staying completely silent when external browsers access a local `dsh` port, with no forked UI to maintain):
  - **Overview**: Shows connection state (online / offline grace / file mode), current config revision (`rN`), allowed models, web search availability, one-click **Sync now**, and diagnostics export.
  - **Company Skills**: Inspect auto-assigned skills and opt in or out of self-service company skills with one click.
  - **Company MCPs**: Browse assigned and proxied MCP servers and subscribe/unsubscribe to opt-in company MCPs.
  - **My Quotas** (server mode): Live usage bars and reset times for cost, tokens, requests, and proxied MCP calls across active windows.
  - **Client Settings**: Unified tabs for **Connection & Data**, **Agent Runtime**, **Organisation** (manual sync, diagnostics export, Personal/Organisation mode switching, and sign-out), and **Client Updates**.
- **Smart Status Footer**: Automatically surfaces a status bar at the bottom when running in offline grace mode, encountering config issues, or hitting a blocking quota, jumping straight to the relevant Workbench tab.
- **Strict Managed Surface**: In organisation mode, only org-provisioned models are offered, personal API key onboarding and model editing are removed, and personal search credential settings are hidden. Removing the last model from an org profile updates open sessions immediately without a restart.
- **White-Label Branding & Hot Sync**: In the console's **Branding & Personalization** (`#/branding`) page, IT can customize the **organisation name**, **application brand name** (replacing the sidebar header and window title), **workbench navigation label**, and a square **brand logo** (PNG, JPG, WebP, or SVG—auto-cropped to 128×128 and strictly sanitized against SVG XSS). A live sidebar preview updates as you edit, and saving hot-syncs across online clients without requiring a restart.

![Desktop client native Enterprise Workbench with organization branding](docs/images/dsh-desktop-workbench.png)

![Console Branding & Personalization with live sidebar preview](docs/images/console-branding.png)

### 2. Scene Packs, 19 Templates, 70 Open-Source Preset Skills & Safe Office Core

- **Profile Governance & Single-Source Skill Library Linkage**: Bundle models, MCP servers, plugin subscriptions, skills, tool policies, and Agent Python runtime policies into **Profiles (Scene Packs)** assigned to everyone, departments (inheriting sub-departments), or individuals. Profiles reference Skill Library entries via `spec.skillLibrary`, so updating a skill in the library automatically propagates to every linked profile—and legacy inline skills can be promoted to the Skill Library in one click. Supports version rollback, soft archiving/restoration, `baseVersion` optimistic locking, local draft saving, and graceful offline operation.
- **19 Preset Department & Office IM Templates** (`#/profiles/templates`): Ships with **19 ready-to-use templates** across 5 categories, supporting automatic department-tree matching by keyword (deduplicating nested parent/child assignments) and automatic default model selection based on real catalog capability fields (context window, text/image input modalities, and reasoning efforts), automatically seeding missing preset skills on creation without overwriting custom same-name entries:
  - **All-Staff Baseline (1)**: Project status reports, knowledge synthesis, internal communications, and natural Chinese polishing (`standard` policy).
  - **Office IM Integrations (3)**: Official open-source CLI suites for Feishu (`larksuite/cli`, MIT, 11 skills), DingTalk (`DingTalk-Real-AI/dingtalk-workspace-cli / dws`, Apache-2.0, 9 skills), and WeCom (`WecomTeam/wecom-cli`, MIT, 9 skills); unchecked by default, with live warnings if combined with `office`/`strict` shell-restricting department policies.
  - **Function Departments (5)**: Admin & official documents (GB/T 9704 + SOPs), HR (recruiting, interviews, performance reviews), Finance (statements, variance analysis, account reconciliation), Legal (contract review, NDA triage, compliance checks), Procurement (vendor SLA & supply-chain risk assessment).
  - **Business Departments (4)**: Sales (call prep & objection handling), Marketing (copywriting, content strategy, SEO audits), Customer service (ticket triage & empathetic replies), Operations (product launches, A/B testing, process optimization).
  - **Product & Tech (6)**: Product (PRD & Mermaid diagrams), Design (UI/UX Pro Max & Frontend Design), Engineering (PR code review, systematic debugging, OWASP hardening, Mermaid), QA (official `playwright-cli`, webapp testing, TDD), IT Ops (SOP runbooks & incident response), Data (data analysis & SQL optimization).
- **70 Curated Open-Source Preset Skills**: Verified snapshots from official Feishu/DingTalk/WeCom CLI repositories and top `skills.sh` canonical GitHub repos (`anthropics/skills`, `anthropics/knowledge-work-plugins`, `op7418/Humanizer-zh`, `chinese-official-writing-skill`, `coreyhaines31/marketingskills`, `ui-ux-pro-max`, `obra/superpowers`, `security-and-hardening`, `microsoft/playwright-cli`, `sql-optimization`, `mermaid-diagrams`). Every skill carries an **MIT or Apache-2.0** license verbatim from a pinned 40-char commit with SHA-256 integrity checks, shipped offline for air-gapped intranets. IT can browse, search in EN/ZH, preview `SKILL.md`, and import into the Skill Library with chosen distribution (`profile`, `everyone`, or `optional`).
- **Three-Tier Tool Security Policies**: Enforce workstation boundaries per role—**Standard** (unrestricted), **Office Safe** (blocks shell & terminal tools while keeping `run_code` to generate Word/Excel/PPT files), and **Strict** (blocks shell, terminal, and `run_code`, leaving only reading, writing, and search).
- **Bundled Safe Office Core (`console-v1.3.0`)**: The management server image also bundles Anthropic's official **Word (`docx`), Excel (`xlsx`), PowerPoint (`pptx`), and PDF (`pdf`)** skills pinned to an upstream commit with Apache-2.0 licenses and a SHA-256 manifest, seeding missing items transactionally without overwriting custom skills.

![19 preset enterprise department and office IM scene-pack templates](docs/images/console-templates.png)

![Company Skill Library with bundled Safe Office Core and preset skills](docs/images/console-skills.png)

![Browse, preview, and import from the curated open-source preset skill catalog](docs/images/console-preset-skills.png)

### 3. Model Library, Remote MCP Server Proxy, Intranet Plugin Hosting & Unified Quotas

![MCP library and server proxy configuration](docs/images/console-mcps.png)

- **Central Model Library & Capability Sync (Protocol v5)**: Register any OpenAI-compatible upstream or LiteLLM instance in the Model Library with catalog visibility, unit pricing, and fields aligned directly with `@deepseek-ai/dsh-llm-pi-ai`: **context window (tokens)**, **max output tokens**, **input modalities (`text` / `image`)**, and **reasoning efforts** mapping. Catalog updates increment revisions and propagate to devices immediately; models referenced by active profiles or fallback rules cannot be deleted, and unregistered model IDs are rejected.
- **Remote Streamable HTTP MCP Server Proxy & Identity Header Forwarding**: Batch-import `mcpServers` JSON and enable **Proxy via built-in server** for remote Streamable HTTP MCPs. Upstream URLs (including query-string tokens) and headers stay encrypted on the server, rewritten on employee devices to `/mcp/<mcpId>` with per-device keys, passing through JSON/SSE streams, `Mcp-Session-Id`, and tamper-proof **identity HTTP headers** rendered from member attributes and OIDC claims. Disabled MCPs are removed from employee catalogs and blocked from new subscriptions. **Real upstream API keys and MCP tokens never leave the server.**
- **Company Plugin Market & Intranet `.tgz` / Mirror Hosting**: Pin IT-reviewed plugins to the top of employees' Discover page. Upload `.tgz` plugin archives directly to the server's built-in read-only npm registry, or configure org-wide and per-profile internal npm registries and fallback mirrors. Market index URLs use **24-hour rotating time-bucket signed tokens**, and blocking a risky plugin uninstalls it fleet-wide.
- **Unified LLM & MCP Quotas**: One quota engine governs both **Model calls** (cost, tokens, or requests, with hard block or automatic downgrade to a cheaper fallback model) and **Proxied MCP calls** (all proxied MCPs or a specific MCP; counts `tools/call` only—ignoring `initialize` and `tools/list`—and returns clear limit guidance to the model):
  - **4 Scope Tiers**: Whole company, department (recursively including sub-departments), per-member default, and per-member override.
  - **Flexible Windows**: Per-minute, rolling 5-hour, daily, weekly, and monthly (resetting in the configured server timezone).
- **Usage Analytics & Finance Export**: Dedicated dashboards for model usage (requests, tokens, cost, TTFT) and MCP usage (call volume, success rate, avg/P50/P95 latency, rankings by MCP/tool/member/department, plus failure/blocked logs), both supporting **status filters** and UTF-8 CSV export for reconciliation.

![MCP usage analytics and breakdown](docs/images/console-mcp-usage.png)

![Unified model and MCP quota management](docs/images/console-quotas.png)

### 4. Offline Agent Python Runtime & Hosted Enterprise Client Updates

![Enrolled devices and endpoint Agent runtime status](docs/images/console-devices.png)

![Hosted client installers and mandatory upgrade policy](docs/images/console-updates.png)

- **Bundled Offline Agent Python & Office Libraries**: Windows x64 and macOS arm64 installers bundle a signed offline `Python 3.12.16` pack (`agent-runtime-v3.12.16-r1`) with common office and data libraries (Python `pandas`, `openpyxl`, `python-docx`, `python-pptx`, `pypdf`, `pdfplumber`, `reportlab`, `Pillow`, `matplotlib` plus Node `docx`, `pptxgenjs`, `exceljs`, `pdf-lib`), imported on demand without installing Python or Xcode CLT. Includes Ed25519 signature verification, full-tree startup integrity checks with auto-repair, and hardened read-only administrator deployment.
- **Enterprise Runtime Policy & Intranet Distribution (Protocol v6)**: Scene Packs can set the endpoint Python mode (`bundled` / `local-first`) and pin platform-specific package hashes. The management server provides `/admin/api/runtime-packs` upload management and authenticated `/v1/runtime-packs` streaming downloads with SHA-256 verification. Clients manage runtimes from the unified **Agent Runtime** tab and report Python version, source, and integrity status back to the console's **Devices** view.
- **Hosted Client Releases & Mandatory Upgrades (Protocol v7)**: Under **Devices & Onboarding → Client Updates**, IT can author release notes, upload installers per platform (Windows / macOS / Linux; default limit `512 MiB`, configurable up to `2048 MiB`), verify SHA-256 digests and fleet platform coverage, and publish or roll back releases. The org update policy supports switching between **Server-hosted (recommended for air-gapped intranets—no GitHub access)** and **Official GitHub Releases**, with toggles for automatic checks, **mandatory upgrades**, and a **minimum required client version**.

### 5. Identity Auth, Device Session Controls & Enterprise Audit

![Members and organisation directory tree](docs/images/console-members.png)

![Identity providers and standalone password authentication](docs/images/console-identity.png)

![Per-user device concurrency limit and idle session timeout controls](docs/images/console-security.png)

- **Org Directory & Multi-Method Authentication**: Auto-sync org structures from Feishu (Lark), DingTalk, or WeCom, import CSVs with diff previews, or connect any OpenID Connect (OIDC) SSO provider with configurable scopes and claim mappings. Also includes **standalone password login**, usable independently without an external SSO provider or as a fallback sign-in method (directory-synced members can be granted local passwords per person). Passwords are stored using `scrypt` with constant-time verification, enforcing 8–128 characters containing both letters and digits, automatic 15-minute lockout after 5 consecutive failed attempts (with admin unlock), forced password change on initial sign-in, and self-service password updates.
- **Per-User Concurrent Device Limits**: Configure how many devices one member may keep signed in simultaneously under **Devices & Onboarding → Onboarding** (default `1`, configurable `1–100` or unlimited). Exceeding the cap either **evicts the oldest active device** or **rejects new sign-ins**, while re-authenticating on the same device reuses its existing slot.
- **Idle Session Timeout**: Configure an org-wide toggle and timeout window from `15` to `1440` minutes (presets for 30 min, 1 h, 2 h, 8 h). The client reports presence based on OS idle duration, screen-lock/sleep state, window interaction, and active LLM/MCP requests—background polling never extends sessions—and invalidates both client and console sessions once idle past the threshold.
- **Endpoint Isolation & Tamper-Evident Audit**:
  - Every enrolled device receives a unique gateway key. Disabling a member immediately invalidates their key and wipes the organisation config from their machine, while explicit device departures, evictions, and revocations are tracked.
  - Organisation mode uses an isolated data directory and never touches `~/.dsh`; an org-wide **Personal Mode Policy** lets IT decide whether enrolled devices may switch back to personal mode.
  - **macOS Keychain Hardening**: The client probes keychain access silently via `Security.framework` and displays a full confirmation dialog ahead of the system prompt only when sealing or reading credentials; if keychain access is denied, enterprise sign-in pauses with restart-to-retry instead of falling back to plaintext storage.
  - Disabled tools are withheld from the model and blocked invocations are logged; server actions and security events feed a **tamper-evident chained audit log** where edits or deletions are detectable.

---

## Enterprise Deployment, Rollout & Release Status

### Two Deployment Modes

| Mode | Best For & Highlights | Quick Start |
|---|---|---|
| **File Mode** | Zero server footprint: drop one signed `managed.json` into the system directory to apply model gateway routes, plugin indexes, skills, and tool bans | See the [Enterprise Deployment Guide](docs/enterprise.md) |
| **Server Mode** | Full console, IM / OIDC / password login, scene packs, live branding, model/MCP proxy, unified quotas, hosted installers & runtimes, device/idle policies, and chained audit (Docker Compose + PostgreSQL) | `docker compose -f deploy/docker-compose.yml up -d --build server` |

Before deploying, configure environment variables in [`deploy/`](deploy) based on [`deploy/.env.example`](deploy/.env.example) (`DSH_PUBLIC_URL`, `DSH_SERVER_SECRET`, `POSTGRES_PASSWORD`, etc.; set `DSH_PASSWORD_LOGIN=1` if deploying standalone password authentication without an external SSO). [`deploy/docker-compose.yml`](deploy/docker-compose.yml) mounts a `server-data` persistent volume to retain hosted desktop installers (`DSH_CLIENT_RELEASES_DIR=/data/client-releases`) and offline Agent runtime packs (`DSH_RUNTIME_PACKS_DIR=/data/runtime-packs`). You can also pull the independently published server container image (`console-v*` tags):

```bash
docker pull ghcr.io/bruc3van/dsh-desktop-pro-server:latest
```

### Rollout Workflow

1. **Deploy & Initialize (IT)**: Start the server and open `http://<host>:<port>/console/` (default `http://127.0.0.1:8080/console/`, with `/healthz` exposing health status and the running server version). Connect Feishu/DingTalk/WeCom/OIDC or enable password login, seed the bundled Safe Office Core in **Skill Library**, initialize department packs from **Profiles → Templates**, adjust device limits, idle timeout, and update policy under **Devices & Onboarding**, and optionally customize **Branding & Personalization**.
2. **Distribute Discovery Config**: Place `enrollment.json` on managed endpoints or share the join address with employees.
3. **Sign In & Work (Employees)**: Launch the client, click **Sign in to \<Company\>**, authenticate in the system browser via SSO or password, and return to the app—your org branding, Enterprise Workbench, models, MCPs, skills, Python runtime, and policies are immediately active.

### Release Status & Roadmap

- **Management Console & Server (`console-v1.8.2`)**: Independently versioned (`console-v*`) and shipped as container images. `console-v1.8.2` aligns the default Agent Python runtime policy options and copy in profiles to Auto (local Python first, built-in fallback); `console-v1.8.1` fixes browser auth form POST `Origin` handling via `same-origin` `Referrer-Policy` and keeps the bootstrap token open during evaluation (`dev`) sign-in; `console-v1.8.0` adds per-user concurrent device limits (`kick_oldest` / `reject`), org-wide idle session timeout (15–1440 min; background polling excluded from activity), and standalone password authentication with `scrypt` hashing, strength validation, 5-attempt 15-minute lockout/unlock, forced initial password change, and self-service updates (migration 20); `console-v1.7.0` adds hosted desktop installers, organisation update policies (protocol v7), and usage status filters; `console-v1.6.0` adds Agent offline Python runtime policy distribution (`bundled` / `local-first`), per-platform package SHA-256 verification, intranet `/admin/api/runtime-packs` and `/v1/runtime-packs` streaming hosting, and device runtime telemetry (protocol v6); `console-v1.5.1` aligns model capabilities with DSH `llm-pi-ai` (protocol v5) and fixes `mcpLibrary` merging; `console-v1.5.0` delivers single-source Scene Pack ↔ Skill Library linkage, 19 templates with official Feishu/DingTalk/WeCom CLI suites, 70 curated open-source preset skills, intranet npm mirrors & hosted `.tgz` plugins, and OIDC claim-to-MCP header forwarding (building on `console-v1.4.0` branding, `console-v1.3.0` Safe Office Core, `console-v1.2.0` soft archiving/locking, and `console-v1.1.0` MCP server proxy & unified quotas). See the [Console CHANGELOG](apps/console/CHANGELOG.md) (in Chinese).
- **Desktop Client (`v0.12.2`)**: `v0.12.2` adds pre-unpacked win-x64 Agent runtime activation, build-time runtime pruning, an extracted subprocess worker (`agent-runtime-worker.mjs`), Auto local-first default enterprise Python mode, `net.fetch` proxy transport with stream-safe fallback, and fixes for window reveal/display-change recovery, tray menu signatures, and dismissible workbench banners; `v0.12.1` adds outbound network proxy settings (System / Custom / Direct) and personal-mode plugin npm registry preferences with private registry/patch preservation, timeouts, and credential redaction; `v0.12.0` adds device eviction handling and idle-timeout activity heartbeats (tracking OS idle time, screen lock, and sleep state) plus silent macOS keychain probing with pre-prompt explanation and strict block against plaintext fallback; `v0.11.2` supports hosted enterprise updates and mandatory upgrades, unifies Agent runtime controls, and bundles DSH Market Pro `1.26.0`; `v0.10.0` bundles the signed offline `Python 3.12.16` and office libraries pack (`agent-runtime-v3.12.16-r1`) on Windows x64 / macOS arm64 with on-demand import, Ed25519 signature & full-tree integrity verification, auto-repair, and hardened read-only deployment, plus protocol v6 enterprise runtime policy & telemetry support; `v0.9.1` enforces enterprise-managed model and plugin policies and adds protocol v5 model capability and org-name live sync; `v0.9.0` adds the native **Enterprise Workbench** and **live organization branding hot-sync**, building on `v0.8.2` file/server enterprise modes. See [CHANGELOG.md](CHANGELOG.md).
- **Next Up**: Finer audit filtering/export and employee-submitted skills reviewed into the company library. See the [Roadmap](docs/roadmap.md) (in Chinese).

---

## Download & Personal Desktop Client

One installer serves both enterprise employees and individual users. On any machine without an organisation configuration, it behaves as a complete, zero-server personal DeepSeek Harness desktop client.

### Download

Grab the installer for your OS from [GitHub Releases](https://github.com/bruc3van/dsh-desktop-pro/releases) (includes the pinned `@deepseek-ai/dsh` runtime—no `npm install` on first launch):

| Platform | Package Suffix | First-Launch Note |
|---|---|---|
| macOS (Apple Silicon) | `mac-arm64.dmg` | Unsigned/unnotarized: move to Applications, open, then allow via **System Settings → Privacy & Security → Open Anyway** (or run `xattr -dr com.apple.quarantine "/Applications/DSH Desktop Pro.app"`) |
| macOS (Intel) | `mac-x64.dmg` | Same as above |
| Windows (64-bit) | `win-x64.exe` | In Microsoft Defender SmartScreen, click **More info → Run anyway** |
| Linux (64-bit) | `linux-x86_64.AppImage` | See [User Guide](docs/user-guide.md#install-on-linux-x64) |
| Ubuntu 24.04 (64-bit) | `linux-amd64.deb` | See [User Guide](docs/user-guide.md#install-on-linux-x64) |

### Personal Mode at a Glance

![DSH Desktop Pro personal home](docs/images/dsh-desktop-home.png)

- **Ready in Seconds**: Enter your [DeepSeek Open Platform](https://platform.deepseek.com/api_keys) API key on first launch (or configure later), pick a project folder, and start chatting; can also attach to an existing local Web UI or custom URL.
- **Offline Bundled Python & Office Libraries**: Windows x64 and macOS arm64 installers bundle a signed `Python 3.12.16` pack with office and data libraries, imported on demand so you can generate and parse Word, Excel, PPT, PDF, and charts without installing Python separately; manage sources, re-verify, or remove from **Desktop Settings → Agent Runtime**.
- **Resident & Hardened**: Keeps running in the tray/menu bar when closed, verifies SHA-256 before applying auto-updates, and isolates windows with sandboxing and context isolation.
- **Plugin & MCP Ecosystem**: Subscribes to a curated plugin index on first run (subscription only—nothing is auto-installed) and bundles [DSH Market Pro](https://github.com/bruc3van/dsh-market-pro) `1.26.0` (enabled by default in personal mode; manageable from Desktop Settings or **Plugins → Installed**) for version downgrades, batch updates, npm source filtering, global notifications, post-install AI security review, 200 curated/managed MCPs, and in-chat discovery (`/dsh-market-pro`, `/dsh-mcp-pro`).

---

## Documentation, FAQ & License

### Documentation

- [Enterprise Deployment Guide](docs/enterprise.md): File mode, signed `managed.json`, Docker Compose, model/MCP proxy, and Feishu/DingTalk/WeCom/OIDC setup ([Console CHANGELOG](apps/console/CHANGELOG.md) in Chinese).
- [User Guide](docs/user-guide.md): Personal connection modes, data directories, Linux installation, tray operation, and preset subscriptions.
- [Desktop Client Architecture](docs/desktop-client-architecture.md) · [Development Guide](docs/development.md) · [Roadmap](docs/roadmap.md) (in Chinese) · [ADRs](docs/adr) · [Contributing](CONTRIBUTING.md).

### FAQ

- **Q: Can we deploy the enterprise edition without Feishu, DingTalk, WeCom, or OIDC?** Yes. Start the server with `DSH_PASSWORD_LOGIN=1` and enable password login under **People & Org → Sign-in & Directory** to run standalone or air-gapped with strong password validation, 5-attempt lockout for 15 minutes, and forced initial password changes.
- **Q: Can individuals use it without a server?** Yes. Without an organisation config it works as a standalone personal desktop client.
- **Q: Does organisation mode touch my personal `~/.dsh` data?** No. Organisation mode uses a separate data directory; if your org allows switching back to personal mode, your sessions and plugins remain intact.
- **Q: Can the bundled Office Core and preset open-source skills be used in air-gapped intranets?** Yes. The management server image bundles all 4 official Anthropic Office skills (`docx`, `xlsx`, `pptx`, `pdf`) and 70 curated open-source skills from official Feishu/DingTalk/WeCom CLI repos and `skills.sh` canonical repos (74 skills total, MIT / Apache-2.0, SHA-256 verified) offline inside the image, requiring zero Internet or GitHub access when enabling or importing.
- **Q: Is this just a browser wrapper?** The window renders the official Web UI while the desktop client manages the pinned official and offline Python runtimes, native Enterprise Workbench injection, tray/notifications, permission boundaries, SHA-256 updates, keychain protection, and organisation config verification without forking the core UI.
- **Q: How do I inquire about paid support?** For deployment assistance, upgrade and incident response, identity/gateway integration, or custom integrations, please email [brucevan@foxmail.com](mailto:brucevan@foxmail.com). All features are open source; there is no paid edition. Paid support is a service. Prices and response times will be published once they are set.

### Community & Contact

Scan the QR code in WeChat to join the **DSH Desktop Pro Community Group** for self-hosting tips, scene-pack setups, office IM integrations, and feedback:

<img src="docs/images/wechat-group-qr.jpg" alt="DSH Desktop Pro WeChat Group" width="240" />

> WeChat group QR codes are valid for 7 days (until Dec 16). If expired, please open a GitHub Issue or email [brucevan@foxmail.com](mailto:brucevan@foxmail.com) for a fresh invite.

### Related Projects & License

- [awesome-dsh-plugin-pro](https://github.com/bruc3van/awesome-dsh-plugin-pro): Data source for the preset plugin subscription in personal mode.
- [DSH Market Pro](https://github.com/bruc3van/dsh-market-pro): Bundled agent-native marketplace for plugins, skills, and 200 curated/managed MCP servers.
- [deepseek-harness](https://github.com/deepseek-ai/deepseek-harness): Upstream project for the official `dsh` runtime and Web UI.

Licensed under [Apache-2.0](LICENSE) (repositories from `0.6.0` onward use Apache License 2.0; `0.5.29` and earlier remain under MIT). The license covers only code and assets maintained in this repository; official `@deepseek-ai/dsh` and third-party dependencies carry their own licenses. “DSH” indicates compatibility only and implies no official endorsement.
