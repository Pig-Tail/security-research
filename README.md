# security-research

Proof-of-concept code and technical write-ups for vulnerabilities I discovered and reported
through coordinated disclosure. **Every entry here is already public: the vendor advisory is
published and a fixed release is available.** Nothing under embargo or in draft is included.

The PoCs are *verification harnesses*, not weaponized exploits: each runs against a **local,
self-owned instance** and proves the defect with a benign sentinel (a marker file, a seeded
"secret" record, a policy-evaluation assertion). None of them target third-party systems, and
none perform any destructive or persistent action.

— **Pig-Tail** · Offensive Security Engineer & Vulnerability Researcher · <jorge@jmilla.es>

## Index

| CVE / Advisory | Project | Class (CWE) | Severity | PoC |
|:--|:--|:--|:--|:--|
| [CVE-2026-78676](CVE-2026-78676-GitPython/) | GitPython | Dormant multi-line git-config values are corrupted into live (CWE-88/CWE-94) | Critical | ✅ runnable |
| [GHSA-f5m5-jfmq-ghpx](GHSA-f5m5-jfmq-ghpx-NetCoreToolService/) | SteeltoeOSS/NetCoreToolService | Unauthenticated RCE via argument injection into 'dotnet new' (CWE-88) | Critical | ✅ runnable |
| [CVE-2026-73854](CVE-2026-73854-egroupware/) | egroupware | Authorization bypass via api./about. menuaction prefix → pri (CWE-863/CWE-306) | Critical | ✅ runnable |
| [CVE-2026-77312](CVE-2026-77312-flyto-core/) | flyto-core | Arbitrary file write via unguarded data.*/file.* modules (in (CWE-22) | Critical | ✅ runnable |
| [CVE-2026-151668](CVE-2026-151668-xwiki-pro-macros/) | xwikisas/xwiki-pro-macros | Stored XSS → guest RCE via unescaped color parameter in the but (CWE-87/CWE-157) | Critical | 📄 write-up |
| [CVE-2026-78675](CVE-2026-78675-GitPython/) | GitPython | Arbitrary local file content disclosure via [include] direct (CWE-73/CWE-200) | High | ✅ runnable |
| [CVE-2026-78677](CVE-2026-78677-GitPython/) | GitPython | clone_from()/clone() omit --separate-git-dir from unsafe_git (CWE-22/CWE-73) | High | ✅ runnable |
| [CVE-2026-62263](CVE-2026-62263-OpenAM/) | OpenAM | OpenAM WebAuthn Java deserialization RCE via ObjectInputFilt (CWE-502) | High | 📄 write-up |
| [CVE-2026-75606](CVE-2026-75606-egroupware/) | egroupware | Authenticated SQL injection via col_filter string-key in Base (CWE-89) | High | ✅ runnable |
| [CVE-2026-71859](CVE-2026-71859-egroupware/) | egroupware | Incomplete fix for GHSA-8737: eTemplate Widget::expand_name( (CWE-95/CWE-94) | High | ✅ runnable |
| [CVE-2026-93537](CVE-2026-93537-fleet/) | fleet | Path traversal in Helm valuesFiles reads outside the bundle (CWE-22/CWE-200) | High | 📄 write-up |
| [CVE-2026-93538](CVE-2026-93538-fleet/) | fleet | Cross-tenant BundleDeployment/Secret disclosure via spoofed (CWE-290/CWE-639/CWE-863) | High | 📄 write-up |
| [CVE-2026-104615](CVE-2026-104615-fleet/) | fleet | Cluster identity takeover in Fleet cluster registration allo (CWE-290/CWE-639/CWE-863) | High | 📄 write-up |
| [CVE-2026-76086](CVE-2026-76086-formie/) | formie | Integration form-settings action allows SSRF and exfiltratio (CWE-862/CWE-915/CWE-918) | High | 📄 write-up |
| [CVE-2026-76087](CVE-2026-76087-formie/) | formie | Unauthenticated users can overwrite incomplete submissions v (CWE-639/CWE-862) | High | 📄 write-up |
| [CVE-2026-76089](CVE-2026-76089-formie/) | formie | Missing authorization on sent notification resend modal expo (CWE-200/CWE-639/CWE-862) | High | 📄 write-up |
| [CVE-2026-53626](CVE-2026-53626-glpi/) | glpi | Arbitrary document read (CWE-639/CWE-862) | High | 📄 write-up |
| [CVE-2026-49285](CVE-2026-49285-glpi-agent/) | glpi-agent | OS Command Injection in GLPI Agent ToolBox Results export vi (CWE-78) | High | 📄 write-up |
| [CVE-2026-52764](CVE-2026-52764-glpi-agent/) | glpi-agent | MSSQL inventory module executes OS commands with unsanitized (CWE-78) | High | 📄 write-up |
| [CVE-2026-45621](CVE-2026-45621-glpi-agent/) | glpi-agent | MongoDB inventory module allows JavaScript injection via une (CWE-94/CWE-116) | High | 📄 write-up |
| [CVE-2026-46615](CVE-2026-46615-glpi-agent/) | glpi-agent | Database inventory modules execute OS commands with unsaniti (CWE-78) | High | 📄 write-up |
| [CVE-2026-40936](CVE-2026-40936-glpi-agent/) | glpi-agent | ToolBox plugin can allow unauthenticated path traversal lead (CWE-22/CWE-73) | High | 📄 write-up |
| [GHSA-q2j6-54g3-jhcj](GHSA-q2j6-54g3-jhcj-glpi-agent/) | glpi-agent | MySQL client option-file injection via unsanitized server-su (CWE-74/CWE-94) | High | 📄 write-up |
| [CVE-2026-48730](CVE-2026-48730-glpi-inventory-plugin/) | glpi-inventory-plugin | Reflected XSS (CWE-79) | High | 📄 write-up |
| [CVE-2026-75594](CVE-2026-75594-kirby/) | kirby | Access to image files and limited access to JSON files outsi (CWE-22) | High | 📄 write-up |
| [CVE-2026-77437](CVE-2026-77437-kiwitcms/) | kiwitcms | ORM lookup-injection in RPC *.filter methods leaks bug-track (CWE-943/CWE-200) | High | ✅ runnable |
| [CVE-2026-77435](CVE-2026-77435-kiwitcms/) | kiwitcms | Authenticated SSRF via Bug.details API method (CWE-918/CWE-697) | High | ✅ runnable |
| [CVE-2026-58229](CVE-2026-58229-mint/) | mint | Unbounded HTTP/1 response-header and chunked-trailer accumul (CWE-770) | High | ✅ runnable |
| [CVE-2026-61699](CVE-2026-61699-nebula-mesh/) | nebula-mesh | Certificate revocation is never enforced at the mesh: nebula (CWE-299/CWE-672) | High | 📄 write-up |
| [CVE-2026-63202](CVE-2026-63202-netty-incubator-codec-ohttp/) | netty-incubator-codec-ohttp | BinaryHttpParser: Unauthenticated CPU-exhaustion DoS via inf (CWE-400/CWE-835) | High | ✅ runnable |
| [GHSA-xjxh-mq5w-mpq6](GHSA-xjxh-mq5w-mpq6-nocodb/) | nocodb | Shared View Row Filter Bypass via Primary Key Lookup (CWE-639/CWE-863) | High | 📄 write-up |
| [CVE-2026-82659](CVE-2026-82659-nodemailer/) | nodemailer | Message-level raw option bypasses disableFileAccess/disableU (CWE-73/CWE-918) | High | ✅ runnable |
| [CVE-2026-71315](CVE-2026-71315-nuxt/) | nuxt | Nuxt route rules silently dropped for mixed-case paths, bypa (CWE-178/CWE-863) | High | ✅ runnable |
| [GHSA-6crf-vqpj-hvr4](GHSA-6crf-vqpj-hvr4-opencti/) | opencti | Unauthenticated resource exhaustion via pre-auth TAXII (CWE-400) | High | 📄 write-up |
| [GHSA-w3h6-4frq-fgm7](GHSA-w3h6-4frq-fgm7-opencti/) | opencti | SSRF via response-controlled pagination URL in ingestion (CWE-918/CWE-295) | High | 📄 write-up |
| [CVE-2026-62375](CVE-2026-62375-opendj/) | opendj | OpenDJ Unbounded VLV offset array allocation → memory-exhaus (CWE-190/CWE-770/CWE-789) | High | 📄 write-up |
| [CVE-2026-62366](CVE-2026-62366-opendj/) | opendj | OpenDJ Unauthenticated stack exhaustion when decoding an LDA (CWE-400/CWE-674) | High | 📄 write-up |
| [CVE-2026-97391](CVE-2026-97391-pheditor/) | pheditor | Terminal command-allowlist bypass via argument injection lea (CWE-78/CWE-88) | High | 📄 write-up |
| [CVE-2026-115894](CVE-2026-115894-pimcore/) | pimcore | Incomplete Twig sandbox hardening exposes admin password has (CWE-693/CWE-1336) | High | 📄 write-up |
| [GHSA-r9mf-88r7-g6j9](GHSA-r9mf-88r7-g6j9-probo/) | probo | Account takeover via OIDC login: the continue redirect hands (CWE-384/CWE-601) | High | ✅ runnable |
| [CVE-2026-76079](CVE-2026-76079-probo/) | probo | Vertical privilege escalation: an organization ADMIN can min (CWE-269/CWE-863) | High | ✅ runnable |
| [CVE-2026-100414](CVE-2026-100414-python-statemachine/) | python-statemachine | SCXML <data src="file://…"> reads arbitrary local files when (CWE-22/CWE-200) | High | ✅ runnable |
| [CVE-2026-71404](CVE-2026-71404-rancher/) | rancher | Unauthorized ClusterRole overwrite via GlobalRole cr-name an (CWE-639) | High | 📄 write-up |
| [CVE-2026-110782](CVE-2026-110782-saml2/) | saml2 | Incomplete fix of CVE-2026-49283: unsigned embedded Response (CWE-287/CWE-347) | High | ✅ runnable |
| [CVE-2026-62989](CVE-2026-62989-shopper/) | shopper | Missing authorization on product variant DeleteAction/Delete (CWE-285/CWE-862) | High | 📄 write-up |
| [CVE-2026-86043](CVE-2026-86043-skipper/) | skipper | OPA body-authz bypass: truncated_body mitigation fails ope (CWE-863) | High | ✅ runnable |
| [CVE-2026-71537](CVE-2026-71537-Paymenter/) | Paymenter | Credit-refund double-spend race condition in service downgra (CWE-362) | Medium | 📄 write-up |
| [CVE-2026-54697](CVE-2026-54697-cbssh/) | cbssh | Excessive allocation and integer overflow in DER private-key (CWE-190/CWE-789) | Medium | 📄 write-up |
| [CVE-2026-55422](CVE-2026-55422-conda-forge/) | conda-forge | Stored DOM XSS on conda-forge.org via unsanitized dangerousl (CWE-79) | Medium | 📄 write-up |
| [CVE-2026-116695](CVE-2026-116695-crass/) | crass | Incorrect tokenization of bad URLs enables CSS sanitizer byp (CWE-436) | Medium | ✅ runnable |
| [GHSA-pfv7-m2fh-6g4v](GHSA-pfv7-m2fh-6g4v-crate/) | crate | SSRF via COPY FROM http(s) URLs reachable by any low-privile (CWE-918) | Medium | 📄 write-up |
| [CVE-2026-75609](CVE-2026-75609-egroupware/) | egroupware | Post-authentication open redirect via login.php phpgw_forwa (CWE-601) | Medium | ✅ runnable |
| [CVE-2026-93539](CVE-2026-93539-fleet/) | fleet | Unauthenticated GitRepo spec mutation via git webhook recei (CWE-306/CWE-862) | Medium | 📄 write-up |
| [CVE-2026-77316](CVE-2026-77316-flyto-core/) | flyto-core | SSRF guard bypass via DNS rebinding (validate_url_ssrf resol (CWE-918) | Medium | ✅ runnable |
| [CVE-2026-52768](CVE-2026-52768-glpi-agent/) | glpi-agent | Deploy task Path Traversal in Tools::Archive (CWE-22/CWE-23) | Medium | ✅ runnable |
| [CVE-2026-52765](CVE-2026-52765-glpi-agent/) | glpi-agent | Oracle and DB2 inventory modules allow SQL injection in GLPI (CWE-89) | Medium | 📄 write-up |
| [CVE-2026-42187](CVE-2026-42187-glpi-agent/) | glpi-agent | Proxy plugin can allow arbitrary file write if `local_store` (CWE-22) | Medium | 📄 write-up |
| [CVE-2026-48728](CVE-2026-48728-glpi-inventory-plugin/) | glpi-inventory-plugin | Job enumeration and status manipulation on Deploy, Collect,  (CWE-306) | Medium | 📄 write-up |
| [CVE-2026-63432](CVE-2026-63432-horilla-hr/) | horilla-hr | Server-Side Template Injection (SSTI) in Mail Preview Endpoi (CWE-94/CWE-200) | Medium | 📄 write-up |
| [CVE-2026-59249](CVE-2026-59249-mint/) | mint | HTTP/1 chunk-size desync in Mint via Integer.parse/2 sign to (CWE-444) | Medium | 📄 write-up |
| [CVE-2026-67435](CVE-2026-67435-monitoring-plugins/) | monitoring-plugins | fetch() forwards credential headers across a cross-origin re (CWE-200/CWE-918) | Medium | 📄 write-up |
| [CVE-2026-67436](CVE-2026-67436-monitoring-plugins/) | monitoring-plugins | SSRF and auth-token disclosure via unvalidated @odata.id lin (CWE-20/CWE-200/CWE-918) | Medium | ✅ runnable |
| [CVE-2026-104258](CVE-2026-104258-opencti/) | opencti | SSRF via webhook notifier allows authenticated users to reac (CWE-918) | Medium | 📄 write-up |
| [GHSA-j2p5-vc4m-xxhx](GHSA-j2p5-vc4m-xxhx-opencti/) | opencti | Read-only user can delete other users' draft workspaces (CWE-285/CWE-269) | Medium | 📄 write-up |
| [CVE-2026-62373](CVE-2026-62373-opendj/) | opendj | OpenDJ JMX MBean-argument deserialization without a serial f (CWE-502) | Medium | 📄 write-up |
| [CVE-2026-103020](CVE-2026-103020-openemr/) | openemr | Unauthenticated DB name/version disclosure via admin.php (CWE-200/CWE-306) | Medium | 📄 write-up |
| [CVE-2026-73616](CVE-2026-73616-openremote/) | openremote | Notification delete crosses realm boundaries (CWE-639/CWE-862) | Medium | ✅ runnable |
| [CVE-2026-102836](CVE-2026-102836-pheditor/) | pheditor | MAIN_DIR confinement bypass via check_path() prefix match (CWE-22/CWE-706) | Medium | ✅ runnable |
| [CVE-2026-63505](CVE-2026-63505-probo/) | probo | Cross-tenant IDOR via unvalidated FK references (CWE-639) | Medium | ✅ runnable |
| [GHSA-9fx8-47w4-3vw8](GHSA-9fx8-47w4-3vw8-probo/) | probo | Stored XSS in the console via unsanitized Markdown (iframe sr (CWE-79/CWE-693) | Medium | ✅ runnable |
| [CVE-2026-64662](CVE-2026-64662-statamic/) | statamic | Missing authorization on navigation endpoint allows disclosu (CWE-639/CWE-862) | Medium | 📄 write-up |
| [CVE-2026-63744](CVE-2026-63744-surrealdb/) | surrealdb | SSRF via JWKS URL — Redirect Following in JWT Key Fetch (CWE-918) | Medium | 📄 write-up |
| [CVE-2026-54764](CVE-2026-54764-traefik/) | traefik | ForwardAuth middleware leaks X-Forwarded-Port spoofing via u (CWE-345) | Medium | 📄 write-up |
| [CVE-2026-14620](CVE-2026-14620-webpack-dev-server/) | webpack-dev-server | webpack-dev-server vulnerable to cross-site request forgery  (CWE-352/CWE-749) | Medium | ✅ runnable |
| [CVE-2026-89134](CVE-2026-89134-wolfssl/) | wolfssl | Subject CN name-constraint check bypassed when a non-DNS SAN (CWE-295) | Medium | 📄 write-up |
| [CVE-2026-55780](CVE-2026-55780-NanaZip/) | NanaZip | Uncaught exception / unbounded allocation in NanaZip .NET si (CWE-248/CWE-400) | Low | 📄 write-up |
| [CVE-2026-55781](CVE-2026-55781-NanaZip/) | NanaZip | Unbounded memory allocation (DoS) in NanaZip UFS parser via  (CWE-400/CWE-789) | Low | 📄 write-up |
| [CVE-2026-55782](CVE-2026-55782-NanaZip/) | NanaZip | Unbounded memory allocation (DoS) in NanaZip WebAssembly par (CWE-400/CWE-789) | Low | 📄 write-up |
| [CVE-2026-55783](CVE-2026-55783-NanaZip/) | NanaZip | NULL pointer dereference in Extract() of all seven NanaZip c (CWE-476) | Low | 📄 write-up |
| [GHSA-vwv6-85p7-mjvc](GHSA-vwv6-85p7-mjvc-glpi-agent/) | glpi-agent | Oracle inventory module uses unvalidated process username in (CWE-78) | Low | 📄 write-up |
| [GHSA-mgcf-xgv7-5w4x](GHSA-mgcf-xgv7-5w4x-glpi-agent/) | glpi-agent | Collect task compiles server-controlled regular expression w (CWE-1333) | Low | 📄 write-up |
| [GHSA-cwg9-jj5m-pq4q](GHSA-cwg9-jj5m-pq4q-glpi-agent/) | glpi-agent | Stored XSS via SNMP community/authprotocol credential fields (CWE-79) | Low | 📄 write-up |
| [CVE-2026-67433](CVE-2026-67433-monitoring-plugins/) | monitoring-plugins | Symlink following in logfile legacy database migration (CWE-59/CWE-367) | Low | ✅ runnable |
| [GHSA-wc2f-fvpv-c32r](GHSA-wc2f-fvpv-c32r-openemr/) | openemr | Active Debug Code in fax_view.php Discloses Web Server Group (CWE-200/CWE-489) | Low | 📄 write-up |
| [GHSA-m5p8-h274-f7w8](GHSA-m5p8-h274-f7w8-openproject/) | openproject | Content Security Policy img-src wildcard enables cross-origi (CWE-200) | Low | 📄 write-up |
| [CVE-2026-76078](CVE-2026-76078-probo/) | probo | Broken access control in public e-signature API: any trust-c (CWE-639/CWE-862) | Low | 📄 write-up |
| [CVE-2026-76080](CVE-2026-76080-probo/) | probo | Unauthenticated cross-tenant and hidden-item disclosure via  (CWE-284/CWE-639) | Low | 📄 write-up |
More entries are added here as their advisories are published by each vendor. Findings still under
coordinated-disclosure embargo (advisory in draft, CVE reserved but not yet public) are deliberately
**not** included until the vendor publishes.

## Disclosure ethics

All findings were reported privately to the maintainer first (GitHub Private Vulnerability
Report or the vendor's security contact), triaged, fixed, and only then published. PoCs are
released after the fix so defenders can verify their own patching — not to arm attackers.
