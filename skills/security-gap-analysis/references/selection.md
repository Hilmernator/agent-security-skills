# Choosing standards, chapters and level

Choose from the profile, not from the repository's language or framework.

## Standards

| The product | Select |
| --- | --- |
| Has a network interface: web app, HTTP, gRPC or WebSocket API, a local server other devices can reach | `asvs` |
| Is a library, CLI or desktop app without a network service | `asvs`, then rule out the chapters that need a server (usually V3, V4, V6 to V10, V12, V17). Note in the profile that ASVS is written for web applications. Its input is arguments, files and other processes: V1, V2, V5 and V15 carry most of the weight. |
| Is serverless functions or other code behind a managed gateway | `asvs`. The infrastructure template is where routes get their authorizer and functions their permissions: read it as code. What is deployed but not in a template is `unverifiable`. |
| Calls an LLM or other ML model, embeds text, runs agents or uses MCP | `aisvs` at the same level as `asvs`. AISVS assumes the application is also verified against ASVS. |
| Is a native or cross-platform mobile app | `masvs` for the app; `asvs` as well when its backend is in the repository |
| Anything with more than one kind of caller, more than one tenant, or a component it does not control | `design` at the same level as `asvs`: 34 security design requirements written for this skill, one chapter per architectural tactic of CWE-1008, each applying a design principle of NIST SP 800-53 SA-8. It asks how controls compose (tenant isolation of every store and key, identity binding of every credential, the authority of model output) and whether each control has a test. |
| Has a workflow, a release script, a Dockerfile or an install script | `cicd` at the same level as `asvs`; see Build and release below |
| Declares infrastructure: Terraform or OpenTofu, CloudFormation, SAM or CDK, Bicep or ARM templates, Pulumi, Kubernetes manifests, Helm charts or Kustomize, or a Compose file the product is deployed with | `cloud` at the same level as `asvs`; see Infrastructure below |
| Is built with AI coding agents in CI, or ships an AI review bot | `aisvs-ac` (AISVS Appendix C), only when the user asks. It is mostly process, so many rows become `unverifiable`. |

The bundled catalogs are the full text of ASVS 5.0.0, AISVS 1.01 (with Appendix C as `aisvs-ac`) and MASVS 2.1.0, and `cicd`, `cloud` and `design`, written for this skill. MASVS 2 assigns no levels, so every MASVS control is selected at any level. The pinned revisions are in each catalog file.

Not bundled, so name them in the profile under obligations when they apply and do not assess them from memory: CIS and cloud provider benchmarks (`cloud` is none of them, so never report its result as compliance with one), PCI DSS, ISO 27001, SOC 2, GDPR and other law, and any customer contract.

## Build and release

Every product with a workflow, a release script, a Dockerfile or an install script has a pipeline. Select `cicd` for it, at the same level as `asvs`: 18 controls written for this skill, one chapter per OWASP Top 10 CI/CD Security Risk, so each gap carries its `CICD-SEC` tag. Most rows can be read from the repository (workflow files, lockfiles, Dockerfiles, release scripts); what lives only in the hosting settings (branch protection, environments, installed apps) is `unverifiable` and goes under Check outside the code. ASVS still governs V13 for configuration and secrets and V15.1 and V15.2 for dependencies. Read the `pipeline` lines of the inventory and the profile's Build and release section for: a workflow that runs code from a pull request with secrets in reach, write permissions wider than the job needs, an action or a base image not pinned to a digest, an installer piped from the network into a shell, a published artefact nobody can verify, and secrets that live longer or reach further than their use.

## Infrastructure

A repository that declares infrastructure decides who can reach what before any application code runs. Select `cloud` for it, at the same level as `asvs`: 59 requirements written for this skill in eleven chapters, each naming the NIST SP 800-53 control it applies. It is written for the code, whatever the provider: the examples in a requirement name the forms a control takes on the large clouds and in Kubernetes.

Two things decide most rows. First, what the repository defines and what it relies on: an audit trail that is absent from a repository which sets up its own account is `missing`; absent from one that deploys into an account somebody else set up, it is `unverifiable` and goes under Check outside the code. Write the profile's Infrastructure section, with its Relies on list, before assessing. Second, requirements for something that must exist are not found by reading the resources that are there: for each, search for the resource that would provide it.

A Compose file counts when it is how the product is deployed or how its users are told to run it: its published ports are network exposure (N4), its services are containers (N9) and their environment is where secrets end up (N6). One that only starts a developer's dependencies does not select `cloud`; mark its `infra` lines `internal` with that reason. A template that infrastructure code fills in (`.tftpl`, `.tpl`: a boot script, a policy document) is infrastructure code too. A script handed to a machine at boot runs with that machine's identity, so read it together with the resource that hands it over.

Read every `infra` line of the inventory. `cloud` meets `cicd` at the pipeline's cloud credentials (C6.2, N2.4, N11.2) and ASVS at secrets and configuration (V13): assess each row where it stands and cite the other's ID in the notes.

| Chapter | Applies when |
| --- | --- |
| N1 Boundaries and guardrails | Always. What an organisation sets above the repository's own accounts is `unverifiable` unless the repository defines it |
| N2 Identities and credentials | Always |
| N3 Permissions | Always |
| N4 Network exposure | It declares networks, firewall rules, load balancers, gateways or anything with an address |
| N5 Data stores and keys | It declares storage, databases, queues, registries, snapshots or keys |
| N6 Secrets | Always |
| N7 Logging and detection | Always: no logging in the code is a gap or `unverifiable`, never a reason to rule the chapter out |
| N8 Backup and recovery | It declares anything that holds state |
| N9 Machines and containers | It declares virtual machines, container tasks, pods, Compose services, functions or node groups |
| N10 Clusters | It declares a Kubernetes cluster or objects that run in one |
| N11 Infrastructure code and its changes | Always |

## Level

| Level | Use for |
| --- | --- |
| 1 | Personal tools and prototypes without sensitive data. A good first pass at any size. |
| 2 | Anything other people use in production, anything with personal data, payments, business data, or authentication exposed to the internet. The default when unsure. |
| 3 | High-value targets: health, finance, critical infrastructure, high-assurance products. |

Use the same level for ASVS and AISVS. Record the assumption behind the level in the profile.

## ASVS 5.0 chapters

| Chapter | Applies when |
| --- | --- |
| V1 Encoding and Sanitization | Untrusted input reaches an interpreter: HTML, SQL, shell, file paths, templates, regular expressions |
| V2 Validation and Business Logic | Always |
| V3 Web Frontend Security | A browser renders the product's UI. For an API without one, still assess V3.2.1, V3.4.1, V3.4.4 and V3.5: a browser can be pointed at any HTTP answer |
| V4 API and Web Service | It serves HTTP APIs, GraphQL or WebSockets |
| V5 File Handling | It accepts uploads, serves downloads, builds paths from input or extracts archives |
| V6 Authentication | Anyone or anything authenticates, and for every networked service: no authentication is a gap |
| V7 Session Management | It keeps sessions, cookies or session tokens |
| V8 Authorization | Several users, roles or resource owners exist, and for every networked service |
| V9 Self-contained Tokens | It issues or accepts JWTs, PASETOs or signed cookies |
| V10 OAuth and OIDC | It is an OAuth client, resource server or authorization server |
| V11 Cryptography | It encrypts, signs, hashes passwords or makes random tokens |
| V12 Secure Communication | It sends or receives network traffic. TLS at a proxy outside the repository is `unverifiable`. |
| V13 Configuration | Always |
| V14 Data Protection | It stores or handles sensitive data |
| V15 Secure Coding and Architecture | Always |
| V16 Security Logging and Error Handling | Always |
| V17 WebRTC | It uses WebRTC |

## AISVS 1.01 chapters

| Chapter | Applies when |
| --- | --- |
| C1 Training Data | It trains or fine-tunes models or builds datasets |
| C2 Input Validation | Untrusted content reaches a prompt: user text, documents, web pages, email, tool results |
| C3 Model Lifecycle | It deploys, versions or fine-tunes its own models. With a hosted model only, assess row by row; many rows will be `not-applicable`. |
| C4 Infrastructure | It hosts inference, runs model-generated code, or runs AI workloads in containers or sandboxes |
| C5 Access Control and Identity | Always when AI features exist |
| C6 Supply Chain | It downloads models, weights, datasets or adapters |
| C7 Model Behavior and Output | Model output is shown to people or used by code: almost always |
| C8 Memory, Embeddings and Vector DB | It uses RAG, embeddings, a vector store or long-term memory |
| C9 Orchestration and Agentic Action | The model chooses tools or actions, runs in loops, or delegates to other agents |
| C10 MCP Security | It is an MCP client or server |
| C11 Adversarial Robustness | It owns or tunes a model; with a hosted model only, assess row by row |
| C12 Monitoring and Logging | Always when AI features exist |

## Risk lists for tagging gaps

These lists name risks and are not requirements. Use their IDs in `gaps.md` so readers can link a gap to a familiar risk.

- OWASP Top 10 for LLM Applications 2025: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM04 Data and Model Poisoning, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM07 System Prompt Leakage, LLM08 Vector and Embedding Weaknesses, LLM09 Misinformation, LLM10 Unbounded Consumption.
- OWASP Top 10 for Agentic Applications 2026: ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain Vulnerabilities, ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09 Human-Agent Trust Exploitation, ASI10 Rogue Agents.
- OWASP API Security Top 10 2023: API1 Broken Object Level Authorization, API2 Broken Authentication, API3 Broken Object Property Level Authorization, API4 Unrestricted Resource Consumption, API5 Broken Function Level Authorization, API6 Unrestricted Access to Sensitive Business Flows, API7 Server Side Request Forgery, API8 Security Misconfiguration, API9 Improper Inventory Management, API10 Unsafe Consumption of APIs.
- OWASP Top 10 CI/CD Security Risks: CICD-SEC-1 Insufficient Flow Control Mechanisms, CICD-SEC-2 Inadequate Identity and Access Management, CICD-SEC-3 Dependency Chain Abuse, CICD-SEC-4 Poisoned Pipeline Execution, CICD-SEC-5 Insufficient Pipeline-Based Access Controls, CICD-SEC-6 Insufficient Credential Hygiene, CICD-SEC-7 Insecure System Configuration, CICD-SEC-8 Ungoverned Usage of Third-Party Services, CICD-SEC-9 Improper Artifact Integrity Validation, CICD-SEC-10 Insufficient Logging and Visibility.
