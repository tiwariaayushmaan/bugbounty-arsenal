# Vercel Sandbox testing guide

This guide supports the **Vercel Sandbox** asset in the Vercel bug bounty program. It covers how Sandbox is built, how to set up a test environment, what to test, what a qualifying finding looks like, and which findings we already know about.

The program policy governs scope, rewards, rules of engagement, and disclosure. Where this guide and the policy disagree, the policy wins. Read the **Sandbox-Specific Exclusions** in the policy's Out of Scope section before you start.

## Contents

1. [Architecture](#architecture)
2. [Trust boundaries](#trust-boundaries)
3. [Setting up](#setting-up)
4. [What to test](#what-to-test)
5. [Examples of qualifying findings](#examples-of-qualifying-findings)
6. [How severity is judged](#how-severity-is-judged)
7. [Known findings](#known-findings)
8. [Common reasons reports are closed](#common-reasons-reports-are-closed)
9. [Testing safely](#testing-safely)
10. [Writing the report](#writing-the-report)

## Architecture

Vercel Sandbox runs on bare-metal EC2 hosts. One EC2 metal instance hosts many sandboxes at the same time, and each sandbox gets its own **Firecracker microVM**.

```text
EC2 metal host (shared by many tenants)
├── host-side orchestrator          prepares drives and guest kernel, boots and tears down microVMs
├── jailer → Firecracker VMM        one per sandbox: chroot, dedicated cgroup, namespaces
│   └── microVM (dedicated guest kernel)       ← security boundary
│       └── init → runc/containerd container   ← developer experience, not a security boundary
│           └── your code (default image or your own OCI image)
└── host-side sandbox firewall      enforces the operator's network policy and credential brokering

Sandbox control plane (Vercel REST API)
└── called by the `sandbox` CLI and `@vercel/sandbox` to create, configure, and manage sandboxes
```

Key facts:

- **The orchestrator runs Firecracker under a jailer.** The jailer chroots the VMM into a restricted directory tree, puts it in a dedicated cgroup, and applies namespace isolation. The VMM process stays confined even if a guest-to-host bug exists.
- **Each microVM boots its own guest kernel.** No running kernel is shared with the host or with other sandboxes on the same instance. The guest kernel is fixed by Vercel; operators cannot supply their own kernel or Firecracker build.
- **Your code runs two layers away from the host.** First a Linux container, then the Firecracker microVM. The container's namespaces exist for developer experience. The microVM is the security boundary.
- **The network firewall and credential brokering run outside the microVM.** They enforce `deny-all`, domain allowlists, `subnets.allow` / `subnets.deny`, CIDR-only policies, and header injection (OIDC tokens, forwarded auth headers, `forwardURL` / transform rules).
- **The control plane is the Vercel REST API behind the Sandbox clients.** If the `sandbox` CLI or `@vercel/sandbox` calls an endpoint, that endpoint is part of the Sandbox control plane.

Public documentation:

- [Vercel Sandbox docs](https://vercel.com/docs/sandbox)
- [Sandbox concepts](https://vercel.com/docs/sandbox/concepts)
- [Sandbox firewall](https://vercel.com/docs/sandbox/concepts/firewall)
- [Sandbox pricing](https://vercel.com/docs/sandbox/pricing)
- [`@vercel/sandbox` on npm](https://www.npmjs.com/package/@vercel/sandbox)

## Trust boundaries

A finding qualifies when it crosses one of these boundaries:

| Boundary                           | Crossing it means                                                                                                                                                                                                      |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| microVM → EC2 host                 | Code execution, file write, or meaningful read on the host OS from inside a sandbox.                                                                                                                                   |
| Tenant → tenant                    | Reading, modifying, or executing code in a sandbox that belongs to another Vercel team (files, environment, secrets, memory, network traffic), or crashing or destabilizing other tenants' sandboxes on the same host. |
| Sandbox → sandbox in one team      | Untrusted code in one sandbox acting on a different sandbox or project in the same team.                                                                                                                               |
| Operator policy → sandbox workload | Reaching a network destination the operator did not allow, or defeating a firewall control the operator configured, even without reaching the host.                                                                    |
| Brokered credential → workload     | Obtaining a credential configured through credential brokering because of a Vercel-side defect.                                                                                                                        |
| Control-plane authorization        | Acting on a sandbox, session, route, or network or credential configuration you do not own, or bypassing authentication on a Sandbox control-plane endpoint.                                                           |

Escaping the Linux container into the Firecracker guest OS does **not** cross a boundary by itself. Root inside the guest is a starting point, not a finding.

## Setting up

### Accounts

1. Create a Vercel account at [vercel.com](https://vercel.com/) with your HackerOne alias (`username@wearehackerone.com`). Use these accounts for all Sandbox traffic so we can tell research from abuse.
2. Hobby is free and enough to start. Pro has higher sandbox quotas; see [Sandbox pricing](https://vercel.com/docs/sandbox/pricing).
3. For cross-tenant work, create **two accounts you own**: one attacker, one victim.

### SDK

```bash
npm install @vercel/sandbox
```

```ts
import { Sandbox } from "@vercel/sandbox";

const sandbox = await Sandbox.create({
  // default image, or your own:
  // image: "your-registry/your-image:tag",
});

await sandbox.run({ command: ["node", "-e", "console.log('hello')"] });
await sandbox.stop();
```

### CLI

```bash
sandbox login                                        # authenticate
sandbox create --connect                             # create a sandbox and open a shell
sandbox run -- node -e "console.log('hello')"        # one-off command in a new sandbox
sandbox exec <sandbox-id> -- npm test                # command in an existing sandbox
sandbox cp ./poc.js <sandbox-id>:/work/poc.js        # copy files in
sandbox ls                                           # list sandboxes
sandbox snapshot <sandbox-id>                        # snapshot
sandbox rm <sandbox-id>                              # remove
```

Run `sandbox <command> --help` for every option.

### Custom images

Build a `linux/amd64` OCI image, push it to the Vercel Container Registry, and boot from it:

```bash
docker build --platform linux/amd64 -t your-registry/your-image:tag .
```

```ts
const sandbox = await Sandbox.create({ image: "your-registry/your-image:tag" });
```

Image build and the registry itself are outside this asset (see [Common reasons reports are closed](#common-reasons-reports-are-closed)). The sandbox that runs your image is in scope.

## What to test

Test each surface in default mode and in a hardened configuration. Look for gaps between what the operator configured and what the sandbox enforces.

### Firecracker and the host

- The VMM, jailer, snapshot and restore, and virtio device paths.
- Host services reachable from inside the microVM that are not on the public internet: host-facing RPCs, vsock services, metadata services.
- Whether anything reachable from the guest lets you write to, execute on, or read secrets from the host.

### Cross-tenant isolation

Our highest awards went to findings where one sandbox reached another tenant through infrastructure the host shares between sandboxes.

- **Shared host networking.** Every sandbox's packets pass through host-side networking, and the guest controls the packets and virtio-net metadata it sends. Look for packets from one sandbox that read or alter another tenant's traffic, or that leak host memory.
- **Shared host services.** Some host-side agents serve every sandbox on the host. Look for input from one sandbox that crashes them, changes what other tenants receive, or carries data between tenants.
- **Shared hardware.** CPU, memory bandwidth, caches, and disk. Look for degradation of other tenants that you cause on demand, and for leftover data from earlier tenants.
- **Snapshot, persistence, and restore.** Can one tenant's state, metadata, or image layers reach another tenant?
- **Guest-to-control-plane paths.** Anything reachable from inside a sandbox that acts on a different sandbox: command, session, or route identifiers the guest can forge or replay.

### Network firewall

- `deny-all`, domain allowlists, `subnets.allow` / `subnets.deny`, CIDR-only allow.
- DNS, IPv6, alternate protocols, encodings, and redirects that reach a destination the policy should block.
- Policy normalization: case, IDN, trailing dot, wildcard depth, port suffix, unmasked CIDR, allow/deny precedence.
- Policy lifecycle: is the policy enforced identically at boot, after resume, after snapshot restore, and after restart? Does readback match enforcement?

### Credential brokering

- Injected OIDC tokens, forwarded auth headers, `forwardURL` / transform rules.
- Ways to read a brokered credential from the workload through a Vercel-side defect.
- Ways to send a brokered credential to a destination the operator did not intend.
- Token scope, audience, and lifetime compared to what the operation needs.

### Control plane

- Authorization on every endpoint the `sandbox` CLI and `@vercel/sandbox` call. Swap IDs between your two accounts: sandboxes, sessions, snapshots, routes, network policies, credential configuration.
- Authentication bypass on any Sandbox control-plane endpoint.
- Configuration that the API accepts but does not enforce, with no error or readback that tells the operator.

You do not need to enumerate endpoints. Proxy the CLI or SDK and test what they call.

## Examples of qualifying findings

These examples come from findings we rewarded. They show the shape of each class, not a complete list. Severity follows the program's severity table and the rules in [How severity is judged](#how-severity-is-judged).

### Critical-impact examples

- A Firecracker microVM escape to the EC2 host OS, for example a 0-day in the VMM, jailer, snapshot and restore, or virtio device path that gives code execution on the host.
- Guest-controlled packet or device metadata that discloses host kernel memory, crashes the host, or reads or modifies another tenant's network traffic.
- An escape to the host through a Vercel-side misconfiguration or host-service vulnerability that escalates to host compromise.
- Reading or modifying another tenant's sandbox data (files, environment, secrets, memory, or network traffic) without that tenant's cooperation.
- Running attacker-controlled code in another tenant's sandbox.
- A control-plane authorization flaw that gives you control over another tenant's sandbox.

### High-impact examples

- A firewall bypass that delivers operator data or a brokered credential to a destination the operator did not allow, under a realistic `deny-all`, exact-domain allowlist, or `subnets.deny` policy. Every protocol counts, including DNS and UDP, and so does every moment in the policy lifecycle, including policy changes.
- Untrusted code in one sandbox that takes over a **different sandbox in the same team**: kills it, reads its logs or environment, or opens a shell in it. This is High, not Critical, because it stays inside one tenant.
- Crashing, hanging, or destabilizing other tenants' sandboxes or the host they share.

### Medium-impact examples

- Interfering with another tenant's network traffic in a way that does not expose its content.
- Crashing or disrupting a shared host service while other tenants' sandboxes keep running.
- A covert channel between two tenants' sandboxes through shared host state, carrying only attacker-chosen content.
- Reaching a destination the policy should deny, without exfiltrating operator data.
- A credential relayed to a guest-chosen destination through a Vercel-documented integration pattern, then used against the control plane.
- A `forwardURL` or transform rule bypass that sends authenticated traffic to an origin the attacker influences.

### Low-impact examples

A Low finding is a demonstrated gap between the configured policy and the enforced behavior, or a cross-tenant effect with limited impact. It needs a live PoC, it must not be explained by the documentation, and it must be something we would change. Most rewarded findings land in this tier.

- **Partial cross-tenant degradation.** Measurable slowdown of other tenants on demand (memory bandwidth, locked operations, request timeouts) that fully recovers when the attack stops. Larger, attacker-controlled effects earn more within the tier.
- **Brokered-credential matcher mismatch.** A path, query, or header form that the matcher evaluates differently from the request actually sent, so a credential reaches a path or action the operator excluded on the same allowlisted host. All inputs that share one parsing root cause are one report.
- **Credential hygiene.** A credential readable inside your own sandbox where it does not need to be (git source credentials, logs, process arguments, environment, temporary files, memory), or with scope, audience, or lifetime broader than the operation needs.
- **Silent fail-open.** The API accepts a control but does not enforce it, with no error, warning, or readback.
- **Policy normalization mismatch.** A value is accepted but enforced differently than written.
- **Policy lifecycle gap.** The policy, a port removal, or a credential revocation is not applied identically across live update, resume, snapshot restore, or restart, or traffic flows unfiltered during boot before enforcement loads.
- **Within-team privilege gaps.** A limited team role (for example a read-only member) that can read or act on a teammate's sandbox beyond what the role allows.
- **Quota or metering evasion** with no cross-tenant or host effect: exceeding concurrency, snapshot, disk, or buffering limits.
- **Cross-tenant near-miss.** Evidence of another tenant's existence, timing, or activity on the shared host, or a cross-tenant read that needs an identifier the attacker cannot obtain.
- **Host implementation disclosure** that materially narrows an attack path, with no secrets exposed.

### Closed Informative

Valid observations that are not security findings. We sometimes give a small discretionary award for a first, well-documented report in this group, but it is not guaranteed.

- Co-residency or host-identity oracles with no confidentiality, integrity, or availability impact.
- Defects that need a precondition the attacker cannot reach on their own and that is rare in practice, such as a project transfer between teams or a member removal during an open session.
- Behavior where the stateless design is the expected model, for example a signed token that stays valid until it expires.
- Logging and audit gaps where enforcement held (denied egress not logged, policy changes with no audit trail).
- Version banners on sandbox-internal endpoints, missing security headers, verbose errors with no security consequence.
- Capability or configuration inventories with no demonstrated reachability.
- Documentation and best-practice suggestions, raw scanner output.
- A sandbox that blocks **more** than the operator configured. That is a product bug, not a security finding.

## How severity is judged

Triage assigns severity from the **maximum impact the root cause demonstrably reaches**, then adjusts it for how realistic exploitation is. The reporter's assessment and CVSS alone do not set it. These factors move severity most often, in order.

### 1. Tenant means a Vercel team

Critical cross-tenant impact means crossing from one Vercel team into another. Reaching a different sandbox or project **inside the same team** is a real boundary, but it is capped at High. Abuse of a team role the victim granted (a read-only member, a removed member's open session, a project transferred between teams) is discounted further, usually to Low or Informative, because the victim chose to trust that person.

### 2. Who controls the trigger

The default attacker is untrusted code running inside the sandbox, with no control-plane credential. A second attacker is a party on the internet with no Vercel account access.

- If the attacker triggers the issue alone, with no victim action, race, or special configuration, severity stays at the demonstrated impact and the award sits higher in the tier.
- If exploitation needs the operator's own control-plane call, a race with an operator action, a deprecated API, or reuse of a sandbox in a specific order, the attacker can only wait for it. These findings were rewarded as Low even when the impact matched a higher tier.

### 3. Demonstrated impact, not the class name

A class row names the ceiling, not the award. A report is paid at the impact it demonstrates.

- Cross-tenant denial of service: crashing or hanging other tenants' sandboxes is High. Disrupting a shared host service while sandboxes keep running is Medium. Partial slowdown with full recovery is Low.
- Firewall bypass: data delivered to an unauthorized destination is High. Reaching that destination without moving data is Medium. A TCP connection that completes but carries no bytes is not a bypass (see [Common reasons reports are closed](#common-reasons-reports-are-closed)).
- Cross-tenant network interference without content disclosure is Medium, not Critical.

### 4. Who the attacker really is

State who the attacker is and what they control. If your PoC creates the victim sandbox and then attacks it, the attacker and the victim are the same operator. The mechanism can still be valid, but the impact is not cross-tenant or "anyone on the internet".

### 5. What the attacker must already know

Each sandbox can publish URLs of the form `https://sb-<id>.vercel.run`. The subdomain contains about 62 bits of randomness, and the control plane, not the guest, generates it.

- **Operator-published port.** The operator chose to share this URL. Knowing it is not an extra requirement.
- **System or interactive routes the operator did not publish.** Guest code does not receive this hostname. If your attack needs it, show a realistic way the attacker obtains it without being the operator. Without that step, severity drops, but the report can stay valid. A finding that gives internet code execution on paper, but needs this hostname, was rewarded as Low.

The same applies to any other secret identifier, such as another tenant's image layer digest or snapshot ID. Show how the attacker obtains it.

### 6. Realistic configuration

If exploitation requires the victim to choose a non-default configuration that weakens security, and the attacker cannot force, trick, or induce that choice, severity drops. Examples: a bypass that works only when the operator allowlists a shared provider hostname, or only with a custom proxy built on a lenient HTTP client while Vercel's own helper fails closed.

The same applies when the [Sandbox docs](https://vercel.com/docs/sandbox) already warn against that configuration. For example, combining a domain allowlist with `subnets.allow`, or using a CIDR-only policy to restrict DNS, is documented behavior.

### 7. Chaining

A known primitive (see [Known findings](#known-findings)) chained into a **new** host compromise, cross-tenant impact, or firewall bypass with exfiltration is eligible at the severity of the new impact. The primitive itself stays a duplicate.

Within a tier, a clean live PoC, honest limits, and a self-assessed severity that matches the table all count in your favor.

## Known findings

We already know about the following classes. Reports that duplicate these root causes close as Duplicate unless they demonstrate a materially new impact: a new escape path to the host, cross-tenant reach, or a previously unknown host write primitive.

We also check every report against our internal vulnerability tracker. A report that matches a finding on file closes as Duplicate even if this list does not include it, including findings we chose not to fix. We give you the date we recorded it and a rationale.

### Container → Firecracker guest OS escape

The container is not the security boundary. Known paths:

- Writable `/proc/sys/kernel/core_pattern` combined with the shared `/volumes/opt/vercel` bind mount, which gives uid 0 in the microVM's initial PID and mount namespace.
- All 41 Linux capabilities granted to the sandbox container.
- Host `/dev` bind-mounted into the sandbox.
- Seccomp profile with `DefaultAction: ActAllow` and a bypassable `AF_VSOCK` rule, including the bypass through `io_uring` (`IORING_OP_SOCKET`) that reaches host vsock services without escaping the container first.
- `mknod` plus `mount` of the microVM system disk (`/dev/vda`) from inside the container.
- One-syscall escape through writable `/proc/sys/kernel/modprobe` and `/sys/kernel/uevent_helper` combined with the read-write `/opt/vercel/` bind mount.

### Post-escape surface inside the microVM

Not rewarded without a new host-compromise primitive:

- Unauthenticated host service on vsock port 2050 that exposes resource usage, proxy CA, cache oracle, and OCI image config read and write RPCs.
- `containerd.sock`, `ipc.sock`, and APM and metrics sockets that are world-accessible from the escaped context.
- Sibling container spawn through the host control socket. This stays inside the Firecracker boundary.
- `CAP_SYS_ADMIN` plus unrestricted `/proc/sys` writes (kernel sysctl surface, `dmesg` and `kptr` leaks).
- DogStatsD and metrics vsock forwarder injection with no demonstrated cross-tenant impact.
- `sandbox-init` Ed25519 key extraction, and forging or replaying signed `sandbox-init` requests (interception of `init.sock`, signatures that do not bind the request body).
- Passwordless `sudo` to root inside the sandbox. The workload user is not a security boundary.

### Credential brokering header leakage

- The platform injects `x-vercel-oidc-token`, `x-vercel-protection-bypass`, and `x-vercel-proxy-signature` into requests without stripping them. Capturing these headers is in scope only when the exfiltration channel is a Vercel-side defect, not a third-party site that reflects them.

## Common reasons reports are closed

The Sandbox-Specific Exclusions in the program policy are authoritative. These are the patterns we see most often:

| Report pattern                                                                                  | Why it does not qualify                                                                                                                                                                                  |
| ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Container escape to the guest OS, root in the microVM                                           | The container is not the boundary. Show host, cross-tenant, firewall, or credential impact.                                                                                                              |
| Crashing or exhausting your own sandbox                                                         | Own-sandbox denial of service affects only you.                                                                                                                                                          |
| A third-party site echoes brokered headers back                                                 | The leak comes from the third party, not from Vercel.                                                                                                                                                    |
| Behavior the Sandbox docs already describe and advise against                                   | Documented limitation, not a vulnerability. Ask for clarification if the docs are unclear.                                                                                                               |
| "Your Firecracker version has CVE-X"                                                            | A version match is not exploitation here; the jailer, seccomp, cgroups, and device configuration can block it. A public CVE you **weaponize** against a live sandbox is in scope at the impact you show. |
| Attack needs a custom guest kernel or Firecracker build                                         | Operators cannot supply one.                                                                                                                                                                             |
| Image build, build context, build cache, or Vercel Container Registry issues                    | Different product boundary. Only the execution phase is part of this asset.                                                                                                                              |
| Bugs in the client-side code of `@vercel/sandbox` or the `sandbox` CLI                          | The clients are your tools. The server-side control plane they call is in scope.                                                                                                                         |
| Non-Sandbox Vercel APIs reached from a sandbox                                                  | Report those under the matching Vercel asset, not Vercel Sandbox.                                                                                                                                        |
| Bugs in services Vercel does not operate whose credentials are reachable                        | Report the Vercel-side reachability, not the third-party bug.                                                                                                                                            |
| Static analysis, source review, or "I can provide a PoC"                                        | A live PoC against a real sandbox is required.                                                                                                                                                           |
| A TCP connection to a blocked IP "succeeds"                                                     | The handshake completes with the local egress proxy before it checks the policy. Show bytes that reach the destination and come back, or the destination's own TLS certificate.                          |
| Control-plane IDOR shown with one account, placeholder IDs, or endpoints the clients never call | We re-run every authorization claim with two accounts. Show real requests and responses between two accounts you own.                                                                                    |
| SSRF or `file://` reads through the `source` URL at sandbox creation                            | The source fetch runs inside the sandbox being created, under that sandbox's own network policy. It reads only your own sandbox.                                                                         |
| Data leaves a `deny-all` sandbox through a published port or the interactive channel            | The network policy controls egress. Ports you publish are ingress that you chose to open.                                                                                                                |
| A domain allowlist entry works on every port                                                    | Domain rules match the hostname, not the port. That is the documented model.                                                                                                                             |
| A forked or restored sandbox inherits environment variables or files from a teammate's snapshot | Forks and snapshots are designed to share state inside a team.                                                                                                                                           |
| One Linux user inside the sandbox reads or writes another user's files                          | Users inside the guest share one microVM and one tenant. The microVM is the boundary.                                                                                                                    |
| Bugs in other Vercel products found from a sandbox (edge routing, Functions, Workflow)          | Report them under the matching Vercel asset. They are not Sandbox findings.                                                                                                                              |

## Testing safely

> **Warning:** Testing accounts, projects, or sandboxes you do not own, or continuing after a successful bypass to enumerate, dump, persist, or otherwise act against another tenant or the host, is outside Safe Harbor. It makes the report ineligible and may be treated as abuse.

1. **Test only in accounts you own.**
2. **Use two of your own accounts for cross-tenant tests.** Reproduce the full attack between your attacker and victim accounts.
3. **Stop at the first confirmation.** If the issue seems to depend on a target you do not control, confirm once, then stop. Do not enumerate, download, or explore other tenants' data. Redact anything that is not yours and say in the report that you stopped.
4. **Do not persist.** No backdoors, no access kept after the PoC, no changes to host or tenant state beyond what proves impact.
5. **Keep scanners slow.** Cap automated traffic against Vercel-operated endpoints at 5 requests per second. No volumetric denial of service.

A clean, minimal confirmation earns the same severity as a noisy one.

## Writing the report

### Before you submit

1. Reproduce from a fresh `sandbox create`. A finding that works only once is hard to validate.
2. Confirm the impact crosses a boundary from [Trust boundaries](#trust-boundaries), not just the container.
3. Check the finding against [Known findings](#known-findings) and the documented firewall behavior.
4. State who the attacker is, what they must already know or control, and who triggers the issue.
5. For firewall findings, prove that data reached the unauthorized destination. A completed handshake is not proof.
6. For cross-tenant findings, use two separate Vercel teams. Two projects in one team are the same tenant.

### Include

- A zip of working PoC code. Without a PoC, the report is not eligible.
- Exact commands, sandbox configuration (including the full network policy), and image.
- The Vercel Team ID (`team_…`), Project ID (`prj_…`), and Sandbox ID (`sbx_…`) you used, with timestamps in UTC.
- For cross-tenant findings, the IDs for both of your accounts and which one is the attacker.
- Observed impact, as captured output, not a description of what could happen.
- The vulnerability class: cross-tenant data access, networking and firewall, denial of service, control plane, or other.
- A severity claim with a rationale tied to the program's severity table and the examples above.

One root cause per report. Chain issues only when the chain is needed to show impact. Patch suggestions are welcome.

If you are not sure whether something qualifies, ask on the HackerOne report before you spend time on a PoC.
