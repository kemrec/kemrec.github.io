---
title: "Pangolin: Forward-Auth Path Rules Could Be Evaded With a Semicolon Path Segment"
date: 2026-12-29
target: "fosrl/pangolin"
severity: High
identifier: "GHSA-8w2p-g68x-r9xv"
advisory_url: "https://github.com/fosrl/pangolin/security/advisories/GHSA-8w2p-g68x-r9xv"
summary: "GHSA-8w2p-g68x-r9xv is an authentication bypass in Pangolin's forward-auth path matcher. An earlier fix taught the matcher to resolve encoded slashes and dot segments, but it still treated a `;` path parameter as an ordinary character, so `/public/..;/admin` stayed unresolved and matched a public rule. A servlet backend strips the `;` and resolves the `..`, serving the protected path to an unauthenticated visitor. This finding was reported independently by two researchers and is a follow-up to CVE-2026-136132."
---

## Summary

`GHSA-8w2p-g68x-r9xv` is an authentication bypass in `pangolin`, a popular
self-hosted reverse proxy that sits in front of backend applications and decides,
per request, whether a path needs authentication. Pangolin matches the request
path against admin-configured PATH rules in `isPathAllowed()`
(`server/lib/pathMatch.ts`). An earlier advisory, `CVE-2026-136132`, had already
taught that matcher to percent-decode each segment and resolve `.` and `..`, so
that `/public/..%2Fadmin` and `/public/../admin` no longer matched a public
`/public/*` rule.

That fix was incomplete. The matcher still treated the RFC 3986 path parameter
character `;` as an ordinary character. A request path such as
`/public/..;/admin` stayed as the three literal segments `public`, `..;` and
`admin`. Because `..;` is not equal to `..`, it was never resolved, so the path
matched a public `/public/*` rule and Pangolin returned that rule's action. For
a Bypass Auth rule that action is "no authentication required."

A servlet backend sees the same bytes very differently. Tomcat, Jetty and Spring
Boot strip the `;` path parameter from each segment before routing, so
`/public/..;/admin` becomes `/public/../admin` and normalizes to `/admin`. The
backend serves the protected resource while Pangolin believed the request was for
a public one. This is the same class of proxy-versus-backend path confusion that
`CVE-2026-136132` addressed, reached through a different primitive the fix did
not cover.

## Background

A forward-auth proxy has one hard requirement: it must normalize a path exactly
the way the backend behind it will. Any transform the backend applies but the
proxy does not re-opens a path-confusion gap, because the two ends then disagree
about which resource a request names.

Pangolin exposes PATH rules so an operator can carve public sub-paths out of an
otherwise protected resource, for example a health check, a login page, or static
assets under `/public/*`, while everything else requires auth. The matcher
decides which rule a request falls under. If an attacker can craft a URL that the
matcher reads as `/public/...` but the backend resolves to `/admin`, the rule
system is defeated.

## The vulnerability

The sink is `decodeAndResolvePath()` in `server/lib/pathMatch.ts`. Before the
fix it looked like this:

```ts
function decodeAndResolvePath(p: string): string[] {
    const rawParts = p.split("/").filter(Boolean);
    const resolved: string[] = [];
    for (const rawPart of rawParts) {
        let part: string;
        try { part = decodeURIComponent(rawPart); } catch { part = rawPart; }
        for (const segment of part.split("/").filter(Boolean)) {
            if (segment === ".") { continue; }
            else if (segment === "..") { resolved.pop(); }
            else { resolved.push(segment); }
        }
    }
    return resolved;
}
```

The function resolves encoded slashes and dot segments, which is what the
`CVE-2026-136132` fix added. It never removes a `;parameters` suffix from a
segment. So `..;` survives as a distinct segment and slips past the `..`
resolution branch. Per RFC 3986 a path segment may carry parameters after a `;`,
and the servlet specification (and the containers that implement it) strip those
parameters before resolving a resource. `;` is the most portable primitive for
this bypass: it needs no encoding and is handled by the default configuration of
the most common Java backends.

## Impact

The attacker is unauthenticated and remote, and needs nothing but a crafted URL.

Against a local server with a public `/public/*` rule in front of a servlet
backend, the matcher classifies the traversal payloads as public:

```
rule=/public/*  path=/public/logo.png     isPathAllowed=true   legit public asset
rule=/public/*  path=/admin               isPathAllowed=false  direct protected path
rule=/public/*  path=/public/..%2Fadmin   isPathAllowed=false  fixed %2F variant
rule=/public/*  path=/public/../admin     isPathAllowed=false  fixed dot-seg variant
rule=/public/*  path=/public/..;/admin    isPathAllowed=true   residual ; variant -> bypass
rule=/public/*  path=/public/..;foo/admin isPathAllowed=true   residual ; param  -> bypass
```

The two already-fixed payloads are correctly denied; the `;` payloads are
allowed, so Pangolin treats a path that resolves to `/admin` as a public
`/public/*` path. Sending that same raw path to a real Tomcat backend serving
`/public/` and `/admin/` returns the protected page:

```
-- /public/..;/admin/ --
ADMIN SECRET PAGE - should be protected
 [HTTP 200]
```

The request path reaches the matcher unmodified: the Badger Traefik plugin sends
`RequestPath: &req.URL.Path`, Go keeps the `;` in `URL.Path` and does not resolve
`..`, and on an ACCEPT result Traefik proxies the original raw path to the
backend. So the string the matcher inspects and the string the backend resolves
are the same bytes, which is exactly the condition the bypass needs.

The one precondition on the Pangolin side is a PATH rule scoped to a prefix,
which is the documented way to expose a public sub-path. On the backend side the
target must be a servlet container that strips `;` parameters, which is the
default behavior of Tomcat, Jetty and Spring Boot. These are the same
reachability terms the project accepted for `CVE-2026-136132`, which also
depended on the backend resolving the raw path. The advisory covers Bypass Auth,
Block Access and Pass to Auth rules.

The advisory scores it `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` (8.2), in
the High band: network reachable, no privilege, no user interaction, high
confidentiality impact.

## The fix

Version 1.29.0 fixed it in `decodeAndResolvePath()` by adding a `fold` mode. In
that mode each decoded segment is cut at its first `;` and lowercased before the
dot-segment comparison:

```ts
for (let segment of part.split("/").filter(Boolean)) {
    if (fold) {
        segment = segment.split(";")[0].toLowerCase();
        if (!segment) { continue; }
    }
    if (segment === ".") { continue; }
    else if (segment === "..") { resolved.pop(); }
    else { resolved.push(segment); }
}
```

So `..;` and `..;foo` both resolve to `..`, and `/Admin` folds to `/admin`. The
case fold closes the parallel gap where a backend matches paths
case-insensitively.

The fix is careful about which direction folding may change a decision. Each rule
is compared against both the path as sent and its folded form, with two modes. A
Block Access or Pass to Auth rule matches when either form matches ("any"), so a
folded evasion like `/admin;x/` cannot slip past a rule on `/admin/*`. A Bypass
Auth rule matches only when both forms match ("all"), so folding can never widen
what skips authentication, which is the conservative choice for the rule type
that grants access. That asymmetry is the right call: canonicalization should
never make it easier to bypass auth, only easier to catch an evasion of a block.

If you run Pangolin with path-based rules in front of a servlet backend, update
to 1.29.0 or later.

## Timeline

- 2026-11-26: Reported through Pangolin's private vulnerability reporting.
- 2026-12-29: Advisory `GHSA-8w2p-g68x-r9xv` published, fixed in 1.29.0.

## Disclosure

Public advisory:
[GHSA-8w2p-g68x-r9xv](https://github.com/fosrl/pangolin/security/advisories/GHSA-8w2p-g68x-r9xv),
fixed in [1.29.0](https://github.com/fosrl/pangolin/releases/tag/1.29.0). The
same `;` path-parameter bypass was reported independently by two researchers, and
the advisory credits both reporters. It extends the earlier
[`CVE-2026-136132`](https://github.com/fosrl/pangolin/security/advisories/GHSA-vg9w-pr99-7q53),
whose 1.21.0 fix resolved only the encoded-slash and dot-segment forms.
