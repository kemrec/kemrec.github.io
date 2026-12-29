---
title: "langchain4j-aideepin: Any User's Workflow Could Reach Internal Services and Cloud Metadata"
date: 2026-12-29
target: "moyangzhan/langchain4j-aideepin"
severity: High
identifier: "CVE-2026-161353"
advisory_url: "https://github.com/moyangzhan/langchain4j-aideepin/security/advisories/GHSA-f242-p6hx-jxv5"
summary: "CVE-2026-161353 is a server-side request forgery in langchain4j-aideepin's workflow engine. The HTTP Request node fetched a fully user-controlled URL with no address validation and returned the response body to the caller, so any authenticated user could make the server read loopback, private, and link-local hosts, including the cloud metadata endpoint."
---

## Summary

`CVE-2026-161353` (`GHSA-f242-p6hx-jxv5`) is a server-side request forgery in
`langchain4j-aideepin`, a LangChain4j based AI platform with a visual workflow
builder. One of the built in workflow building blocks is an HTTP Request node.
Before version 3.34.0 that node took the URL straight from the node
configuration, fetched it with a default Apache HttpClient, and handed the
response body back as the node's output. There was no check on where the URL
pointed.

Any authenticated user could therefore build a one node workflow, point it at
`http://127.0.0.1`, a private `10.x` service, or the `169.254.169.254` cloud
metadata endpoint, run the workflow, and read the response. Because the node
returns the body for both success and error responses along with the status
code, this is a non blind SSRF: the attacker sees the actual bytes the internal
service returned.

## Background

aideepin lets users assemble workflows from nodes (start, LLM calls, knowledge
base lookups, an HTTP request, and so on) and run them. The HTTP Request node is
a normal, non privileged component. It is available to any account that can
create a workflow, and the token filter only exempts the public workflow routes,
so creating and running a workflow is a standard logged in user action.

Instances commonly run with open self registration, and the workflow run
endpoint executes as the current user. That means the trust boundary here is
"any registered user to the server's internal network," which is exactly the
boundary SSRF is about.

## The vulnerability

The node logic lives in
`server/adi-common/src/main/java/com/moyz/adi/common/workflow/node/httprequest/HttpRequestNode.java`.
The relevant part of `onProcess()`:

```java
protected NodeProcessResult onProcess() {
    List<NodeIOData> outputData = new ArrayList<>();

    HttpRequestNodeConfig nodeConfig = checkAndGetConfig(HttpRequestNodeConfig.class);
    int timeoutMs = nodeConfig.getTimeout() * 1000;
    RequestConfig requestConfig = RequestConfig.custom() /* timeouts */ .build();

    try (CloseableHttpClient httpClient = HttpClients.custom()
            .setDefaultRequestConfig(requestConfig)
            .setRetryHandler(new DefaultHttpRequestRetryHandler(nodeConfig.getRetryTimes(), true))
            .build()) {

        String url = appendParams(nodeConfig.getUrl(), nodeConfig.getParams());
        HttpUriRequest httpRequest;
        if (HttpGet.METHOD_NAME.equalsIgnoreCase(nodeConfig.getMethod())) {
            httpRequest = new HttpGet(url);
            // headers set from nodeConfig ...
        } else if (HttpPost.METHOD_NAME.equalsIgnoreCase(nodeConfig.getMethod())) {
            // POST body built from nodeConfig ...
        }

        try (CloseableHttpResponse response = httpClient.execute(httpRequest)) {
            int statusCode = response.getStatusLine().getStatusCode();
            String responseBody = EntityUtils.toString(response.getEntity(), Consts.UTF_8);

            if (statusCode == 200) {
                outputData.add(NodeIOData.createByText(DEFAULT_OUTPUT_PARAM_NAME, "响应内容", responseBody));
            } else {
                outputData.add(NodeIOData.createByText(DEFAULT_OUTPUT_PARAM_NAME, "错误内容", responseBody));
            }
            outputData.add(NodeIOData.createByText("status_code", "http状态码", String.valueOf(statusCode)));
        }
    } catch (IOException e) {
        // ...
    }
    return NodeProcessResult.builder().content(outputData).build();
}
```

Three things combine into the bug:

1. **The URL is fully attacker controlled and never validated.**
   `url = appendParams(nodeConfig.getUrl(), nodeConfig.getParams())` comes
   directly from the node's saved configuration. There is no `InetAddress`
   lookup, no loopback or private or link-local check, and no host allow list
   anywhere in the path before the request is sent.

2. **The client is a default Apache HttpClient.** `HttpClients.custom()` with
   only timeouts and a retry handler keeps Apache's default redirect following,
   so even if an operator tried to block a host at the application edge, a plain
   `302` from an attacker controlled origin would bounce the server onto an
   internal address.

3. **The response body is returned to the caller.** The body is read with
   `EntityUtils.toString(...)` and attached as the node output for both the
   `200` branch ("响应内容", response content) and the non `200` branch
   ("错误内容", error content), together with the numeric `status_code`. The
   attacker reads whatever the internal service answered. Nothing about this is
   blind.

## Impact

Exploitation is a normal use of the product, just pointed inward.

1. Register and log in (open self registration is the common deployment).
2. Create a workflow with a single HTTP Request node between start and end. Its
   configuration is just the request to make:

   ```json
   {
     "method": "GET",
     "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
     "headers": [],
     "params": [],
     "content_type": "text/plain",
     "timeout": 10,
     "retry_times": 0
   }
   ```

3. Run it as yourself:

   ```
   POST /workflow/run/{wfUuid}
   ```

   The workflow executes server side and streams node output back over SSE. The
   HTTP Request node's output carries the body the target returned, so the
   metadata response (or an internal service's response) comes straight back to
   the attacker.

The reachable set is everything the server can talk to: the cloud metadata
service at `169.254.169.254` (on a cloud deployment this can mean instance role
credentials), and internal only backends that are routinely co located with the
app, such as the database, vector store, graph store, cache, and any admin
console on the same network. Reading metadata role credentials is the high end
of the impact and is why this rates as High rather than Medium.

VulnCheck scored it `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:L/SA:N`
(8.4). The equivalent 3.1 vector is
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` (8.5). Both land in the High band:
network reachable, low privilege, no user interaction, high confidentiality
impact with a scope change onto the internal network.

## The fix

Version 3.34.0 added a real egress guard (commit `14eb513c`). The commit
introduces `HttpRequestGuard` and `HttpRequestAcl`, plus an `IPAddressUtil`
classifier, and wires the guard into `HttpRequestNode`. The commit message
describes the shape of the control precisely:

> Check the target, resolved addresses and every redirect hop; fail closed.
> Classify IPv4-mapped and NAT64 addresses by the embedded IPv4 address. Fall
> back to the default policy ...

That is the correct pattern for this class of bug. It validates not just the
submitted host but the addresses it resolves to, and it re checks on every
redirect hop rather than only the first URL, which closes the default redirect
following gap. Handling IPv4-mapped and NAT64 forms means an attacker cannot
smuggle a private IPv4 target inside an IPv6 literal. The policy is administrator
configurable through new ACL keys on the HTTP Request component, and it fails
closed.

If you run aideepin and let non admins build workflows, update to 3.34.0 or
later.

## Timeline

- 2026-12-01: Reported through VulnCheck's coordinated disclosure service.
- 2026-12-11: Fix committed upstream (`14eb513c`).
- 2026-12-16: Fix released in `v3.34.0`.
- 2026-12-29: `CVE-2026-161353` / `GHSA-f242-p6hx-jxv5` published.

## Disclosure

Public advisory: [GHSA-f242-p6hx-jxv5](https://github.com/moyangzhan/langchain4j-aideepin/security/advisories/GHSA-f242-p6hx-jxv5)
(`CVE-2026-161353`), also published as a
[VulnCheck advisory](https://www.vulncheck.com/advisories/langchain4j-aideepin-before-3.34.0-ssrf-via-workflow-http-request-node).
Fix: commit
[`14eb513c`](https://github.com/moyangzhan/langchain4j-aideepin/commit/14eb513c0652859e8ae7d4e03c17a54df50bda7d),
released in [v3.34.0](https://github.com/moyangzhan/langchain4j-aideepin/releases/tag/v3.34.0).
