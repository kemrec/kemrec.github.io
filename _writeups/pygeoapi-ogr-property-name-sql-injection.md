---
title: "pygeoapi: An Unauthenticated Reader Could Inject SQL Through a Query Parameter Name"
date: 2026-12-29
target: "geopython/pygeoapi"
severity: High
identifier: "CVE-2026-162005"
advisory_url: "https://www.cve.org/CVERecord?id=CVE-2026-162005"
summary: "CVE-2026-162005 is a boolean-blind SQL injection in pygeoapi's OGR feature provider. An earlier fix sanitized the filter value and the item identifier but left the property name interpolated raw into the backend SQL. On a collection served from a SQL-backed OGR source with extra query parameters enabled, an unauthenticated reader could inject SQL through the query parameter name on the OGC API Features items endpoint and read tables the collection never exposed."
---

## Summary

`CVE-2026-162005` is a SQL injection in `pygeoapi`, the OGC API reference
server for geospatial data. The OGR feature provider builds an attribute filter
by interpolating each request property into a filter string that GDAL hands to
the backend engine. A prior advisory, `CVE-2026-77576`, had already fixed SQL
injection in this same provider by sanitizing the filter **value** and the item
identifier. It missed one thing: the property **name** was still placed into the
filter with no escaping and no validation.

That gap is the whole bug. On a collection served from a SQL-backed OGR source
(SQLite, GeoPackage, or a relational database) with the
`include_extra_query_parameters` directive turned on, an unauthenticated reader
could put SQL in the query parameter **name** on the public items endpoint and
run a boolean-blind injection against the backend database, including tables the
published collection never exposes.

This is an incomplete-fix finding: the defect class was known and partly
patched, but one side of the interpolation was left open.

## Background

pygeoapi serves collections through OGC API endpoints. The OGR provider is a
generic adapter: it reads a collection from any format GDAL/OGR understands,
including file formats like GeoPackage and SQLite as well as relational
databases. When a client filters a collection, pygeoapi turns the request query
parameters into `(name, value)` property pairs and asks the provider to apply
them.

In the default configuration the items handler only accepts a query parameter
as a property filter when the name matches a real field of the collection, so
the name cannot carry anything but a known column. The
`include_extra_query_parameters: true` directive changes that: it forwards any
non-reserved parameter name straight through to the provider. The operator who
enables it is opting into extra parameter pass-through for filtering, not into
raw SQL.

## The vulnerability

The sink is in `pygeoapi/provider/ogr.py`, in `OGRProvider.query()`. The filter
was assembled like this:

```python
attribute_filter = ' and '.join(
    map(lambda x: f'{x[0]} = {self.sanitize_attribute_value(x[1])}', properties)
)
```

`x[1]` is the value and it is routed through `sanitize_attribute_value`, which
single-quotes the string and doubles any embedded single quote, closing the
value side. `x[0]` is the property name, and it is emitted verbatim, straight
into the filter, before the `=` sign. The finished string is passed to
`layer.SetAttributeFilter(...)`.

For SQLite and GeoPackage sources GDAL pushes that expression down into SQLite,
so the property name becomes raw SQL inside the backend engine. Subqueries and
cross-table reads execute there. The value sanitizer never comes into play on
the name, because it is only ever applied to the value.

The reachability gate is in `pygeoapi/api/itemtypes.py`. The items handler
builds a `(name, value)` pair from each request parameter and accepts the name
as a property only if it is a known field **or** the provider has
`include_extra_query_parameters` set to true. The default is false. With the
directive on, the attacker fully controls `x[0]`.

So two conditions line up into the bug:

1. **The value was fixed, the name was not.** The earlier patch for
   `CVE-2026-77576` sanitized the value operand and the item identifier. The
   name operand on the left of the `=` was never given the same treatment and
   stayed raw.

2. **A supported directive forwards the raw name to the sink.** With
   `include_extra_query_parameters: true`, an arbitrary query parameter name
   reaches `OGRProvider.query()` unchanged, and from there into backend SQL.

## Impact

Exploitation is a normal read request against a public endpoint, with the
payload placed in the parameter name instead of its value.

The items endpoint is unauthenticated. The framing `<payload> OR name=alpha`
turns into a filter of `<payload> OR name = 'alpha'`, which gives a clean
boolean oracle: a true payload matches every row, a false payload matches only
the one named row.

```
GET /collections/pois/items?<NAME>=alpha&limit=100&f=json

[1] name = "1=1 OR name"                               -> all rows      (TRUE)
[2] name = "1=0 OR name"                               -> one row       (FALSE)
[3] name = "(SELECT count(*) FROM secret_flag)>0 OR name" -> all rows    (TRUE)
```

From that oracle the value of any reachable table can be read one character at a
time:

```
(SELECT length(token) FROM secret_flag) = 13
(SELECT 1 FROM secret_flag WHERE substr(token,1,1)='S') = 1
...
exfiltrated secret_flag.token = 'S3CRET-abc123'
```

`secret_flag` is a separate table, not part of the published `pois` collection.
The injection reads across tables inside whatever the database user can see,
which for a GeoPackage is the whole file and for a relational OGR source is
every table that connection can reach. Confidentiality impact is high. The value
side, when attacked the same way, is correctly rejected by the existing
sanitizer, which confirms the live injection point is specifically the name.

VulnCheck scored it `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N` (8.7),
with an equivalent 3.1 vector of `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
(7.5). The one precondition that keeps this from being universal is the
non-default directive: the collection has to run an OGR provider over a SQL
source with `include_extra_query_parameters` enabled. Where that holds, the
reach is unauthenticated and network wide.

## The fix

Version 0.25.0 fixed it in `OGRProvider.query()` (PR #2501, commit `95a4e4c`).
The provider now checks the property name against the collection's own field
list and drops any name that is not a known field before building the filter:

```python
attribute_filters = []
for prop, value in properties:
    if prop not in self._fields:
        LOGGER.debug(f'property {prop} not found; skipping')
    else:
        attribute_filters.append(f'{prop} = {self.sanitize_attribute_value(value)}')
attribute_filter = ' and '.join(attribute_filters)
```

An injected name is never a real field, so it never reaches the filter string.
The same guard was applied to the SQLite provider, where values are additionally
bound as `?` parameters. This is the right default: extra query parameters are
meant to be field-like filters, so constraining the name to the known field set
closes the hole without quoting gymnastics on the identifier.

If you run pygeoapi with an OGR or SQLite provider and
`include_extra_query_parameters` turned on, update to 0.25.0 or later.

## Timeline

- 2026-12-10: Reported through VulnCheck's coordinated disclosure service.
- 2026-12-12: Fix merged (PR #2501, commit `95a4e4c`) and released in `0.25.0`.
- 2026-12-29: `CVE-2026-162005` published by VulnCheck.

## Disclosure

CVE record: [`CVE-2026-162005`](https://www.cve.org/CVERecord?id=CVE-2026-162005)
(VulnCheck CNA, CWE-89). Fix: commit
[`95a4e4c`](https://github.com/geopython/pygeoapi/commit/95a4e4c1b4d751d1b70a283ba1366d44245fb28e)
in [PR #2501](https://github.com/geopython/pygeoapi/pull/2501), released in
[0.25.0](https://github.com/geopython/pygeoapi/releases/tag/0.25.0). This fixed
the property-name path left open by the earlier
[`CVE-2026-77576`](https://github.com/geopython/pygeoapi/security/advisories/GHSA-6x95-wq6m-qwpf),
which had sanitized only the filter value and the item identifier.
