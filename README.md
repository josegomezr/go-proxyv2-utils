**G**o-**P**roxy V2 Utils
===

A Dirt-chip toolkit to pass around Proxy Protocol data.

Disclaimer
---

Curl can do all of this since 2018 _(the haproxy protocol, ldap support goes way
past that year...)_, as a matter of fact most of the tooling here can be
summarized as:

```bash
# gp-curl

curl --haproxy-protocol \
    --connect-to "real-sni-host::127.0.0.1:${forwarded_port}" \
    https://real-sni-host

# gp-ldap
LDAP_BASE=...
LDAP_FILTER=...
LDAP_ATTRS=...
LDAP_URL="$(ldapurl -S ldaps -h "real-sni-host" \
  -b "$LDAP_BASE" \
  -f "$LDAP_FILTER" \
  -a "$LDAP_ATTRS" \
  -s sub)"

curl --haproxy-protocol \
  --connect-to "real-sni-host::127.0.0.1:${forwarded_port}" \
  "$LDAP_URL"
```

So, yes, curl can do it already, one should not rewrite curl, yadda yadda...
what's the fun part about that? :D

These tools are learning exercises, they'll be a limited subset of the gazilion
curl command line switches and ldapsearch switches, the interfaces try to mimic
curl's.

The end goal is having a better understanding of what's going on under the
hood.

What `curl` can't do:

- Only LDAP bind (skip the search)
- HAProxy protocol V2 (it exclusively uses V1)
- Result size limits

None of these are really _big_ problems, at worst "minor annoyances".

What these tools can't do:

- curl-style "magic" handling of CLI flags [special meanings on `-d` and `--url-values`]

What these tools **can** do:

- HAProxy protocol v2 (the BINARY version).
- LDAP bind and skip search (just don't provide search filters and it'll stop there.)
- Set the SNI directly as a separate flag (effectively avoid passing the `--connect-to` mapping)
- Reuse the search base DN in the bind dn: just a minor annoyance when dealing with really long DN's.

---


`gp-curl`
---

A Curl-ish go HTTP client.

The interface is a close limited copy of curl's HTTP-related cli flags.

```
Usage of gp-curl:
  -Gd name=value
        Add  a  piece  of  data,  usually  a name=value pair, to the end of the URL query part.
  -H 'header: value'
        Http extra 'header: value' to include in the request
  -I    Fetch the headers only.
  -X method
        Change the method to use for the request.
  -d name=value
        Send the specified name=value in the request body.
  -data name=value
        Send the specified name=value in the request body.
  -haproxy-clientip address
        Client network address to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849] (default "ipv4")
  -haproxy-protocol
        Send a HAProxy PROXY protocol v2 header at the beginning of the connection.
  -i    Show response headers in the output.
  -json data
        Send the specified JSON data in the request body.
  -request method
        Change the method to use for the request.
  -sni ServerName
        ServerName Override, when not provided the parsed url host is used
  -url URL
        Specify a URL to fetch or send data to. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header. (default "127.0.0.1")
  -url-query name=value
        Add  a  piece  of  data,  usually  a name=value pair, to the end of the URL query part.
  -v    Output verbose information during the operation. Useful for debugging and seeing what's going on under the hood.
  -verbose
        Output verbose information during the operation. Useful for debugging and seeing what's going on under the hood.
```

`gp-ldap`
---

An LDAP-Search-ish tool. It performs simplebinds and optionally a search.

The interface is a mix between `curl` cli flags and `ldapsearch` cli flags.

Protocol Chain: Proxy v2 -> TLS (if needed) -> LDAP.

```
Usage of gp-ldap:
  -D dn
        Bind dn used for the Simple Bind
  -H url
        Proxyv2 receiver url. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header. (default "ldap://127.0.0.1")
  -b basedn
        basedn for search
  -haproxy-clientip address
        Client network address to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849] (default "ipv4")
  -haproxy-protocol
        Send a HAProxy PROXY protocol v2 header at the beginning of the connection.
  -l limit
        time limit in seconds. No words accepted
  -s scope
        Search scope. Allowed values: sub, base, one (default "sub")
  -search-base DN
        Search Base DN. When '-use-base-for-dns' is defined, '-base' is appended
  -search-fields string
        Search fields. Defaults to 1.1 [operational attrs] (default "1.1")
  -search-filter string
        Search filter
  -sni ServerName
        ServerName Override, when not provided the parsed url host is used
  -u user:password
        Auth (curl style) user:password.
  -url url
        Proxyv2 receiver url. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header. (default "127.0.0.1")
  -use-base-for-dns
        Suffix all DNs involved in the transaction with the base DN (default false)
  -v    Output verbose information during the operation. Useful for debugging and seeing what's going on under the hood.
  -verbose
        Output verbose information during the operation. Useful for debugging and seeing what's going on under the hood.
  -w password
        Bind password for the Simple Bind
  -z limit
        Result size limit (default 1)
```
