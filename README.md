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

curl --haproxy-protocol --connect-to "real-sni-host::127.0.0.1:${forwarded_port}" https://real-sni-host

# gp-ldap
curl --haproxy-protocol --connect-to "real-sni-host::127.0.0.1:${forwarded_port}" $(ldapurl -b "$BASE" -f "$LDAP_FILTER" -a "$LDAP_ATTRS" -h "real-sni-host" -s sub -S ldaps)")
```

The main differences are:

- Limited support for curl's "magic" handling of CLI flags [special meanings on `-d` et all]
- HAProxy protocol is the BINARY one (versus curl's V1 plain text version oen)

For my intents and purposes, the only "problem" on curl's LDAP capabilities is
the inability to control result sizes and timeouts, nothing really _critical_
tbh.

So, yes, curl can do it already, one should not rewrite curl, yadda yadda...
what's the fun part about that? :D

These tools are learning exercises, they'll be a limited subset of the gazilion
curl command line switches, the interfaces are gonna slowly mutate to mimic
curl's interface for me to gradually ending up using curl (as most of the world
should), **but** with a better understanding of what's going on under the hood.

---


`gp-curl`
---

A Curl-ish go HTTP client.

Protocol Chain: Proxy v2 -> TLS (if applicable) -> HTTP.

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

