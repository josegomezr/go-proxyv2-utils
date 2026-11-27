**G**o-**P**roxy V2 Utils
===

A Dirt-chip toolkit to pass around Proxy Protocol data.

`gp-curl`
---

A Curl-ish [not really, just a basic HTTP client for debugging purposes].

Protocol Chain: Proxy v2 -> TLS (if applicable) -> HTTP.

```
Usage of gp-curl:
  -client-address address
        Client network address to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849] (default "ipv4")
  -http-host string
        HTTP host override
  -sni ServerName
        ServerName Override, when not provided the parsed url host is used
  -url url
        Proxyv2 receiver url. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header. (default "127.0.0.1")
```

`gp-ldap`
---

An LDAP-Search-ish tool. It performs simplebinds and optionally a search.

Protocol Chain: Proxy v2 -> TLS (if needed) -> LDAP.

```
Usage of gp-ldap:
  -base DN
        Base DN
  -binddn dn
        Bind dn used for the Simple Bind
  -bindpw password
        Bind password for the Simple Bind
  -client-address address
        Client network address to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849] (default "ipv4")
  -search-base DN
        Search Base DN. When '-use-base-for-dns' is defined, '-base' is appended
  -search-fields string
        Search fields. Defaults to 1.1 [operational attrs] (default "1.1")
  -search-filter string
        Search filter
  -sizelimit int
        Result size limit (default 1) (default 1)
  -sni ServerName
        ServerName Override, when not provided the parsed url host is used
  -timelimit int
        Time limit (default 5) (default 5)
  -url url
        Proxyv2 receiver url. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header. (default "127.0.0.1")
  -use-base-for-dns
        Suffix all DNs involved in the transaction with the base DN. default: true (default true)
```

