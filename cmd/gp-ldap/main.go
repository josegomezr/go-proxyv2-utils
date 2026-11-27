package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/url"
	"strings"
	"os"

	ldap "github.com/go-ldap/ldap/v3"
	proxyproto "github.com/pires/go-proxyproto"
)

var clientAddress string
var rawUrl string
var sni string
var bindDn string
var bindPw string
var fields string
var baseDn string
var searchBase string
var filter string
var sizelimit int
var timelimit int
var useBaseInDns bool

var defaultIpv4 = "192.0.2.1"
var defaultIpv6 = "2001:db8:cafe:dead::"

func init() {
	flag.StringVar(&rawUrl, "url", "127.0.0.1", "Proxyv2 receiver `url`. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header.")
	flag.StringVar(&sni, "sni", "", "`ServerName` Override, when not provided the parsed url host is used")
	flag.StringVar(&clientAddress, "client-address", "ipv4", "Client network `address` to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849]")

	flag.StringVar(&bindDn, "binddn", "", "Bind `dn` used for the Simple Bind")
	flag.StringVar(&bindPw, "bindpw", "", "Bind `password` for the Simple Bind")
	flag.StringVar(&fields, "search-fields", "1.1", "Search fields. Defaults to 1.1 [operational attrs]")
	flag.StringVar(&searchBase, "search-base", "", "Search Base `DN`. When '-use-base-for-dns' is defined, '-base' is appended")
	flag.StringVar(&baseDn, "base", "", "Base `DN`")
	flag.BoolVar(&useBaseInDns, "use-base-for-dns", true, "Suffix all DNs involved in the transaction with the base DN. default: true")
	flag.StringVar(&filter, "search-filter", "", "Search filter")
	flag.IntVar(&sizelimit, "sizelimit", 1, "Result size limit (default 1)")
	flag.IntVar(&timelimit, "timelimit", 5, "Time limit (default 5)")
}

func shouldTLS(scheme string) bool {
	return scheme == "ldaps"
}
func ensurePort(port string, scheme string) string {
	if port == "" {
		port = "389"
		if shouldTLS(scheme) {
			port = "636"
		}
	}
	return port
}

func makeConn(host string, port string, doTls bool, sni string) net.Conn {
	conn, err := net.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		panic(err)
	}

	if clientAddress == "ipv4" {
		clientAddress = defaultIpv4
	}
	if clientAddress == "ipv6" {
		clientAddress = defaultIpv6
	}

	ip := net.ParseIP(clientAddress)
	sourceaddr := &net.TCPAddr{
		IP:  ip,
		Port: 54321,
	}

	proto := proxyproto.TCPv4
	if ip.To4() == nil {
		proto = proxyproto.TCPv6
	}

	header := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proto,
		SourceAddr:        sourceaddr,
		DestinationAddr: &net.TCPAddr{
			IP:   net.ParseIP("100.120.100.100"),
			Port: 9999,
		},
	}

	if _, err := header.WriteTo(conn); err != nil {
		panic(err)
	}

	if doTls {
		conn = tls.Client(conn, &tls.Config{
			ServerName: sni,
		})
	}
	return conn
}

func main() {
	flag.Parse()
	var err error

	parsedUrl, err := url.Parse(rawUrl)
	if err != nil {
		panic(err)
	}

	host := parsedUrl.Hostname()
	port := ensurePort(parsedUrl.Port(), parsedUrl.Scheme)
	doTls := shouldTLS(parsedUrl.Scheme)
	if doTls && sni == "" {
		sni = host
	}

	conn := makeConn(host, port, doTls, sni)
	defer conn.Close()
	doLDAP(conn, doTls)
}

func doLDAP(conn net.Conn, doTls bool) {
	var err error

	ldapConn := ldap.NewConn(conn, doTls)
	ldapConn.Start()
	defer ldapConn.Close()

	if useBaseInDns && bindDn != "" {
		bindDn = bindDn + "," + baseDn
	}
	bindReq := ldap.NewSimpleBindRequest(bindDn, bindPw, nil)
	bindReq.AllowEmptyPassword = true

	_, err = ldapConn.SimpleBind(bindReq)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error LDAP Simple bind: %v\n", err)
		panic(err)
	}
	fmt.Fprintln(os.Stderr, "Simple bind: success!")
	fmt.Fprintf(os.Stderr, "- bind-dn=%q\n", bindDn)

	if filter != "" {
		if filter != "(" {
			filter = "(" + filter + ")"
		}
		splitFields := strings.Split(fields, ",")
		if useBaseInDns {
			if searchBase == "" {
				searchBase = baseDn 
			}else{
				searchBase = searchBase + "," + baseDn 
			}
		}
		searchRequest := ldap.NewSearchRequest(
			searchBase,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			sizelimit,
			timelimit,
			false, // TypesOnly
			filter,
			splitFields, // A list attributes to retrieve
			nil, // Controls (pagination and so on)
		)

		sr, err := ldapConn.Search(searchRequest)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Search: failed!", err)
			panic(err)
		}

		fmt.Fprintln(os.Stderr, "Search: success!")
		fmt.Fprintf(os.Stderr, "- base-dn=%q\n", baseDn)
		fmt.Fprintf(os.Stderr, "- filter=%q\n", filter)
		fmt.Fprintf(os.Stderr, "- fields=%q\n", fields)
		fmt.Fprintln(os.Stderr, "Results:")

		for _, entry := range sr.Entries {
			fmt.Println("dn:", entry.DN)
			for _, attr := range entry.Attributes {
				for _, val := range attr.Values {
					fmt.Printf("%s: %s\n", attr.Name, val)
				}
			}
			fmt.Println()
		}
	}
}
