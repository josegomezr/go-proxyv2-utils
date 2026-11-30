package main

import (
	"crypto/tls"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strings"

	ldap "github.com/go-ldap/ldap/v3"
	proxyproto "github.com/pires/go-proxyproto"
)

var logger *log.Logger
var errLogger *log.Logger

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
var skipProxy bool
var verbose bool

var defaultIpv4 = "192.0.2.1"
var defaultIpv6 = "2001:db8:cafe:dead::"

func init() {
	flag.StringVar(&rawUrl, "H", "127.0.0.1", "Proxyv2 receiver `url`. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header.")
	flag.StringVar(&sni, "sni", "", "`ServerName` Override, when not provided the parsed url host is used")
	flag.StringVar(&clientAddress, "client-address", "ipv4", "Client network `address` to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849]")

	flag.BoolVar(&skipProxy, "skip-proxy", false, "Wrap comms in Proxy header (default: true)")
	flag.StringVar(&bindDn, "D", "", "Bind `dn` used for the Simple Bind")
	flag.StringVar(&bindPw, "w", "", "Bind `password` for the Simple Bind")
	flag.StringVar(&fields, "search-fields", "1.1", "Search fields. Defaults to 1.1 [operational attrs]")
	flag.StringVar(&searchBase, "search-base", "", "Search Base `DN`. When '-use-base-for-dns' is defined, '-base' is appended")
	flag.StringVar(&baseDn, "b", "", "Base `DN`")
	flag.BoolVar(&useBaseInDns, "use-base-for-dns", true, "Suffix all DNs involved in the transaction with the base DN. default: true")
	flag.StringVar(&filter, "search-filter", "", "Search filter")
	flag.IntVar(&sizelimit, "z", 1, "Result size limit (default 1)")
	flag.BoolVar(&verbose, "v", false, "Verbose")

	lflags := log.LstdFlags & ^(log.Ldate | log.Ltime)

	logger = log.New(os.Stdout, "", lflags)
	errLogger = log.New(os.Stderr, "", lflags)
}

func errPrint(msg string, v ...any) {
	if verbose {
		errLogger.Printf(msg, v...)
	}
}

func shouldTLS(scheme string) bool {
	return scheme == "ldaps"
}

func ensurePort(port string, scheme string) string {
	if port != "" {
		return port
	}
	if shouldTLS(scheme) {
		return "636"
	}
	return "389"
}

func makeConn(host string, port string, doTls bool, sni string) net.Conn {
	errPrint("* Starting connection to %q port %s", host, port)
	conn, err := net.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		logger.Fatalf("Error dialing connection: %s", err)
	}
	errPrint("* Connected to %q port %s", host, port)

	if clientAddress == "ipv4" {
		clientAddress = defaultIpv4
	}
	if clientAddress == "ipv6" {
		clientAddress = defaultIpv6
	}

	ip := net.ParseIP(clientAddress)
	sourceaddr := &net.TCPAddr{IP: ip, Port: 54321}

	proto := proxyproto.TCPv4
	if ip.To4() == nil {
		proto = proxyproto.TCPv6
	}

	header := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proto,
		SourceAddr:        sourceaddr,
		DestinationAddr:   conn.RemoteAddr(),
	}

	if !skipProxy {
		fmt.Fprintf(os.Stderr, "* ProxyV2 - header. Source=%s. Dest=%s\n", sourceaddr.String(), header.DestinationAddr.String())
		if _, err := header.WriteTo(conn); err != nil {
			logger.Fatalf("< Error writing Proxyv2 header: %s", err)
		}
		errPrint("* ProxyV2 - written")
	}

	if doTls {
		errPrint("* Starting TLS")
		tlscfg := &tls.Config{
			ServerName: sni,
		}
		tlsConn := tls.Client(conn, tlscfg)
		if err := tlsConn.Handshake(); err != nil {
			if err, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
				logger.Printf("SSL verification failed")
				logger.Fatalf(err.Error())
			}

			if !skipProxy {
				logger.Printf("< Hint: Proxy header was written first, maybe host doesn't want proxy?")
			}
			logger.Fatalf("SSL: %s", err)
		}
		tlscs := tlsConn.ConnectionState()
		errPrint("* %s Connection", tls.VersionName(tlscs.Version))
		if tlscs.ServerName != "" {
			errPrint("*  ServerName: %s", tlscs.ServerName)
		}
		errPrint("*  Ciphersuite: %s", tls.CipherSuiteName(tlscs.CipherSuite))

		if len(tlscs.PeerCertificates) > 0 {
			serverCert := tlscs.PeerCertificates[0]

			errPrint("*  Server certificate:")
			errPrint("*   Subject: %s", serverCert.Subject.String())
			errPrint("*   Start date: %s", serverCert.NotBefore)
			errPrint("*   Expire date: %s", serverCert.NotAfter)
			errPrint("*   Issuer: %s", shortPkixName(serverCert.Issuer))
			errPrint("*   SSL verify ok.")

			errPrint("*  Chain:")
			for idx := len(tlscs.PeerCertificates) - 1; idx >= 0; idx-- {
				cert := tlscs.PeerCertificates[idx]
				errPrint("*   -%2d: %s/%s. Issuer=%s\n", idx+1, cert.PublicKeyAlgorithm.String(), cert.SignatureAlgorithm.String(), shortPkixName(cert.Issuer))
			}
			errPrint("*   -%2d: %s\n", 0, shortPkixName(serverCert.Subject))
		}
		conn = tlsConn
	}

	return conn
}

func shortPkixName(name pkix.Name) string {
	var components []string
	renderer := map[int]string{
		3:      "CN",
		6:      "C",
		7:      "L",
		8:      "ST",
		10:     "O",
		11:     "OU",
		113549: "emailAddress",
	}

	for _, name := range name.Names {
		t := name.Type

		label, ok := renderer[t[3]]
		if !ok {
			continue
		}
		components = append(components, fmt.Sprintf("%s=%s", label, name.Value))
	}

	return strings.Join(components, ", ")
}

func parseUrl(rawUrl string) *url.URL {
	parsedUrl, err := url.Parse(rawUrl)
	if err != nil {
		logger.Fatalf("url.Parse(%s): Error parsing -url: %s", rawUrl, err)
	}
	switch parsedUrl.Scheme {
	case "ldap":
		fallthrough
	case "ldaps":
		return parsedUrl
	default:
		logger.Fatalf("url.Parse(%s): Error parsing -url, unknown protocol", rawUrl)
		return nil
	}
}

func ensurefilter(filter string) {
	_, err := ldap.CompileFilter(filter)
	if err != nil {
		errLogger.Fatalf("ldap.CompileFilter(%q): Bad search filter", filter)
	}
}

func main() {
	flag.Parse()
	parsedUrl := parseUrl(rawUrl)
	ensurefilter(filter)

	host := parsedUrl.Hostname()
	port := ensurePort(parsedUrl.Port(), parsedUrl.Scheme)
	doTls := shouldTLS(parsedUrl.Scheme)
	if doTls && sni == "" {
		sni = host
	}

	conn := makeConn(host, port, doTls, sni)
	errPrint("* ldap_initialize(%s, sni=%q)", parsedUrl.String(), sni)
	defer conn.Close()
	doLDAP(conn, doTls)
}

func doLDAP(conn net.Conn, doTls bool) {
	var err error

	ldapConn := ldap.NewConn(conn, doTls)
	ldapConn.Start()
	defer func() {
		errPrint("")
		errPrint("* Closing connection")
		ldapConn.Close()
	}()

	if useBaseInDns && bindDn != "" {
		bindDn = bindDn + "," + baseDn
	}
	bindReq := ldap.NewSimpleBindRequest(bindDn, bindPw, nil)
	bindReq.AllowEmptyPassword = true

	if bindReq.Username == "" {
		errPrint("* LDAP Anonymous Bind")
	} else {
		errPrint("* LDAP Bind")
		errPrint("*   Username: %s", bindReq.Username)
	}

	_, err = ldapConn.SimpleBind(bindReq)
	if err != nil {
		errPrint("* ldap_bind: %s", err)

		errPrint("< LDAP Connection error.")
		if strings.Contains(err.Error(), "EOF") {
			errPrint("< Unexpected EOF, likely connection reset by peer: ", err.Error())
			return
		}
		logger.Fatalf("< Error LDAP Simple bind: %s", err)
	}
	errPrint("* LDAP Bind successful!")

	if filter != "" {
		if filter[0] != '(' {
			filter = "(" + filter + ")"
		}
		splitFields := strings.Split(fields, ",")
		if useBaseInDns {
			if searchBase == "" {
				searchBase = baseDn
			} else {
				searchBase = searchBase + "," + baseDn
			}
		}

		errPrint("* LDAP Search:")
		errPrint("*   Base: %s", searchBase)
		errPrint("*   Fields: %s", fields)
		errPrint("*   Filter: %s", filter)
		errPrint("*   Size Limit: %d", sizelimit)
		errPrint("*   Time Limit: %d", timelimit)

		searchRequest := ldap.NewSearchRequest(
			searchBase,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			sizelimit,
			timelimit,
			false, // TypesOnly
			filter,
			splitFields, // A list attributes to retrieve
			nil,         // Controls (pagination and so on)
		)

		sr, err := ldapConn.SearchWithPaging(searchRequest, 10)
		if err != nil {
			errPrint("< LDAP Search: failed!", err)
			panic(err)
		}

		errPrint("* LDAP Search: success!")
		errPrint("*  base-dn=%q\n", baseDn)
		errPrint("*  filter=%q\n", filter)
		errPrint("*  fields=%q\n", fields)
		errPrint("< LDAP Search Results:")

		for _, entry := range sr.Entries {
			logger.Print("dn:", entry.DN)
			for _, attr := range entry.Attributes {
				for _, val := range attr.Values {
					logger.Printf("%s: %s", attr.Name, val)
				}
			}
			logger.Print("")
		}
	}
}
