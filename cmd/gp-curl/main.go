package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"net"
	"net/http"
	"net/url"
	"os"

	proxyproto "github.com/pires/go-proxyproto"
)

var clientAddress string
var rawUrl string
var sni string
var httpHost string


var defaultIpv4 = "192.0.2.1"
var defaultIpv6 = "2001:db8:cafe:dead::"

func init() {
	flag.StringVar(&rawUrl, "url", "127.0.0.1", "Proxyv2 receiver `url`. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header.")
	flag.StringVar(&sni, "sni", "", "`ServerName` Override, when not provided the parsed url host is used")
	flag.StringVar(&clientAddress, "client-address", "ipv4", "Client network `address` to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849]")

	flag.StringVar(&httpHost, "http-host", "", "HTTP host override")
}

func shouldTLS(scheme string) bool {
	return scheme == "https"
}
func ensurePort(port string, scheme string) string {
	if port == "" {
		port = "80"
		if shouldTLS(scheme) {
			port = "443"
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
	doHTTP(conn, httpHost)
}

func doHTTP(conn net.Conn, httpHost string) {
	var err error

	req, _ := http.NewRequest("GET", "/headers", nil)
	req.Host = httpHost
	req.Header.Set("User-agent", "gp-curl/1.0.0")

	err = req.Write(conn)
	if err != nil {
		panic(err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		panic(err)
	}
	resp.Write(os.Stdout)
}
