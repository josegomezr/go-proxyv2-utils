package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	proxyproto "github.com/pires/go-proxyproto"
)

var clientAddress string
var method string
var rawUrl string
var sni string
var httpHost string

var defaultIpv4 = "192.0.2.1"
var defaultIpv6 = "2001:db8:cafe:dead::"

type httpHeaderpair [][2]string

func (a *httpHeaderpair) String() string {
	return fmt.Sprintf("%+v", *a)
}

func (a *httpHeaderpair) Set(value string) error {
	k, val, _ := strings.Cut(value, ":")
	f := [2]string{k, val}
	*a = append(*a, f)
	return nil
}

type httpKeypair [][2]string

func (a *httpKeypair) String() string {
	return fmt.Sprintf("%+v", *a)
}

func (a *httpKeypair) Set(value string) error {
	k, val, _ := strings.Cut(value, "=")
	f := [2]string{k, val}
	*a = append(*a, f)
	return nil
}

var doGETTOO bool
var bodyData httpKeypair
var jsonData string
var requestData httpKeypair
var fetchHeaderOnly bool
var showheaders bool
var headers httpHeaderpair
var doProxyv2 bool

func init() {
	flag.StringVar(&rawUrl, "url", "127.0.0.1", "Specify a `URL` to fetch or send data to. URL Scheme used here will determine whether to use TLS or not after the proxy protocol header.")
	flag.StringVar(&sni, "sni", "", "`ServerName` Override, when not provided the parsed url host is used")
	flag.BoolVar(&doProxyv2, "haproxy-protocol", true, "Send a HAProxy PROXY protocol v2 header at the beginning of the connection.")
	flag.StringVar(&clientAddress, "haproxy-clientip", "ipv4", "Client network `address` to send in the ProxyV2 header. Pass 'ipv4' for '192.0.2.1' [TEST-NET-1 as per RFC-1166/RFC-5737] and 'ipv6' for: '2001:db8:cafe:dead::' [Documentation address range as per RFC-3849]")

	flag.StringVar(&method, "X", "", "Change the `method` to use for the request.")
	flag.StringVar(&method, "request", "", "Change the `method` to use for the request.")

	flag.BoolVar(&fetchHeaderOnly, "I", false, "Fetch the headers only.")
	flag.BoolVar(&showheaders, "i", false, "Show response headers in the output.")
	flag.Var(&headers, "H", "Http extra `'header: value'` to include in the request")

	flag.Var(&requestData, "url-query", "Add  a  piece  of  data,  usually  a `name=value` pair, to the end of the URL query part.")
	flag.Var(&requestData, "Gd", "Add  a  piece  of  data,  usually  a `name=value` pair, to the end of the URL query part.")

	flag.Var(&bodyData, "d", "Send the specified `name=value` in the request body.")
	flag.Var(&bodyData, "data", "Send the specified `name=value` in the request body.")

	flag.StringVar(&jsonData, "json", "", "Send the specified JSON `data` in the request body.")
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

	if doProxyv2 {
		if clientAddress == "ipv4" {
			clientAddress = defaultIpv4
		}
		if clientAddress == "ipv6" {
			clientAddress = defaultIpv6
		}

		ip := net.ParseIP(clientAddress)
		sourceaddr := &net.TCPAddr{
			IP:   ip,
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

	if len(jsonData) > 0 && len(bodyData) > 0 {
		panic("--json & --data are incompatible.")
	}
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
	doHTTP(conn, sni, *parsedUrl)
}

func doHTTP(conn net.Conn, httpHost string, parsedUrl url.URL) {
	var err error
	body := &strings.Builder{}
	parsedUrl.Host = httpHost
	{
		vals := parsedUrl.Query()
		for _, pair := range requestData {
			key, val := pair[0], pair[1]
			vals.Add(key, val)
		}
		parsedUrl.RawQuery = vals.Encode()
	}
	{
		vals := &url.Values{}
		for _, pair := range bodyData {
			key, val := pair[0], pair[1]
			vals.Add(key, val)
		}
		fmt.Fprint(body, vals.Encode())
	}
	if len(jsonData) > 0 {
		fmt.Fprint(body, jsonData)
	}

	if method == "" {
		if len(bodyData) == 0 {
			if fetchHeaderOnly {
				method = "HEAD"
			} else {
				method = "GET"
			}
		} else {
			method = "POST"
		}
	}

	req, _ := http.NewRequest(method, parsedUrl.String(), strings.NewReader(body.String()))

	for _, pair := range headers {
		key, val := pair[0], pair[1]
		req.Header.Add(key, val)
	}

	if req.Header.Get("Content-type") == "" {
		if (len(bodyData)) > 0 {
			req.Header.Set("Content-type", "application/x-www-form-urlencoded")
		}

		if len(jsonData) > 0 {
			value := "application/json"
			req.Header.Set("Content-type", value)
			if req.Header.Get("Accept") == "" {
				req.Header.Set("Accept", value)
			}
		}
	}

	if req.Header.Get("User-agent") == "" {
		req.Header.Set("User-agent", "gp-curl/1.0.0")
	}

	err = req.Write(conn)
	if err != nil {
		panic(err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		println("error response:")
		panic(err)
	}

	if fetchHeaderOnly || showheaders {
		fmt.Printf("%s %s\n", resp.Proto, resp.Status)

		for k, vals := range resp.Header {
			for _, val := range vals {
				fmt.Printf("%s: %s\n", k, val)
			}
		}
		if fetchHeaderOnly {
			return
		}
	}

	if showheaders {
		io.Copy(os.Stdout, resp.Body)
	}
}
