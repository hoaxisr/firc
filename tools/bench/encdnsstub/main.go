package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type protoCounters struct {
	TCPAccepts    int64 `json:"tcp_accepts"`
	TLSHandshakes int64 `json:"tls_handshakes"`
	TLSResumed    int64 `json:"tls_resumed"`
	QueriesServed int64 `json:"queries_served"`
	H2Queries     int64 `json:"h2_queries,omitempty"`
	H1Queries     int64 `json:"h1_queries,omitempty"`
	Errors        int64 `json:"errors"`
}

type stubMetrics struct {
	DoH protoCounters `json:"doh"`
	DoT protoCounters `json:"dot"`
}

var (
	dohListen     = flag.String("doh-listen", "127.0.0.1:18443", "DoH HTTPS listen address")
	dotListen     = flag.String("dot-listen", "127.0.0.1:18853", "DoT TLS listen address")
	metricsListen = flag.String("metrics-listen", "127.0.0.1:18099", "HTTP metrics/reset listen address")
	caOut         = flag.String("ca-out", "/tmp/firc-encdns-ca.pem", "output path for generated CA PEM")
	keyType       = flag.String("key-type", "ecdsa", "certificate key type: ecdsa or rsa")
	http1Only     = flag.Bool("http1", false, "force DoH HTTP/1.1 instead of HTTP/2")
	ttlSec        = flag.Uint("ttl", 0, "answer TTL in seconds (0 bypasses answer cache TTL)")
	answerIP      = flag.String("ip", "203.0.113.10", "IPv4 A answer address")
	answerIP6     = flag.String("ip6", "2001:db8::10", "IPv6 AAAA answer address")
	delay         = flag.Duration("delay", 0, "optional simulated upstream latency per query")
	closeAfter    = flag.Bool("close-after", false, "close each TLS connection after serving one query (resumption bench)")
)

var (
	dohStats protoCounters
	dotStats protoCounters
	respIP4  net.IP
	respIP6  net.IP
)

func genKey() (any, error) {
	if *keyType == "rsa" {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func pubOf(k any) any {
	switch v := k.(type) {
	case *ecdsa.PrivateKey:
		return &v.PublicKey
	case *rsa.PrivateKey:
		return &v.PublicKey
	default:
		return nil
	}
}

func generateCerts(caPath string) (tls.Certificate, error) {
	caKey, err := genKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "FIRC Bench CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, pubOf(caKey), caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}

	leafKey, err := genKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "bench.dns.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"bench.dns.local", "localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, pubOf(leafKey), caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}, nil
}

func buildDNSReply(wire []byte) ([]byte, error) {
	if *delay > 0 {
		time.Sleep(*delay)
	}
	var req dns.Msg
	if err := req.Unpack(wire); err != nil {
		return nil, err
	}
	resp := new(dns.Msg)
	resp.SetReply(&req)
	resp.RecursionAvailable = true
	ttl := uint32(*ttlSec)
	for _, q := range req.Question {
		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   respIP4,
			})
		case dns.TypeAAAA:
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: respIP6,
			})
		}
	}
	return resp.Pack()
}

type acceptCountingListener struct {
	net.Listener
	accepts *int64
}

func (l *acceptCountingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		atomic.AddInt64(l.accepts, 1)
	}
	return c, err
}

func serveDoTConn(raw net.Conn, tlsCfg *tls.Config) {
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Server(raw, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		atomic.AddInt64(&dotStats.Errors, 1)
		return
	}
	atomic.AddInt64(&dotStats.TLSHandshakes, 1)
	if tlsConn.ConnectionState().DidResume {
		atomic.AddInt64(&dotStats.TLSResumed, 1)
	}

	var writeMu sync.Mutex
	var wg sync.WaitGroup
	lenBuf := make([]byte, 2)
	for {
		if _, err := io.ReadFull(tlsConn, lenBuf); err != nil {
			break
		}
		flen := int(binary.BigEndian.Uint16(lenBuf))
		if flen == 0 {
			break
		}
		q := make([]byte, flen)
		if _, err := io.ReadFull(tlsConn, q); err != nil {
			break
		}
		handleOne := func(reqBytes []byte) {
			rep, err := buildDNSReply(reqBytes)
			if err != nil {
				atomic.AddInt64(&dotStats.Errors, 1)
				return
			}
			frame := make([]byte, 2+len(rep))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(rep)))
			copy(frame[2:], rep)
			writeMu.Lock()
			_, werr := tlsConn.Write(frame)
			writeMu.Unlock()
			if werr != nil {
				atomic.AddInt64(&dotStats.Errors, 1)
				return
			}
			atomic.AddInt64(&dotStats.QueriesServed, 1)
		}
		if *delay > 0 && !*closeAfter {
			wg.Add(1)
			go func(b []byte) {
				defer wg.Done()
				handleOne(b)
			}(q)
		} else {
			handleOne(q)
		}
		if *closeAfter {
			_ = tlsConn.CloseWrite()
			break
		}
	}
	wg.Wait()
}

func main() {
	flag.Parse()
	respIP4 = net.ParseIP(*answerIP).To4()
	if respIP4 == nil {
		log.Fatalf("invalid -ip %q", *answerIP)
	}
	respIP6 = net.ParseIP(*answerIP6).To16()
	if respIP6 == nil {
		log.Fatalf("invalid -ip6 %q", *answerIP6)
	}

	cert, err := generateCerts(*caOut)
	if err != nil {
		log.Fatalf("cert generation: %v", err)
	}

	dohNextProtos := []string{"h2", "http/1.1"}
	if *http1Only {
		dohNextProtos = []string{"http/1.1"}
	}
	dohTLSCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   dohNextProtos,
	}
	dotTLSCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"dot"},
	}

	dohRawLn, err := net.Listen("tcp", *dohListen)
	if err != nil {
		log.Fatalf("doh listen: %v", err)
	}
	dohTLSLn := tls.NewListener(&acceptCountingListener{Listener: dohRawLn, accepts: &dohStats.TCPAccepts}, dohTLSCfg)

	dotRawLn, err := net.Listen("tcp", *dotListen)
	if err != nil {
		log.Fatalf("dot listen: %v", err)
	}

	var dohSeen sync.Map
	dohMux := http.NewServeMux()
	dohMux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil {
			atomic.AddInt64(&dohStats.Errors, 1)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		rep, err := buildDNSReply(body)
		if err != nil {
			atomic.AddInt64(&dohStats.Errors, 1)
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		if *closeAfter {
			w.Header().Set("Connection", "close")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rep)
		atomic.AddInt64(&dohStats.QueriesServed, 1)
		if r.ProtoMajor == 2 {
			atomic.AddInt64(&dohStats.H2Queries, 1)
		} else {
			atomic.AddInt64(&dohStats.H1Queries, 1)
		}
		if *closeAfter {
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}
	})

	dohSrv := &http.Server{
		Handler: dohMux,
		ConnState: func(c net.Conn, st http.ConnState) {
			switch st {
			case http.StateActive:
				if _, loaded := dohSeen.LoadOrStore(c, struct{}{}); !loaded {
					atomic.AddInt64(&dohStats.TLSHandshakes, 1)
					if tc, ok := c.(*tls.Conn); ok && tc.ConnectionState().DidResume {
						atomic.AddInt64(&dohStats.TLSResumed, 1)
					}
				}
				if *closeAfter {
					// Close underlying connection right after first HTTP exchange on -close-after.
				}
			case http.StateIdle:
				if *closeAfter {
					_ = c.Close()
				}
			case http.StateClosed, http.StateHijacked:
				dohSeen.Delete(c)
			}
		},
	}
	if *http1Only {
		dohSrv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}

	metricsMux := http.NewServeMux()
	metricsMux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		snap := stubMetrics{
			DoH: protoCounters{
				TCPAccepts:    atomic.LoadInt64(&dohStats.TCPAccepts),
				TLSHandshakes: atomic.LoadInt64(&dohStats.TLSHandshakes),
				TLSResumed:    atomic.LoadInt64(&dohStats.TLSResumed),
				QueriesServed: atomic.LoadInt64(&dohStats.QueriesServed),
				H2Queries:     atomic.LoadInt64(&dohStats.H2Queries),
				H1Queries:     atomic.LoadInt64(&dohStats.H1Queries),
				Errors:        atomic.LoadInt64(&dohStats.Errors),
			},
			DoT: protoCounters{
				TCPAccepts:    atomic.LoadInt64(&dotStats.TCPAccepts),
				TLSHandshakes: atomic.LoadInt64(&dotStats.TLSHandshakes),
				TLSResumed:    atomic.LoadInt64(&dotStats.TLSResumed),
				QueriesServed: atomic.LoadInt64(&dotStats.QueriesServed),
				Errors:        atomic.LoadInt64(&dotStats.Errors),
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})
	metricsMux.HandleFunc("/reset", func(w http.ResponseWriter, r *http.Request) {
		atomic.StoreInt64(&dohStats.TCPAccepts, 0)
		atomic.StoreInt64(&dohStats.TLSHandshakes, 0)
		atomic.StoreInt64(&dohStats.TLSResumed, 0)
		atomic.StoreInt64(&dohStats.QueriesServed, 0)
		atomic.StoreInt64(&dohStats.H2Queries, 0)
		atomic.StoreInt64(&dohStats.H1Queries, 0)
		atomic.StoreInt64(&dohStats.Errors, 0)
		atomic.StoreInt64(&dotStats.TCPAccepts, 0)
		atomic.StoreInt64(&dotStats.TLSHandshakes, 0)
		atomic.StoreInt64(&dotStats.TLSResumed, 0)
		atomic.StoreInt64(&dotStats.QueriesServed, 0)
		atomic.StoreInt64(&dotStats.Errors, 0)
		w.WriteHeader(http.StatusOK)
	})

	go func() {
		log.Fatal(http.ListenAndServe(*metricsListen, metricsMux))
	}()
	go func() {
		log.Fatal(dohSrv.Serve(dohTLSLn))
	}()

	for {
		c, err := dotRawLn.Accept()
		if err != nil {
			log.Printf("dot accept: %v", err)
			return
		}
		atomic.AddInt64(&dotStats.TCPAccepts, 1)
		go serveDoTConn(c, dotTLSCfg)
	}
}
