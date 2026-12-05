package services

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"honeypot-agent/internal/models"
	"honeypot-agent/internal/shipper"
)

// The tarpit listens on ports where the router has no real service but bots knock anyway: 2323
// (Mirai tries it on 1 scan in 10) and 7547 (TR-069, exploited by Mirai variants since 2016). No
// legitimate client has a reason to come there, so every connection is logged as a port_scan
// (TCP_RAW) with the first bytes the client sent.

const (
	// Its own limits, smaller than the real services' ones and counted apart from them.
	tarpitMaxConns = 100
	tarpitMaxPerIP = 3

	tarpitFirstBytes = 1024 // how much of what the client sends first goes into raw_data
)

// tarpitListenTime is how long the client may take to send its first bytes.
// A variable only so the tests can shorten it.
var tarpitListenTime = 5 * time.Second

// RunTarpit serves the tarpit on address until ctx is cancelled. targetPort is the port in the
// router's story (2323, 7547), the one the events show. Returns nil after a clean shutdown, or an
// error if it fails (usually the port is in use).
func RunTarpit(ctx context.Context, address, nodeID string, targetPort int, shipper *shipper.Shipper) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	name := "TARPIT " + strconv.Itoa(targetPort)
	listener = limitConnectionsTo(listener, name, tarpitMaxConns, tarpitMaxPerIP)
	defer listener.Close()

	log.Println(name, "node running")
	return serve(ctx, listener, func(conn net.Conn) { handleTarpit(conn, nodeID, targetPort, shipper) })
}

// handleTarpit logs one connection: who knocked, and what it sent in its first tarpitListenTime.
func handleTarpit(conn net.Conn, nodeID string, targetPort int, shipper *shipper.Shipper) {
	defer conn.Close()
	knocked := models.Now() // the event's time is the knock's, not the end of the wait below

	ip, portText, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		ip = conn.RemoteAddr().String()
	}
	port, _ := strconv.Atoi(portText)

	// ReadFull stops when the buffer is full, at the deadline, or when the client leaves (or the
	// agent stops): whatever came until then is in first[:n].
	conn.SetReadDeadline(time.Now().Add(tarpitListenTime))
	first := make([]byte, tarpitFirstBytes)
	n, _ := io.ReadFull(conn, first)

	shipper.EmitEvent(models.HoneypotEvent{
		Timestamp:      knocked,
		NodeID:         nodeID,
		EventType:      "port_scan",
		SourceIP:       ip,
		SourcePort:     port,
		TargetPort:     targetPort,
		Protocol:       "TCP_RAW",
		SessionID:      newSessionID(),
		PayloadDetails: tarpitPayload(first[:n]),
	})
}

// tarpitPayload is the payload_details of a port_scan: the first bytes, escaped, and the download URL
// in them, if any (exploits on 7547 carry a shell command: "cd /tmp;wget http://..."). nil = nothing sent.
func tarpitPayload(first []byte) *models.PayloadDetails {
	if len(first) == 0 {
		return nil
	}
	return &models.PayloadDetails{
		RawData: escapeBytes(first),
		// searched in the raw bytes, where \r\n still ends a URL; escaped too, like raw_data
		ExtractedURL: escapeBytes([]byte(downloadURL(string(first)))),
	}
}

// escapeBytes writes bytes as readable ASCII: printable characters as they are, \ as \\, \r \n \t
// as such, any other byte as \xNN. Raw bytes wouldn't survive the JSON (invalid UTF-8 turns into
// U+FFFD) and could carry terminal escape sequences; scans are often binary (TLS starts \x16\x03).
func escapeBytes(data []byte) string {
	var b strings.Builder
	for _, c := range data {
		switch {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c >= ' ' && c <= '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}
