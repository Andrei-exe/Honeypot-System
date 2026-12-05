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
// (TCP_RAW) with the first bytes the client sent, then held: one byte now and then, so the bot
// keeps waiting for an answer that never comes. session_end - port_scan = how long it was held.

const (
	// Its own limits, smaller than the real services' ones and counted apart from them.
	tarpitMaxConns = 100
	tarpitMaxPerIP = 3

	tarpitFirstBytes = 1024 // how much of what the client sends first goes into raw_data

	// tarpitMaxInput is how much more a held client may send: the rest of a request is dropped
	// unread, but a client that streams data is let go rather than keep the CPU busy reading it.
	tarpitMaxInput = 16 * 1024
)

// Variables only so the tests can shorten them.
var (
	tarpitListenTime = 5 * time.Second // how long the client may take to send its first bytes

	// tarpitDripEvery: a byte this often keeps a bot waiting. Mirai's scanner (scanner.c) drops a
	// connection only after 30s without any byte, and it has 128 connections in all.
	tarpitDripEvery = 10 * time.Second

	tarpitMaxTime = 10 * time.Minute // then the slot goes to the next bot
)

// tarpitDrip is what the tarpit sends on a port, one byte per tarpitDripEvery: start once, then
// repeat over and over. At this pace 10 minutes are only 60 bytes.
type tarpitDrip struct{ start, repeat string }

// byteAt is byte i of the drip.
func (d tarpitDrip) byteAt(i int) byte {
	if i < len(d.start) {
		return d.start[i]
	}
	return d.repeat[(i-len(d.start))%len(d.repeat)]
}

var tarpitDrips = map[int]tarpitDrip{
	// The text of our telnetd's greeting (telnet.go), without its IACs, again and again, never
	// reaching "gateway login: ". Mirai waits for a prompt: none of : > $ # % "ogin" "enter" "assword"
	// may ever appear here (TestTarpitDripIsNoPrompt), or it would go on to log in.
	2323: {repeat: "\r\r\nGateway Linux 4.14\r\n\r"},
	// A TR-069 answer whose headers never end.
	7547: {start: "HTTP/1.1 200 OK\r\n", repeat: "Pragma: no-cache\r\n"},
}

// RunTarpit serves the tarpit on address until ctx is cancelled. targetPort is the port in the
// router's story (2323, 7547), the one the events show. Returns nil after a clean shutdown, or an
// error if it fails (usually the port is in use).
func RunTarpit(ctx context.Context, address, nodeID string, targetPort int, shipper *shipper.Shipper) error {
	drip, ok := tarpitDrips[targetPort]
	if !ok {
		return fmt.Errorf("no tarpit drip for port %d", targetPort)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	name := "TARPIT " + strconv.Itoa(targetPort)
	listener = limitConnectionsTo(listener, name, tarpitMaxConns, tarpitMaxPerIP)
	defer listener.Close()

	log.Println(name, "node running")
	return serve(ctx, listener, func(conn net.Conn) { handleTarpit(conn, nodeID, targetPort, drip, shipper) })
}

// handleTarpit holds one connection: port_scan as soon as its first bytes are in, the drip until the
// client leaves or tarpitMaxTime passes, then session_end. On shutdown serve closes conn: the reader
// below ends, and with it the drip.
func handleTarpit(conn net.Conn, nodeID string, targetPort int, drip tarpitDrip, shipper *shipper.Shipper) {
	knocked := models.Now() // port_scan's time is the knock's, not the end of the wait for the first bytes

	ip, portText, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		ip = conn.RemoteAddr().String()
	}
	port, _ := strconv.Atoi(portText)
	sessionID := newSessionID()

	// newEvent fills in the fields shared by both events of this connection
	newEvent := func(eventType string) models.HoneypotEvent {
		return models.HoneypotEvent{
			Timestamp:  models.Now(),
			NodeID:     nodeID,
			EventType:  eventType,
			SourceIP:   ip,
			SourcePort: port,
			TargetPort: targetPort,
			Protocol:   "TCP_RAW",
			SessionID:  sessionID,
		}
	}
	logPortScan := func(first []byte) {
		event := newEvent("port_scan")
		event.Timestamp = knocked
		event.PayloadDetails = tarpitPayload(first)
		shipper.EmitEvent(event)
	}

	// The reader runs beside the drip: it hands over the first bytes (ReadFull stops when the buffer is
	// full, at the deadline, or when the client leaves), then only waits for the client to leave. It does
	// nothing that could panic: serve's recover doesn't reach other goroutines, so the events are made here.
	firstBytes := make(chan []byte, 1) // buffered: the reader never waits for the handler
	gone := make(chan struct{})        // closed when the reader ends
	go func() {
		defer close(gone)
		conn.SetReadDeadline(time.Now().Add(tarpitListenTime))
		first := make([]byte, tarpitFirstBytes)
		n, _ := io.ReadFull(conn, first)
		firstBytes <- first[:n]
		conn.SetReadDeadline(time.Time{}) // zero time = no deadline any more
		io.CopyN(io.Discard, conn, tarpitMaxInput)
	}()

	tick := time.NewTicker(tarpitDripEvery)
	defer tick.Stop()
	end := time.After(tarpitMaxTime)
	next := 0 // the next byte of the drip
	send := func() error {
		conn.SetWriteDeadline(time.Now().Add(tarpitDripEvery)) // a client that never reads can't block us
		_, err := conn.Write([]byte{drip.byteAt(next)})
		next++
		return err
	}

	// One byte right away, then one per tick. A label is needed: a plain break would only leave the select.
	pending := firstBytes // the handler's own copy: set to nil once the port_scan is logged
	if send() == nil {
	hold:
		for {
			select {
			case first := <-pending:
				logPortScan(first)
				pending = nil // receiving from a nil channel waits forever: this case is now off
			case <-tick.C:
				if send() != nil {
					break hold
				}
			case <-gone: // the client left, sent too much, or serve closed conn (shutdown)
				break hold
			case <-end:
				break hold
			}
		}
	}

	conn.Close() // ends the reader, if it still waits for the client
	if pending != nil {
		logPortScan(<-pending) // the connection ended before the first bytes were logged
	}
	<-gone // nothing touches conn once the handler has returned
	shipper.EmitEvent(newEvent("session_end"))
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
