package services

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"

	"honeypot-agent/internal/models"
	"honeypot-agent/internal/shipper"
)

// binaryEvent is the file_download a binary with this content and path must give.
func binaryEvent(content, path string) models.PayloadDetails {
	sum := sha256.Sum256([]byte(content))
	return models.PayloadDetails{SHA256: hex.EncodeToString(sum[:]), FileName: path}
}

// checkBinaries checks the session's file_download events: exactly want, in order, each right after
// the command_exec of the line that ran it, without credentials.
func checkBinaries(t *testing.T, events []models.HoneypotEvent, ranBy string, want ...models.PayloadDetails) {
	t.Helper()
	var got []models.PayloadDetails
	for i, e := range events {
		if e.EventType != "file_download" {
			continue
		}
		got = append(got, *e.PayloadDetails)
		before := events[i-len(got)] // the events of one line: its command_exec, then its binaries
		if before.EventType != "command_exec" || before.PayloadDetails.Command != ranBy || e.Credentials != nil {
			t.Errorf("file_download %+v after %+v", e, before)
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("file_download events: %+v, want %+v", got, want)
	}
}

// Mirai's echo-loader over Telnet: the dropper written in chunks, then run (twice on one line).
func TestTelnetBinary(t *testing.T) {
	var out bytes.Buffer
	s := shipper.NewShipper(&out, "", "")
	addr, done := serveOne(t, func(c net.Conn) { handleTelnet(c, "telnet-test", s) })
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)

	readUntil(t, r, "gateway login: ")
	fmt.Fprint(conn, "root\r\n")
	readUntil(t, r, "Password: ")
	fmt.Fprint(conn, "xc3511\r\n")
	readUntil(t, r, "root@gateway:~# ")
	run := "chmod 777 .d; ./.d telnet.arm7; ./.d"
	for _, line := range []string{
		"cd /tmp",
		`/bin/busybox echo -ne "\x7f\x45\x4c\x46\x01" > .d`,
		`/bin/busybox echo -ne "\x01\x01\x00bot" >> .d`,
		run,
	} {
		fmt.Fprint(conn, line+"\r\n")
		readUntil(t, r, "root@gateway:/tmp# ")
	}
	fmt.Fprint(conn, "exit\r\n")
	waitDone(t, done)

	events := parseEvents(t, out.String())
	checkSession(t, events, "TELNET", 23)
	checkBinaries(t, events, run, binaryEvent("\x7fELF\x01\x01\x01\x00bot", "/tmp/.d"))
}

// SSH exec (ssh root@host 'CMD'): two binaries in one command, the second one twice.
func TestSSHBinary(t *testing.T) {
	var out bytes.Buffer
	s := shipper.NewShipper(&out, "", "")
	hostKey := newTestKey(t)
	addr, done := serveOne(t, func(c net.Conn) { handleSSH(c, hostKey, "ssh-test", "", s) })
	client, _, err := sshDial(addr, "root")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	command := `cd /var/tmp; echo -ne '\x7fELFa' > a; printf '\x7fELFb' > b; ./a; (./b &); ./b`
	if err := session.Run(command); err != nil {
		t.Errorf("exec: %v", err)
	}
	client.Close()
	waitDone(t, done)

	events := parseEvents(t, out.String())
	checkSession(t, events, "SSH", 22)
	checkBinaries(t, events, command, binaryEvent("\x7fELFa", "/var/tmp/a"), binaryEvent("\x7fELFb", "/var/tmp/b"))
}
