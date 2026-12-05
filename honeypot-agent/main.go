package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"honeypot-agent/internal/services"
	"honeypot-agent/internal/shipper"
)

// shipperCloseWait is how long the last events may take to reach the threat-engine on shutdown.
// Plus the services' 3s, it stays under stop_grace_period (15s in docker-compose.yml).
const shipperCloseWait = 5 * time.Second

// main starts the four fake services, the tarpit and the shipper, runs until SIGTERM (docker stop) or
// Ctrl+C, then shuts down cleanly: open sessions end with session_end and the shipper sends what is left.
// Ports are unprivileged; Docker maps them to 80/21/23/22 (and the tarpit's to 2323/7547) on the host.
func main() {
	shipperURL := os.Getenv("SHIPPER_URL")     // empty = events go to stdout only
	shipperToken := os.Getenv("SHIPPER_TOKEN") // shared secret with the receiver (optional)

	s := shipper.NewShipper(os.Stdout, shipperURL, shipperToken)

	// ctx is cancelled when SIGTERM or SIGINT arrives; every service watches it.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	var wg sync.WaitGroup
	start := func(name string, run func(context.Context, string, string, *shipper.Shipper) error,
		address, nodeID string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// RunX returns nil after a shutdown; an error means it crashed (usually the port is in use).
			if err := run(ctx, address, nodeID, s); err != nil {
				log.Fatal(name, ": ", err)
			}
		}()
	}
	start("HTTP", services.RunHTTP, ":8080", "http-01")
	start("FTP", services.RunFTP, ":2121", "ftp-01")
	start("TELNET", services.RunTelnet, ":2323", "telnet-01")
	start("SSH", services.RunSSH, ":2222", "ssh-01")

	// The tarpit: the same code on two ports, each with its port in the router's story. tarpit(port)
	// makes a function shaped like the RunX above that remembers port (a closure).
	tarpit := func(targetPort int) func(context.Context, string, string, *shipper.Shipper) error {
		return func(ctx context.Context, address, nodeID string, s *shipper.Shipper) error {
			return services.RunTarpit(ctx, address, nodeID, targetPort, s)
		}
	}
	start("TARPIT 2323", tarpit(2323), ":7023", "tarpit-01") // 2323 inside is Telnet's
	start("TARPIT 7547", tarpit(7547), ":7547", "tarpit-01")

	<-ctx.Done() // blocks until the signal arrives
	stop()       // a second Ctrl+C now kills the program right away (default behaviour)
	log.Println("shutdown: no longer accepting connections, closing the open sessions")

	wg.Wait()                 // every service has ended its sessions
	s.Close(shipperCloseWait) // only now: the last session_end events are already queued
	log.Println("shutdown complete")
}
