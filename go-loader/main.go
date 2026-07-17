package main

import (
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const hostInterface = "wlp0s20f3"

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock rlimit %v", err)
	}

	bpfSpec, err := ebpf.LoadCollectionSpec("target/bpfel-unknown-none/release/hello-ebpf")
	if err != nil {
		log.Fatalf("failed to load eBPF ELF: %v", err)
	}

	var objects struct {
		Program *ebpf.Program `ebpf:"xdp_hello"` // Public entrypoint
	}

	if err := bpfSpec.LoadAndAssign(&objects, nil); err != nil {
		log.Fatalf("failed to load objects into kernel: %v", err)
	}
	defer objects.Program.Close()

	// Resolve target interface (todo: What is our docker interface?)
	iface, err := net.InterfaceByName(hostInterface)
	if err != nil {
		log.Fatalf("failed to find '%s' interface: %v", hostInterface, err)
	}

	// Attach XDP program to target

	l, err := link.AttachXDP(link.XDPOptions{
		Interface: iface.Index,
		Program:   objects.Program,
	})

	if err != nil {
		log.Fatalf("failed to attach XDP program: %v", err)
	}
	defer l.Close()

	log.Printf("Successfully loaded XDP program")

	go streamTrace()

	// Let it run, ctrl+c to exit
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	log.Println("Detaching XDP program and exiting...")
}

func streamTrace() {

	tracePipe, err := os.Open("/sys/kernel/debug/tracing/trace_pipe")
	if err != nil {
		log.Printf("Warning: could not open trace_pipe (are you running as privileged?): %v", err)
		return
	}
	defer tracePipe.Close()

	log.Println("Streaming bpf_printk logs from kernel...")
	buf := make([]byte, 1024)
	for {
		n, err := tracePipe.Read(buf)
		if err != nil {
			return // Exits the background thread cleanly if the pipe closes
		}
		os.Stdout.Write(buf[:n])
	}
}
