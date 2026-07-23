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
const bpfELFPath = "target/bpfel-unknown-none/release/streaming-ebpf"
const bpfProgramName = "xdp_streaming"

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock rlimit %v", err)
	}

	bpfSpec, err := ebpf.LoadCollectionSpec(bpfELFPath)
	if err != nil {
		log.Fatalf("failed to load eBPF ELF: %v", err)
	}

	var objects struct {
		Program *ebpf.Program `ebpf:"xdp_streaming"`
	}

	if err := bpfSpec.LoadAndAssign(&objects, nil); err != nil {
		log.Fatalf("failed to load objects into kernel: %v", err)
	}
	defer objects.Program.Close()

	iface, err := net.InterfaceByName(hostInterface)
	if err != nil {
		log.Fatalf("failed to find '%s' interface: %v", hostInterface, err)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Interface: iface.Index,
		Program:   objects.Program,
	})

	if err != nil {
		log.Fatalf("failed to attach XDP program %s: %v", bpfProgramName, err)
	}
	defer l.Close()

	log.Printf("Successfully loaded XDP program %s", bpfProgramName)

	go streamTrace()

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
			return
		}
		os.Stdout.Write(buf[:n])
	}
}
