package main

import (
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const hostInterface = "wlp0s20f3"
const bpfELFPath = "target/bpfel-unknown-none/release/bpf-filter-ebpf"
const bpfProgramName = "xdp_bpf_filter"

const debugString = "Patchwork Horse"

var bpfObjects struct {
	Program   *ebpf.Program `ebpf:"xdp_bpf_filter"`
	IpActions *ebpf.Map     `ebpf:"IP_ACTIONS"`
}

type XdpAction uint32

const (
	XdpDrop XdpAction = 1
	XdpPass XdpAction = 2
)

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock rlimit %v", err)
	}

	bpfSpec, err := ebpf.LoadCollectionSpec(bpfELFPath)
	if err != nil {
		log.Fatalf("failed to load eBPF ELF: %v", err)
	}

	if err := bpfSpec.LoadAndAssign(&bpfObjects, nil); err != nil {
		log.Fatalf("failed to load objects into kernel: %v", err)
	}

	defer bpfObjects.Program.Close()

	if err := addIpFilter("192.168.1.49", XdpDrop); err != nil {
		log.Fatalf("failed to add filter: %v", err)
	}

	iface, err := net.InterfaceByName(hostInterface)
	if err != nil {
		log.Fatalf("failed to find '%s' interface: %v", hostInterface, err)
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Interface: iface.Index,
		Program:   bpfObjects.Program,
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

func addIpFilter(ipStr string, action XdpAction) error {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return &net.ParseError{Type: "IP address", Text: ipStr}
	}

	key := ip.As16()
	if err := bpfObjects.IpActions.Put(key, uint32(action)); err != nil {
		return err
	}

	return nil
}
